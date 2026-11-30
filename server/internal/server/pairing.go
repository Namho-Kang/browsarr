package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Namho-Kang/browsarr/server/internal/policy"
	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/store"
)

// A pairing offer is one use of a one-time code: opened at the terminal (`browsarr pair`) or on the web page
// ("Add a phone"). A phone that presents the code is shown to whoever opened the offer, with its key's
// fingerprint, and is enrolled only when that person says yes. Several offers can be open at once (one from
// the terminal, up to three from the page); each code works once and for ten minutes.

type offerState int

const (
	offerWaiting   offerState = iota // no phone has presented the code yet
	offerPresented                   // a phone presented it and waits for the answer
	offerDeciding                    // the answer was given; the phone is being enrolled or told no
	offerEnrolled
	offerDenied
	offerExpired // the time ran out, or whoever opened the offer went away or cancelled it
)

type offer struct {
	id      string // 16 hex digits: how the page refers to it
	code    []byte
	name    string // the name the phone gets; "" = the name the phone suggests
	scope   []string
	origin  string // "terminal" | "page"
	extra   string // an address for the pairing text besides the configured ones (the page's own, at home)
	opened  time.Time
	expires time.Time

	// guarded by Server.mu
	state     offerState
	candidate candidate
	from      session // where the phone that presented the code came from
	device    string  // the enrolled device's name

	presented chan candidate // to the terminal: a phone presented the code
	decision  chan bool
	done      chan struct{} // closed when the offer ends for any reason
	once      sync.Once
}

type candidate struct {
	Fingerprint string
	PhoneName   string
}

// PairingOffer is what the owner's terminal shows as a QR code, and the page as a QR code and a link.
type PairingOffer struct {
	V         int      `json:"v"`
	Pin       string   `json:"pin"`
	Code      string   `json:"code"`
	Endpoints []string `json:"endpoints"`
	// WS are the addresses that lead through a reverse proxy ("wss://browsarr.example.org"). They have their
	// own field so that an app from before they existed still reads the rest.
	WS []string `json:"ws,omitempty"`
}

func (o *offer) end() { o.once.Do(func() { close(o.done) }) }

// openOffer starts an offer. A new one from the terminal ends the terminal's previous one; the page keeps at most
// maxPageOffers and ends its oldest to make room.
func (s *Server) openOffer(origin, name string, scope []string, extra string) (*offer, string, error) {
	for _, text := range scope {
		if _, err := policy.ParseRule(text); err != nil {
			return nil, "", err
		}
	}
	code := make([]byte, proto.CodeLen)
	if _, err := rand.Read(code); err != nil {
		return nil, "", err
	}
	idRaw := make([]byte, 8)
	if _, err := rand.Read(idRaw); err != nil {
		return nil, "", err
	}
	now := s.now()
	o := &offer{
		id: hex.EncodeToString(idRaw), code: code, name: name, scope: scope, origin: origin, extra: extra,
		opened: now, expires: now.Add(pairingWindow),
		presented: make(chan candidate, 1), decision: make(chan bool, 1), done: make(chan struct{}),
	}
	var ended []*offer
	s.mu.Lock()
	s.pruneOffers(now)
	var same []*offer
	for _, other := range s.offers {
		if other.origin == origin && other.state <= offerPresented {
			same = append(same, other)
		}
	}
	sort.Slice(same, func(i, j int) bool { return same[i].opened.Before(same[j].opened) })
	limit := 1
	if origin == "page" {
		limit = maxPageOffers
	}
	for len(same) >= limit {
		same[0].state = offerExpired
		ended = append(ended, same[0])
		same = same[1:]
	}
	s.offers[o.id] = o
	s.mu.Unlock()
	for _, e := range ended {
		e.end()
	}
	return o, s.pairingText(o), nil
}

// pruneOffers forgets offers that ended more than ten minutes ago (the page shows how an offer ended for a
// while). Called with the lock held.
func (s *Server) pruneOffers(now time.Time) {
	for id, o := range s.offers {
		if now.After(o.expires.Add(pairingWindow)) {
			delete(s.offers, id)
			if o.state <= offerPresented {
				o.end()
			}
		}
	}
	if len(s.offers) == 0 {
		s.misses = 0
	}
}

func (s *Server) pairingText(o *offer) string {
	endpoints := append([]string{}, s.cfg.Endpoints...)
	if o.extra != "" {
		known := false
		for _, e := range endpoints {
			known = known || strings.EqualFold(e, o.extra)
		}
		if !known {
			endpoints = append(endpoints, o.extra)
		}
	}
	var viaProxy []string
	for _, e := range s.cfg.WSEndpoints {
		viaProxy = append(viaProxy, e.String())
	}
	raw, _ := json.Marshal(PairingOffer{V: 1, Pin: s.pin, Code: base64.RawURLEncoding.EncodeToString(o.code), Endpoints: endpoints, WS: viaProxy})
	return "browsarr:" + base64.RawURLEncoding.EncodeToString(raw)
}

// closeOffer ends an offer that has not been answered. A phone waiting on it is told the time is up.
func (s *Server) closeOffer(o *offer) {
	s.mu.Lock()
	if o.state <= offerPresented {
		o.state = offerExpired
	}
	s.mu.Unlock()
	o.end()
}

// decideOffer gives the page's answer for a phone that presented the code. fp must be the fingerprint that was
// shown.
func (s *Server) decideOffer(o *offer, fp string, accept bool) bool {
	s.mu.Lock()
	if o.state != offerPresented || !s.now().Before(o.expires) || subtle.ConstantTimeCompare([]byte(fp), []byte(o.candidate.Fingerprint)) != 1 {
		s.mu.Unlock()
		return false
	}
	o.state = offerDeciding
	s.mu.Unlock()
	s.finishOffer(o, accept)
	return true
}

// finishOffer carries out the answer: the phone is enrolled or refused, and every connection waiting on the offer
// hears it. It does not need the phone to be connected: a phone that lost its connection meanwhile (a phone app
// in the background loses its network) comes back with the same key and code and is told.
func (s *Server) finishOffer(o *offer, accept bool) {
	cand := o.candidate
	if !accept {
		s.mu.Lock()
		o.state = offerDenied
		s.mu.Unlock()
		o.end()
		s.audit.Write(store.Entry{Event: "enroll_refused", Remote: o.from.remote.String(), Via: o.from.via, Note: "refused at the " + o.origin})
		return
	}
	name := o.name
	if name == "" {
		name = s.uniqueName(cand.PhoneName)
	}
	dev := store.Device{Fingerprint: cand.Fingerprint, Name: name, Created: s.now().UTC(), LastSeen: s.now().UTC(), Scope: o.scope, Via: o.origin}
	err := s.devices.Add(dev)
	s.mu.Lock()
	if err != nil {
		o.state = offerDenied
	} else {
		o.state, o.device = offerEnrolled, name
	}
	s.mu.Unlock()
	o.end()
	if err == nil {
		s.audit.Write(store.Entry{Event: "enroll", Device: dev.Name, Remote: o.from.remote.String(), Via: o.from.via})
	}
}

// offerOpen reports whether an unknown key may finish the handshake: while a code waits for a phone, and for the
// phone that presented a code and waits for the answer.
func (s *Server) offerOpen(fp string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, o := range s.offers {
		if now.Before(o.expires) && (o.state == offerWaiting || o.state == offerPresented && o.candidate.Fingerprint == fp) {
			return true
		}
	}
	return false
}

// enrolledBy reports whether code is the code of an offer that enrolled fp: a phone that lost its connection
// while it waited asks again after the answer and is told it is in.
func (s *Server) enrolledBy(code []byte, fp string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	hit := 0
	for _, o := range s.offers {
		if o.state == offerEnrolled {
			hit |= subtle.ConstantTimeCompare(code, o.code) & subtle.ConstantTimeCompare([]byte(fp), []byte(o.candidate.Fingerprint))
		}
	}
	return hit == 1
}

// OpenPairing and ClosePairing are the terminal's offer (`browsarr pair`): one at a time.
func (s *Server) OpenPairing(name string, scope []string) (payload string, presented <-chan candidate, decide chan<- bool, expires time.Time, err error) {
	o, text, err := s.openOffer("terminal", name, scope, "")
	if err != nil {
		return "", nil, nil, time.Time{}, err
	}
	// the terminal answers through the channel; the answer is carried out here
	go func() {
		select {
		case accept := <-o.decision:
			s.mu.Lock()
			ok := o.state == offerPresented
			if ok {
				o.state = offerDeciding
			}
			s.mu.Unlock()
			if ok {
				s.finishOffer(o, accept)
			}
		case <-o.done:
		}
	}()
	return text, o.presented, o.decision, o.expires, nil
}

// ClosePairing ends the terminal's offer, used or not. A phone that waits for the terminal's answer is told no.
func (s *Server) ClosePairing() {
	s.mu.Lock()
	var mine []*offer
	for _, o := range s.offers {
		if o.origin == "terminal" && o.state <= offerPresented {
			o.state = offerDenied
			mine = append(mine, o)
		}
	}
	s.mu.Unlock()
	for _, o := range mine {
		o.end()
	}
}

// uniqueName makes the name a phone suggests usable: something when it is empty, and " 2", " 3"... when an active
// device has it already. It stays within the 64 bytes a name may have, cut between characters.
func (s *Server) uniqueName(suggested string) string {
	base := strings.TrimSpace(suggested)
	if base == "" {
		base = "Phone"
	}
	taken := map[string]bool{}
	for _, d := range s.devices.List() {
		if !d.Revoked {
			taken[strings.ToLower(d.Name)] = true
		}
	}
	for n := 1; ; n++ {
		suffix := ""
		if n > 1 {
			suffix = " " + strconv.Itoa(n)
		}
		name := base
		for len(name)+len(suffix) > proto.MaxNameLen {
			_, size := utf8.DecodeLastRuneInString(name)
			name = name[:len(name)-size]
		}
		name = strings.TrimSpace(name) + suffix
		if !taken[strings.ToLower(name)] {
			return name
		}
	}
}

func (s *Server) enroll(ctx context.Context, conn *tls.Conn, raw net.Conn, fp string, req proto.Request, from session) {
	now := s.now()
	s.mu.Lock()
	var hit *offer
	open, again := 0, false
	// every open offer is compared, whichever matches: the time taken says nothing about which one did
	for _, o := range s.offers {
		if !now.Before(o.expires) {
			continue
		}
		switch o.state {
		case offerWaiting:
			open++
			if subtle.ConstantTimeCompare(req.Code, o.code) == 1 {
				hit = o
			}
		case offerPresented, offerDeciding:
			// the same phone (same key) asking again after it lost its connection
			if subtle.ConstantTimeCompare(req.Code, o.code)&subtle.ConstantTimeCompare([]byte(fp), []byte(o.candidate.Fingerprint)) == 1 {
				hit, again = o, true
			}
		}
	}
	if hit == nil {
		var ended []*offer
		if open > 0 {
			s.misses++
			if s.misses >= maxPairingMisses {
				// someone is guessing: every open offer ends, the owner opens a new one
				for _, o := range s.offers {
					if o.state <= offerPresented {
						o.state = offerExpired
						ended = append(ended, o)
					}
				}
				s.misses = 0
			}
		}
		s.mu.Unlock()
		for _, o := range ended {
			o.end()
		}
		s.handshakeFailed(from)
		return
	}
	if !again {
		// the code is spent: whatever the answer, this offer takes no other phone
		hit.state = offerPresented
		hit.candidate = candidate{Fingerprint: fp, PhoneName: req.Name}
		hit.from = from
	}
	s.mu.Unlock()
	if !again {
		hit.presented <- hit.candidate
	}

	// The phone may lose its connection (an app in the background loses its network on recent Android). That
	// ends nothing: the answer is still taken, and the phone asks again with the same key and code.
	gone := make(chan struct{})
	go func() {
		var b [1]byte
		_, _ = conn.Read(b[:])
		close(gone)
	}()
	_ = raw.SetDeadline(hit.expires.Add(5 * time.Second)) // room to tell the phone the time is up
	timer := time.NewTimer(time.Until(hit.expires))
	defer timer.Stop()
	select {
	case <-hit.done:
	case <-timer.C:
	case <-ctx.Done():
	case <-gone:
		return
	}
	s.mu.Lock()
	timedOut := hit.state == offerPresented
	if timedOut {
		hit.state = offerExpired // nobody answered in time
	}
	st := hit.state
	s.mu.Unlock()
	if timedOut {
		hit.end()
		s.audit.Write(store.Entry{Event: "enroll_refused", Remote: from.remote.String(), Via: from.via, Note: "no answer in time at the " + hit.origin})
	}
	switch st {
	case offerEnrolled:
		_, _ = conn.Write([]byte{proto.StatusOK})
	case offerDenied:
		_, _ = conn.Write([]byte{proto.StatusDenied})
	case offerExpired:
		_, _ = conn.Write([]byte{proto.StatusExpired})
	}
}

// pageAddress is the address the page was opened at, as an address for phones: only an IP literal on the https
// port counts (a name was checked against the configured ones and is in the pairing text already).
func pageAddress(host string, via string) string {
	if via != "" {
		return ""
	}
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		h, port = host, "443"
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	addr, err := netip.ParseAddr(h)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return netip.AddrPortFrom(addr.Unmap(), mustPort(port)).String()
}

func mustPort(p string) uint16 {
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 443
	}
	return uint16(n)
}
