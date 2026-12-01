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
// ("Add a phone"). The first phone that presents the code is enrolled at once (0.1.5; the owner's decision: there
// is no step that asks to compare fingerprints). Having the code is the authorisation: it is made only for
// someone logged in on the page or at a terminal on the server, it is 128 random bits, it works once and for ten
// minutes, and at most three are open from the page (one from the terminal). The phone shows up in the page's list
// with its fingerprint, where it can be removed.

type offerState int

const (
	offerWaiting  offerState = iota // no phone has presented the code yet
	offerDeciding                   // a phone presented it and is being enrolled
	offerEnrolled
	offerDenied // the phone could not be enrolled (its key is known already), or the terminal went away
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

	done chan struct{} // closed when the offer ends for any reason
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
		done: make(chan struct{}),
	}
	var ended []*offer
	s.mu.Lock()
	s.pruneOffers(now)
	var same []*offer
	for _, other := range s.offers {
		if other.origin == origin && other.state == offerWaiting {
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
			if o.state == offerWaiting {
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
	if o.state == offerWaiting {
		o.state = offerExpired
	}
	s.mu.Unlock()
	o.end()
}

// enrollOffer enrolls the phone that presented the code, and every connection waiting on the offer hears it. It
// does not need the phone to be connected: a phone that lost its connection meanwhile (a phone app in the
// background loses its network) comes back with the same key and code and is told.
func (s *Server) enrollOffer(o *offer) {
	cand := o.candidate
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
	where := "on the page"
	if o.origin == "terminal" {
		where = "at the terminal"
	}
	if err == nil {
		s.audit.Write(store.Entry{Event: "enroll", Device: dev.Name, Remote: o.from.remote.String(), Via: o.from.via,
			Note: "fingerprint " + cand.Fingerprint + ", code made " + where})
	} else {
		s.audit.Write(store.Entry{Event: "enroll_refused", Remote: o.from.remote.String(), Via: o.from.via, Note: err.Error()})
	}
}

// offerOpen reports whether an unknown key may finish the handshake: while a code waits for a phone, and for the
// phone that presented a code while it is being enrolled.
func (s *Server) offerOpen(fp string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for _, o := range s.offers {
		if now.Before(o.expires) && (o.state == offerWaiting || o.state == offerDeciding && o.candidate.Fingerprint == fp) {
			return true
		}
	}
	return false
}

// enrolledBy reports whether code is the code of an offer that enrolled fp: a phone that lost its connection
// before it heard the result asks again and is told it is in.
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

// OpenPairing and ClosePairing are the terminal's offer (`browsarr pair`): one at a time. The offer's done is
// closed when it ends: a phone was enrolled, or it was ended.
func (s *Server) OpenPairing(name string, scope []string) (payload string, o *offer, expires time.Time, err error) {
	o, text, err := s.openOffer("terminal", name, scope, "")
	if err != nil {
		return "", nil, time.Time{}, err
	}
	s.audit.Write(store.Entry{Event: "offer", Note: "a phone may be added for ten minutes (terminal)"})
	return text, o, o.expires, nil
}

// result is how the offer ended: the enrolled device's name, or "".
func (s *Server) result(o *offer) (state offerState, device string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return o.state, o.device
}

// ClosePairing ends the terminal's offer if no phone used it.
func (s *Server) ClosePairing() {
	s.mu.Lock()
	var mine []*offer
	for _, o := range s.offers {
		if o.origin == "terminal" && o.state == offerWaiting {
			o.state = offerExpired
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
		case offerDeciding:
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
					if o.state == offerWaiting {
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
		// the code is spent: this offer takes no other phone
		hit.state = offerDeciding
		hit.candidate = candidate{Fingerprint: fp, PhoneName: req.Name}
		hit.from = from
	}
	s.mu.Unlock()
	if !again {
		s.enrollOffer(hit)
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	select {
	case <-hit.done:
	case <-ctx.Done():
		return
	}
	s.mu.Lock()
	st := hit.state
	s.mu.Unlock()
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
