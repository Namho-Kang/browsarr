package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/policy"
	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/store"
)

const (
	Version = "0.1.2"

	handshakeTimeout  = 3 * time.Second
	requestTimeout    = 5 * time.Second
	dialTimeout       = 10 * time.Second
	idleTimeout       = 5 * time.Minute
	maxPreAuth        = 256 // peers in the handshake at once
	maxPreAuthPerAddr = 4   // of those, from one address
	maxStreamsPerDev  = 64
	pairingWindow     = 10 * time.Minute
	maxPairingMisses  = 5
	ticketKeyLifetime = 30 * time.Minute
)

// Server is one running Browsarr.
type Server struct {
	cfg     Config
	cert    tls.Certificate
	pin     string
	devices *store.Devices
	audit   *store.Audit
	policy  policy.Policy
	limiter *limiter
	// dial opens the connection to the destination the policy allowed. Tests replace it.
	dial   func(ctx context.Context, dest netip.AddrPort) (net.Conn, error)
	clock  atomic.Pointer[func() time.Time]
	active sync.WaitGroup // connections being handled

	preAuth map[net.Conn]preAuthEntry // connections that have not finished the handshake yet

	mu      sync.Mutex
	streams map[string]map[net.Conn]struct{} // device fingerprint -> its open connections
	pairing *pairing
	failLog struct {
		minute time.Time
		count  int
	}
}

type preAuthEntry struct {
	key   netip.Prefix
	start time.Time
}

type pairing struct {
	code     []byte
	name     string
	scope    []string
	expires  time.Time
	misses   int
	pending  bool
	done     chan struct{} // closed when the window ends for any reason
	once     sync.Once
	offer    chan candidate // to the CLI: a phone presented the code
	decision chan bool      // from the CLI: the owner's answer
}

type candidate struct {
	Fingerprint string
	PhoneName   string
}

func New(cfg Config) (*Server, error) {
	if err := store.CheckDir(cfg.DataDir); err != nil {
		return nil, err
	}
	cert, pin, err := store.LoadIdentity(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	devices, err := store.OpenDevices(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, cert: cert, pin: pin, devices: devices,
		audit:   store.OpenAudit(cfg.DataDir, cfg.LogDays),
		policy:  policy.Policy{Resolver: net.DefaultResolver, Local: localNetworks},
		limiter: newLimiter(),
		preAuth: map[net.Conn]preAuthEntry{},
		streams: map[string]map[net.Conn]struct{}{},
	}
	// the container's own published addresses are never destinations: that would loop back into the container
	s.policy.EndpointNames = map[string]uint16{}
	for _, e := range cfg.Endpoints {
		if ap, err := netip.ParseAddrPort(e); err == nil {
			s.policy.Endpoints = append(s.policy.Endpoints, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		} else if host, port, err := net.SplitHostPort(e); err == nil {
			if n, err := strconv.Atoi(port); err == nil {
				s.policy.EndpointNames[strings.ToLower(host)] = uint16(n)
			}
		}
	}
	clock := time.Now
	s.clock.Store(&clock)
	s.dial = func(ctx context.Context, dest netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", dest.String())
	}
	return s, nil
}

// localNetworks are the networks of the container's own interfaces, read each time they are needed.
func localNetworks() []netip.Prefix {
	var out []netip.Prefix
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(ipnet.IP); ok {
				bits, _ := ipnet.Mask.Size()
				out = append(out, netip.PrefixFrom(addr.Unmap(), bits))
			}
		}
	}
	return out
}

func (s *Server) now() time.Time { return (*s.clock.Load())() }

// Wait returns when every connection that was being handled has ended.
func (s *Server) Wait() { s.active.Wait() }

// Pin is the fingerprint of the container's key that phones pin at pairing.
func (s *Server) Pin() string { return s.pin }

func (s *Server) tlsConfig() *tls.Config {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{s.cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{proto.ALPN},
		// any certificate may be presented: a device is known by its key, not by an issuer
		ClientAuth: tls.RequireAnyClientCert,
		// runs for full and for resumed handshakes, so a revoked device cannot come back through a session ticket
		VerifyConnection: func(cs tls.ConnectionState) error {
			_, _, err := s.identify(cs)
			return err
		},
	}
	s.rotateTicketKeys(cfg, nil)
	return cfg
}

// rotateTicketKeys keeps session tickets short-lived: a ticket is useless after two key lifetimes.
func (s *Server) rotateTicketKeys(cfg *tls.Config, previous *[32]byte) *[32]byte {
	var fresh [32]byte
	if _, err := rand.Read(fresh[:]); err != nil {
		panic(err)
	}
	keys := [][32]byte{fresh}
	if previous != nil {
		keys = append(keys, *previous)
	}
	cfg.SetSessionTicketKeys(keys)
	return &fresh
}

var errRefused = errors.New("refused")

// identify says who is on the other side of a handshake: an enrolled device, or (only while the owner has a
// pairing window open) a new device that may ask to enrol. Everything else is refused inside the handshake.
func (s *Server) identify(cs tls.ConnectionState) (fp string, dev *store.Device, err error) {
	if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != proto.ALPN || len(cs.PeerCertificates) == 0 {
		return "", nil, errRefused
	}
	leaf := cs.PeerCertificates[0]
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return "", nil, errRefused
	}
	fp = store.Fingerprint(leaf)
	if d, ok := s.devices.Active(fp); ok {
		return fp, &d, nil
	}
	if s.pairingOpen() {
		return fp, nil, nil
	}
	return "", nil, errRefused
}

func (s *Server) pairingOpen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pairing != nil && s.now().Before(s.pairing.expires) && !s.pairing.pending
}

// Serve accepts connections until the listener is closed.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	cfg := s.tlsConfig()
	go s.housekeeping(ctx, cfg)
	s.audit.Write(store.Entry{Event: "start", Note: "version " + Version})
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.active.Add(1)
		go func() {
			defer s.active.Done()
			s.handle(ctx, conn, cfg)
		}()
	}
}

func (s *Server) housekeeping(ctx context.Context, cfg *tls.Config) {
	ticket := time.NewTicker(ticketKeyLifetime)
	daily := time.NewTicker(24 * time.Hour)
	defer ticket.Stop()
	defer daily.Stop()
	var previous *[32]byte
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticket.C:
			previous = s.rotateTicketKeys(cfg, previous)
			s.limiter.Sweep()
		case <-daily.C:
			s.audit.Prune(s.now())
		}
	}
}

func remoteAddr(conn net.Conn) netip.Addr {
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		if addr, ok := netip.AddrFromSlice(tcp.IP); ok {
			return addr.Unmap()
		}
	}
	return netip.Addr{}
}

func (s *Server) handle(ctx context.Context, raw net.Conn, cfg *tls.Config) {
	defer raw.Close()
	remote := remoteAddr(raw)
	if remote.IsValid() && s.limiter.Blocked(remote) {
		return
	}
	if !s.admit(raw, remote) {
		return
	}
	conn := tls.Server(raw, cfg)
	_ = raw.SetDeadline(s.now().Add(handshakeTimeout))
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := conn.HandshakeContext(hctx)
	cancel()
	evicted := !s.release(raw)
	if err != nil {
		// a connection that was pushed out to make room is not held against its address: on an address the
		// owner shares with others that would be a way to lock the owner out
		if !evicted {
			s.handshakeFailed(remote)
		}
		return
	}
	fp, dev, err := s.identify(conn.ConnectionState())
	if err != nil {
		s.handshakeFailed(remote)
		return
	}
	_ = raw.SetDeadline(s.now().Add(requestTimeout))
	req, err := proto.ReadRequest(conn)
	if err != nil {
		s.audit.Write(store.Entry{Event: "bad_request", Device: deviceName(dev), Remote: remote.String()})
		return
	}
	if dev == nil {
		// an unknown key gets exactly one thing: an enrolment attempt
		if req.Type != proto.TypeEnroll {
			s.handshakeFailed(remote)
			return
		}
		s.enroll(ctx, conn, raw, fp, req, remote)
		return
	}
	s.devices.Seen(fp, s.now())
	switch req.Type {
	case proto.TypeConnect:
		s.connect(ctx, conn, raw, fp, *dev, req, remote)
	case proto.TypeStatus:
		body, _ := json.Marshal(map[string]any{"version": Version, "scope": s.scopeOf(*dev), "time": s.now().UTC().Format(time.RFC3339)})
		out := make([]byte, 3, 3+len(body))
		out[0] = proto.StatusOK
		binary.BigEndian.PutUint16(out[1:3], uint16(len(body)))
		_, _ = conn.Write(append(out, body...))
	default:
		_, _ = conn.Write([]byte{proto.StatusBadRequest})
	}
}

// admit lets a new connection into the handshake. One address may hold only a few places, and when its places
// (or all places) are taken, the connection that has waited longest gives way to the newcomer. A phone's
// handshake takes a fraction of a second, so connections that just sit there cannot keep the owner out.
func (s *Server) admit(conn net.Conn, remote netip.Addr) bool {
	key := netip.Prefix{}
	if remote.IsValid() {
		key = limitKey(remote)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	same := 0
	var oldest, oldestSame net.Conn
	var oldestStart, oldestSameStart time.Time
	for c, e := range s.preAuth {
		if e.key == key {
			same++
			if oldestSame == nil || e.start.Before(oldestSameStart) {
				oldestSame, oldestSameStart = c, e.start
			}
		}
		if oldest == nil || e.start.Before(oldestStart) {
			oldest, oldestStart = c, e.start
		}
	}
	// refusing the newcomer would let whoever shares the owner's address keep the owner out
	if same >= maxPreAuthPerAddr && oldestSame != nil {
		delete(s.preAuth, oldestSame)
		_ = oldestSame.Close()
	} else if len(s.preAuth) >= maxPreAuth && oldest != nil {
		delete(s.preAuth, oldest)
		_ = oldest.Close()
	}
	s.preAuth[conn] = preAuthEntry{key: key, start: s.now()}
	return true
}

// release takes a connection out of the handshake table and reports whether it was still in it.
func (s *Server) release(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, present := s.preAuth[conn]
	delete(s.preAuth, conn)
	return present
}

func deviceName(dev *store.Device) string {
	if dev == nil {
		return ""
	}
	return dev.Name
}

// handshakeFailed counts the failure against the address. The audit log gets a bounded number of these per
// minute so that a flood cannot fill the disk.
func (s *Server) handshakeFailed(remote netip.Addr) {
	blocked := false
	if remote.IsValid() {
		blocked = s.limiter.Fail(remote)
	}
	s.mu.Lock()
	minute := s.now().Truncate(time.Minute)
	if !minute.Equal(s.failLog.minute) {
		s.failLog.minute, s.failLog.count = minute, 0
	}
	s.failLog.count++
	write := s.failLog.count <= 30
	s.mu.Unlock()
	if write {
		note := ""
		if blocked {
			note = "address blocked for a while"
		}
		s.audit.Write(store.Entry{Event: "handshake_fail", Remote: remote.String(), Note: note})
	}
}

func (s *Server) scopeOf(dev store.Device) []string {
	if len(dev.Scope) > 0 {
		return dev.Scope
	}
	return s.cfg.ScopeText
}

func (s *Server) rulesOf(dev store.Device) []policy.Rule {
	if len(dev.Scope) == 0 {
		return s.cfg.Scope
	}
	var rules []policy.Rule
	for _, text := range dev.Scope {
		r, err := policy.ParseRule(text)
		if err != nil {
			return nil // a scope that cannot be read allows nothing
		}
		rules = append(rules, r)
	}
	return rules
}

func (s *Server) connect(ctx context.Context, conn *tls.Conn, raw net.Conn, fp string, dev store.Device, req proto.Request, remote netip.Addr) {
	destText := net.JoinHostPort(req.Host, itoa(req.Port))
	if !s.track(fp, raw) {
		_, _ = conn.Write([]byte{proto.StatusDenied})
		s.audit.Write(store.Entry{Event: "deny", Device: dev.Name, Dest: destText, Note: "too many open connections"})
		return
	}
	defer s.untrack(fp, raw)

	dest, err := s.policy.Decide(ctx, s.rulesOf(dev), req.Host, req.Port)
	if err != nil {
		status := byte(proto.StatusDenied)
		event := "deny"
		if errors.Is(err, policy.ErrUnresolved) {
			status, event = proto.StatusUnreachable, "unreachable"
		}
		_, _ = conn.Write([]byte{status})
		s.audit.Write(store.Entry{Event: event, Device: dev.Name, Dest: destText, Remote: remote.String()})
		return
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	target, err := s.dial(dctx, dest)
	cancel()
	if err != nil {
		_, _ = conn.Write([]byte{proto.StatusUnreachable})
		s.audit.Write(store.Entry{Event: "unreachable", Device: dev.Name, Dest: destText})
		return
	}
	defer target.Close()
	// the device may have been revoked while the destination was being reached
	if _, ok := s.devices.Active(fp); !ok {
		return
	}
	if _, err := conn.Write([]byte{proto.StatusOK}); err != nil {
		return
	}
	n := pipe(conn, raw, target)
	s.audit.Write(store.Entry{Event: "connect", Device: dev.Name, Dest: destText, Bytes: n})
}

func itoa(port uint16) string {
	if port == 0 {
		return "0"
	}
	var b [5]byte
	i := len(b)
	for port > 0 {
		i--
		b[i] = byte('0' + port%10)
		port /= 10
	}
	return string(b[i:])
}

// pipe copies both ways until one side ends or nothing moves for the idle time. It returns the bytes moved.
func pipe(client *tls.Conn, clientRaw net.Conn, target net.Conn) int64 {
	var total int64
	var mu sync.Mutex
	var wg sync.WaitGroup
	copyOne := func(dst io.Writer, src io.Reader, srcDeadline func(time.Time) error, closeBoth func()) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			_ = srcDeadline(time.Now().Add(idleTimeout))
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
				mu.Lock()
				total += int64(n)
				mu.Unlock()
			}
			if err != nil {
				break
			}
		}
		closeBoth()
	}
	closeBoth := func() {
		_ = clientRaw.Close()
		_ = target.Close()
	}
	wg.Add(2)
	go copyOne(target, client, clientRaw.SetReadDeadline, closeBoth)
	go copyOne(client, target, target.SetReadDeadline, closeBoth)
	wg.Wait()
	return total
}

func (s *Server) track(fp string, conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := s.streams[fp]
	if len(set) >= maxStreamsPerDev {
		return false
	}
	if set == nil {
		set = map[net.Conn]struct{}{}
		s.streams[fp] = set
	}
	set[conn] = struct{}{}
	return true
}

func (s *Server) untrack(fp string, conn net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.streams[fp], conn)
	if len(s.streams[fp]) == 0 {
		delete(s.streams, fp)
	}
}

// Revoke ends a device's access at once: it is marked revoked and every connection it holds is closed.
func (s *Server) Revoke(ref string) (store.Device, error) {
	dev, err := s.devices.Revoke(ref)
	if err != nil {
		return dev, err
	}
	s.cut(dev.Fingerprint)
	s.audit.Write(store.Entry{Event: "revoke", Device: dev.Name})
	return dev, nil
}

func (s *Server) cut(fp string) {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.streams[fp]))
	for c := range s.streams[fp] {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// SetScope changes what a device may reach and closes its open connections so the new scope holds at once.
func (s *Server) SetScope(ref string, scope []string) (store.Device, error) {
	for _, text := range scope {
		if _, err := policy.ParseRule(text); err != nil {
			return store.Device{}, err
		}
	}
	dev, err := s.devices.SetScope(ref, scope)
	if err != nil {
		return dev, err
	}
	s.cut(dev.Fingerprint)
	s.audit.Write(store.Entry{Event: "scope", Device: dev.Name, Note: joinScope(scope)})
	return dev, nil
}

func joinScope(scope []string) string {
	out := ""
	for i, s := range scope {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

// PairingOffer is what the owner's terminal shows as a QR code.
type PairingOffer struct {
	V         int      `json:"v"`
	Pin       string   `json:"pin"`
	Code      string   `json:"code"`
	Endpoints []string `json:"endpoints"`
}

// OpenPairing starts a pairing window. Only one is open at a time; opening a new one cancels the old.
func (s *Server) OpenPairing(name string, scope []string) (payload string, offer <-chan candidate, decide chan<- bool, expires time.Time, err error) {
	for _, text := range scope {
		if _, err := policy.ParseRule(text); err != nil {
			return "", nil, nil, time.Time{}, err
		}
	}
	code := make([]byte, proto.CodeLen)
	if _, err := rand.Read(code); err != nil {
		return "", nil, nil, time.Time{}, err
	}
	p := &pairing{
		code: code, name: name, scope: scope, expires: s.now().Add(pairingWindow),
		offer: make(chan candidate, 1), decision: make(chan bool, 1), done: make(chan struct{}),
	}
	s.mu.Lock()
	previous := s.pairing
	s.pairing = p
	s.mu.Unlock()
	if previous != nil {
		previous.once.Do(func() { close(previous.done) })
	}
	raw, _ := json.Marshal(PairingOffer{V: 1, Pin: s.pin, Code: base64.RawURLEncoding.EncodeToString(code), Endpoints: s.cfg.Endpoints})
	return "browsarr:" + base64.RawURLEncoding.EncodeToString(raw), p.offer, p.decision, p.expires, nil
}

// ClosePairing ends the window, used or not.
func (s *Server) ClosePairing() {
	s.mu.Lock()
	p := s.pairing
	s.pairing = nil
	s.mu.Unlock()
	if p != nil {
		p.once.Do(func() { close(p.done) })
	}
}

func (s *Server) enroll(ctx context.Context, conn *tls.Conn, raw net.Conn, fp string, req proto.Request, remote netip.Addr) {
	s.mu.Lock()
	p := s.pairing
	if p == nil || !s.now().Before(p.expires) || p.pending {
		s.mu.Unlock()
		s.handshakeFailed(remote)
		return
	}
	if subtle.ConstantTimeCompare(req.Code, p.code) != 1 {
		p.misses++
		if p.misses >= maxPairingMisses {
			s.pairing = nil
		}
		s.mu.Unlock()
		s.handshakeFailed(remote)
		return
	}
	// the code is spent: whatever the owner answers, this window takes no second attempt
	p.pending = true
	s.mu.Unlock()

	p.offer <- candidate{Fingerprint: fp, PhoneName: req.Name}
	_ = raw.SetDeadline(p.expires)
	accepted := false
	select {
	case accepted = <-p.decision:
	case <-p.done: // the owner's terminal went away or opened another window: nobody is left to say yes
	case <-time.After(time.Until(p.expires)):
	case <-ctx.Done():
	}
	s.mu.Lock()
	if s.pairing == p {
		s.pairing = nil
	}
	s.mu.Unlock()
	p.once.Do(func() { close(p.done) })
	if !accepted {
		_, _ = conn.Write([]byte{proto.StatusDenied})
		return
	}
	dev := store.Device{Fingerprint: fp, Name: p.name, Created: s.now().UTC(), LastSeen: s.now().UTC(), Scope: p.scope}
	if err := s.devices.Add(dev); err != nil {
		_, _ = conn.Write([]byte{proto.StatusDenied})
		return
	}
	s.audit.Write(store.Entry{Event: "enroll", Device: dev.Name, Remote: remote.String()})
	_, _ = conn.Write([]byte{proto.StatusOK})
}

// Devices and audit access for the control socket.
func (s *Server) Devices() []store.Device  { return s.devices.List() }
func (s *Server) AuditTail(n int) []string { return s.audit.Tail(n) }
func (s *Server) DefaultScope() []string   { return s.cfg.ScopeText }
