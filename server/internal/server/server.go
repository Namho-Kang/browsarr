package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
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
	Version = "0.1.7"

	handshakeTimeout  = 3 * time.Second
	requestTimeout    = 5 * time.Second
	dialTimeout       = 10 * time.Second
	idleTimeout       = 5 * time.Minute
	maxPreAuth        = 256 // peers in the handshake at once
	maxPreAuthPerAddr = 4   // of those, from one address
	// of those, connections that came through a reverse proxy. They all come from the proxy's address, so they
	// share places, and however many arrive they cannot take the places of the plain port.
	maxPreAuthShared  = 64
	wsPingInterval    = 25 * time.Second
	maxStreamsPerDev  = 64
	pairingWindow     = 10 * time.Minute
	maxPairingMisses  = 5
	maxPageOffers     = 3 // offers opened on the web page at once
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
	dial func(ctx context.Context, dest netip.AddrPort) (net.Conn, error)
	// probe is one connection attempt of the search of the network. Tests replace it.
	probe    func(ctx context.Context, dest netip.AddrPort, timeout time.Duration) probeResult
	searches *searchGate
	clock    atomic.Pointer[func() time.Time]
	tls      *tls.Config    // the app protocol: browsarr/1, a client certificate required
	webTLS   *tls.Config    // a browser: no client certificate asked, http/1.1
	keep     sync.Once      // housekeeping runs once, whichever listener starts first
	ping     time.Duration  // between two pings on a connection that came through a reverse proxy
	active   sync.WaitGroup // connections being handled

	preAuth map[net.Conn]preAuthEntry // connections that have not finished the handshake yet

	mu       sync.Mutex
	streams  map[string]map[net.Conn]struct{} // device fingerprint -> its open connections
	offers   map[string]*offer                // open and recently ended pairing offers, by id
	misses   int                              // wrong pairing codes while offers were open
	web      *webState                        // the web page; nil when it is off
	accounts *store.Accounts
	failLog  struct {
		minute time.Time
		count  int
	}
}

type preAuthEntry struct {
	key   admitKey
	start time.Time
}

// admitKey says whose place in the handshake a connection takes: an address's, or (shared) the common places
// of all connections that came through a reverse proxy.
type admitKey struct {
	addr   netip.Prefix
	shared bool
}

func keyOf(remote netip.Addr) admitKey {
	if !remote.IsValid() {
		return admitKey{}
	}
	return admitKey{addr: limitKey(remote)}
}

// session is what is known about a connection before its TLS handshake.
type session struct {
	remote netip.Addr // the address the connection came from; for the proxy listener, the proxy's
	// counted says whether failures are held against remote. Never for the proxy: its failures are
	// everybody's, and holding them against its address would let one stranger lock every phone out.
	counted bool
	via     string // "" for the plain port, "proxy" for the reverse proxy listener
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
		audit:    store.OpenAudit(cfg.DataDir, cfg.LogDays),
		policy:   policy.Policy{Resolver: net.DefaultResolver, Local: localNetworks},
		limiter:  newLimiter(),
		probe:    probeTCP,
		searches: newSearchGate(),
		preAuth:  map[net.Conn]preAuthEntry{},
		streams:  map[string]map[net.Conn]struct{}{},
		offers:   map[string]*offer{},
	}
	if s.accounts, err = store.OpenAccounts(cfg.DataDir); err != nil {
		return nil, err
	}
	// the container's own published addresses are never destinations: that would loop back into the container
	s.policy.EndpointNames = map[string][]uint16{}
	own := func(host string, port uint16) {
		if addr, err := netip.ParseAddr(host); err == nil {
			s.policy.Endpoints = append(s.policy.Endpoints, netip.AddrPortFrom(addr.Unmap(), port))
		} else {
			host = strings.ToLower(host)
			s.policy.EndpointNames[host] = append(s.policy.EndpointNames[host], port)
		}
	}
	for _, e := range cfg.Endpoints {
		if host, port, err := net.SplitHostPort(e); err == nil {
			if n, err := strconv.Atoi(port); err == nil {
				own(host, uint16(n))
			}
		}
	}
	for _, e := range cfg.WSEndpoints {
		own(e.Host, e.Port)
	}
	s.ping = wsPingInterval
	s.tls = s.tlsConfig()
	s.webTLS = &tls.Config{
		Certificates:           []tls.Certificate{s.cert},
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"http/1.1"},
		ClientAuth:             tls.NoClientCert,
		SessionTicketsDisabled: true,
	}
	clock := time.Now
	s.clock.Store(&clock)
	s.dial = func(ctx context.Context, dest netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, "tcp", dest.String())
	}
	return s, nil
}

// frontFor is what a listener hands to tls.Server for one connection: the app's handshake or the page's, by what
// the client offers. *web tells afterwards which one it was.
func (s *Server) frontFor(web *bool) *tls.Config {
	return &tls.Config{
		// The app always offers browsarr/1 and gets exactly the handshake it got before 0.1.4. Everything else is
		// a browser and gets the web page, never a request for a client certificate. With the page off, nothing
		// changes from before 0.1.4: a browser fails the handshake.
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			for _, p := range hello.SupportedProtos {
				if p == proto.ALPN {
					return s.tls, nil
				}
			}
			if s.webOn() {
				*web = true
				return s.webTLS, nil
			}
			return s.tls, nil
		},
	}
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
	if s.offerOpen(fp) {
		return fp, nil, nil
	}
	return "", nil, errRefused
}

// Serve accepts connections on the plain port until the listener is closed.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.audit.Write(store.Entry{Event: "start", Note: "version " + Version})
	return s.accept(ctx, ln, s.handle)
}

func (s *Server) accept(ctx context.Context, ln net.Listener, handle func(context.Context, net.Conn)) error {
	s.keep.Do(func() { go s.housekeeping(ctx, s.tls) })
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
			handle(ctx, conn)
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

// handle is a connection on the plain port.
func (s *Server) handle(ctx context.Context, raw net.Conn) {
	remote := remoteAddr(raw)
	if remote.IsValid() && s.limiter.Blocked(remote) {
		raw.Close()
		return
	}
	s.admit(raw, keyOf(remote))
	if !s.serve(ctx, raw, raw, session{remote: remote, counted: remote.IsValid()}) {
		raw.Close()
	}
}

// serve runs the TLS handshake and the one request of a connection that has a place in the handshake table.
// raw carries the TLS bytes; slot is the connection the place was given to (the same one on the plain port,
// the TCP connection under the WebSocket on the reverse proxy listener).
// It reports whether the connection was handed to the web page, which then owns it.
func (s *Server) serve(ctx context.Context, raw, slot net.Conn, from session) (handed bool) {
	remote := from.remote
	web := false
	cfg := s.frontFor(&web)
	if from.via != "" {
		// inside a reverse proxy's WebSocket only the app protocol runs; the page has its own way through the proxy
		cfg = s.tls
	}
	conn := tls.Server(raw, cfg)
	_ = raw.SetDeadline(s.now().Add(handshakeTimeout))
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err := conn.HandshakeContext(hctx)
	cancel()
	evicted := !s.release(slot)
	if err != nil {
		// A browser ends the handshake when it does not trust the container's own certificate, and opens spare
		// connections it may drop: that is no reason to slow its address down (the app on it would wait too).
		// A connection that was pushed out to make room is not held against its address either: on an address
		// the owner shares with others that would be a way to lock the owner out.
		if !evicted && !web {
			s.handshakeFailed(from)
		}
		return false
	}
	if conn.ConnectionState().NegotiatedProtocol != proto.ALPN && from.via == "" && s.webOn() {
		// a browser on the https port: the TLS session is handed to the web page
		_ = raw.SetDeadline(time.Time{})
		s.web.take(conn, from)
		return true
	}
	fp, dev, err := s.identify(conn.ConnectionState())
	if err != nil {
		s.handshakeFailed(from)
		return false
	}
	_ = raw.SetDeadline(s.now().Add(requestTimeout))
	req, err := proto.ReadRequest(conn)
	if err != nil {
		s.audit.Write(store.Entry{Event: "bad_request", Device: deviceName(dev), Remote: remote.String(), Via: from.via})
		return false
	}
	if dev == nil {
		// an unknown key gets exactly one thing: an enrolment attempt
		if req.Type != proto.TypeEnroll {
			s.handshakeFailed(from)
			return false
		}
		s.enroll(ctx, conn, raw, fp, req, from)
		return false
	}
	s.devices.Seen(fp, s.now())
	switch req.Type {
	case proto.TypeConnect:
		s.connect(ctx, conn, raw, fp, *dev, req, from)
	case proto.TypeEnroll:
		// a phone that lost its connection while it waited, asking again after it was let in
		if s.enrolledBy(req.Code, fp) {
			_, _ = conn.Write([]byte{proto.StatusOK})
		} else {
			_, _ = conn.Write([]byte{proto.StatusBadRequest})
		}
	case proto.TypeSearch:
		s.search(ctx, conn, raw, fp, *dev, req, from)
	case proto.TypeStatus:
		// "search": this container answers SEARCH (0.1.6); the number is the version of that answer
		body, _ := json.Marshal(map[string]any{"version": Version, "scope": s.scopeOf(*dev), "time": s.now().UTC().Format(time.RFC3339), "search": 1})
		out := make([]byte, 3, 3+len(body))
		out[0] = proto.StatusOK
		binary.BigEndian.PutUint16(out[1:3], uint16(len(body)))
		_, _ = conn.Write(append(out, body...))
	default:
		_, _ = conn.Write([]byte{proto.StatusBadRequest})
	}
	return false
}

// admit lets a new connection into the handshake. One address may hold only a few places, and when its places
// (or all places) are taken, the connection that has waited longest gives way to the newcomer. A phone's
// handshake takes a fraction of a second, so connections that just sit there cannot keep the owner out.
func (s *Server) admit(conn net.Conn, key admitKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.makeRoom(key)
	s.preAuth[conn] = preAuthEntry{key: key, start: s.now()}
}

// makeRoom closes the connection that has waited longest when the places of key, or all places, are taken.
// Called with the lock held.
func (s *Server) makeRoom(key admitKey) {
	limit := maxPreAuthPerAddr
	if key.shared {
		limit = maxPreAuthShared
	}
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
	if same >= limit && oldestSame != nil {
		delete(s.preAuth, oldestSame)
		_ = oldestSame.Close()
	} else if len(s.preAuth) >= maxPreAuth && oldest != nil {
		delete(s.preAuth, oldest)
		_ = oldest.Close()
	}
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
func (s *Server) handshakeFailed(from session) {
	remote := from.remote
	blocked := false
	if from.counted && remote.IsValid() {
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
		s.audit.Write(store.Entry{Event: "handshake_fail", Remote: remote.String(), Note: note, Via: from.via})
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

func (s *Server) connect(ctx context.Context, conn *tls.Conn, raw net.Conn, fp string, dev store.Device, req proto.Request, from session) {
	remote := from.remote
	destText := net.JoinHostPort(req.Host, itoa(req.Port))
	if !s.track(fp, raw) {
		_, _ = conn.Write([]byte{proto.StatusDenied})
		s.audit.Write(store.Entry{Event: "deny", Device: dev.Name, Dest: destText, Note: "too many open connections", Via: from.via})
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
		s.audit.Write(store.Entry{Event: event, Device: dev.Name, Dest: destText, Remote: remote.String(), Via: from.via})
		return
	}
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	target, err := s.dial(dctx, dest)
	cancel()
	if err != nil {
		_, _ = conn.Write([]byte{proto.StatusUnreachable})
		s.audit.Write(store.Entry{Event: "unreachable", Device: dev.Name, Dest: destText, Via: from.via})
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
	// The time limit of the request ends here. Left in place it would also end every write to the phone a few
	// seconds into the tunnel (and, through a reverse proxy, the pings that keep a quiet tunnel open). From now
	// on pipe sets the limit: the idle time, before each read.
	_ = raw.SetDeadline(time.Time{})
	n := pipe(conn, raw, target)
	s.audit.Write(store.Entry{Event: "connect", Device: dev.Name, Dest: destText, Bytes: n, Via: from.via})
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

// Devices and audit access for the control socket.
func (s *Server) Devices() []store.Device  { return s.devices.List() }
func (s *Server) AuditTail(n int) []string { return s.audit.Tail(n) }
func (s *Server) DefaultScope() []string   { return s.cfg.ScopeText }
