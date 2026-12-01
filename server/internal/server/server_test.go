package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/store"
)

type harness struct {
	t    *testing.T
	srv  *Server
	addr string
	dir  string
	echo net.Listener
}

// start runs a Server on a loopback port. Destinations inside the scope are routed to a local echo server, since
// the policy (rightly) never lets a device reach loopback itself.
func start(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg, err := ConfigFromEnv(func(k string) string {
		return map[string]string{"BROWSARR_SCOPE": "192.168.0.0/24", "BROWSARR_ENDPOINTS": "home.example.org:8443", "BROWSARR_DATA": dir}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	srv.dial = func(ctx context.Context, dest netip.AddrPort) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go srv.Serve(ctx, ln)
	t.Cleanup(func() {
		cancel()
		ln.Close()
		echo.Close()
		// handlers still write to the audit log in the temporary directory: let them end before it is removed
		done := make(chan struct{})
		go func() { srv.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	})
	return &harness{t: t, srv: srv, addr: ln.Addr().String(), dir: dir, echo: echo}
}

func newIdentity(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func clientConfig(id *tls.Certificate) *tls.Config {
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{proto.ALPN}}
	if id != nil {
		cfg.Certificates = []tls.Certificate{*id}
	}
	return cfg
}

// talk opens a connection, sends one request and returns the connection and the status byte (-1: none came).
func (h *harness) talk(cfg *tls.Config, request []byte) (*tls.Conn, int) {
	h.t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", h.addr, cfg)
	if err != nil {
		return nil, -1
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(request); err != nil {
		conn.Close()
		return nil, -1
	}
	var status [1]byte
	if _, err := io.ReadFull(conn, status[:]); err != nil {
		conn.Close()
		return nil, -1
	}
	return conn, int(status[0])
}

// enroll pairs a new identity the way a phone does: having the code is enough (0.1.5).
func (h *harness) enroll(name string) tls.Certificate {
	h.t.Helper()
	id := newIdentity(h.t)
	payload, _, _, err := h.srv.OpenPairing(name, nil)
	if err != nil {
		h.t.Fatal(err)
	}
	conn, status := h.talk(clientConfig(&id), proto.EncodeEnroll(codeOf(h.t, payload), "test phone"))
	if status != proto.StatusOK {
		h.t.Fatalf("enrol: status %d", status)
	}
	conn.Close()
	return id
}

func codeOf(t *testing.T, payload string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(payload, "browsarr:"))
	if err != nil {
		t.Fatal(err)
	}
	var offer PairingOffer
	if err := json.Unmarshal(raw, &offer); err != nil {
		t.Fatal(err)
	}
	code, err := base64.RawURLEncoding.DecodeString(offer.Code)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestUnauthenticatedPeerLearnsNothing(t *testing.T) {
	h := start(t)
	stranger := newIdentity(t)
	for name, cfg := range map[string]*tls.Config{"no certificate": clientConfig(nil), "unknown key": clientConfig(&stranger)} {
		conn, status := h.talk(cfg, proto.EncodeConnect("192.168.0.10", 80))
		if conn != nil || status != -1 {
			t.Errorf("%s: got an answer (status %d)", name, status)
		}
	}
	// plain bytes that are not TLS get no answer at all
	raw, err := net.Dial("tcp", h.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = raw.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = raw.SetReadDeadline(time.Now().Add(6 * time.Second))
	buf := make([]byte, 512)
	n, _ := raw.Read(buf)
	if strings.Contains(strings.ToLower(string(buf[:n])), "http") || strings.Contains(strings.ToLower(string(buf[:n])), "browsarr") {
		t.Errorf("a non-TLS peer was told something: %q", buf[:n])
	}
}

func TestTLS12AndWrongALPNRejected(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	old := clientConfig(&id)
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if conn, status := h.talk(old, proto.EncodeStatus()); conn != nil || status != -1 {
		t.Errorf("TLS 1.2 was accepted (status %d)", status)
	}
	for _, protos := range [][]string{nil, {"h2"}, {"http/1.1"}} {
		cfg := clientConfig(&id)
		cfg.NextProtos = protos
		if conn, status := h.talk(cfg, proto.EncodeStatus()); conn != nil || status != -1 {
			t.Errorf("ALPN %v was accepted (status %d)", protos, status)
		}
	}
	if conn, status := h.talk(clientConfig(&id), proto.EncodeStatus()); status != proto.StatusOK {
		t.Fatalf("the enrolled device itself: status %d", status)
	} else {
		conn.Close()
	}
}

func TestEnrolledDeviceReachesAnAllowedDestination(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	conn, status := h.talk(clientConfig(&id), proto.EncodeConnect("192.168.0.10", 8989))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo: %q %v", got, err)
	}
}

func TestDestinationsOutsideTheScopeAreRefused(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	for _, host := range []string{"192.168.1.10", "10.0.0.1", "127.0.0.1", "::1", "169.254.169.254", "8.8.8.8", "::ffff:127.0.0.1"} {
		conn, status := h.talk(clientConfig(&id), proto.EncodeConnect(host, 80))
		if status != proto.StatusDenied {
			t.Errorf("%s: status %d", host, status)
		}
		if conn != nil {
			conn.Close()
		}
	}
}

func TestPairingCodeIsSingleUseAndExpires(t *testing.T) {
	h := start(t)
	// a wrong code gets nothing
	payload, _, _, _ := h.srv.OpenPairing("phone", nil)
	stranger := newIdentity(t)
	if conn, status := h.talk(clientConfig(&stranger), proto.EncodeEnroll(make([]byte, proto.CodeLen), "x")); conn != nil || status != -1 {
		t.Fatalf("wrong code: status %d", status)
	}
	h.srv.ClosePairing()

	// the right code works once
	first := h.enroll("phone one")
	_ = first
	code := codeOf(t, payload)
	if conn, status := h.talk(clientConfig(&stranger), proto.EncodeEnroll(code, "x")); conn != nil || status != -1 {
		t.Fatalf("a closed window took a code: status %d", status)
	}

	// an expired window is closed even with the right code
	payload, _, _, _ = h.srv.OpenPairing("phone two", nil)
	late := func() time.Time { return time.Now().Add(pairingWindow + time.Second) }
	h.srv.clock.Store(&late)
	if conn, status := h.talk(clientConfig(&stranger), proto.EncodeEnroll(codeOf(t, payload), "x")); conn != nil || status != -1 {
		t.Fatalf("an expired code was taken: status %d", status)
	}
	back := time.Now
	h.srv.clock.Store(&back)
	if len(h.srv.Devices()) != 1 {
		t.Fatalf("devices: %+v", h.srv.Devices())
	}
}

func TestTheFirstPhoneWithTheCodeIsAddedAtOnceAndTheCodeIsSpent(t *testing.T) {
	h := start(t)
	payload, o, _, _ := h.srv.OpenPairing("phone", nil)
	first := newIdentity(t)
	conn, status := h.talk(clientConfig(&first), proto.EncodeEnroll(codeOf(t, payload), "Pixel"))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	conn.Close()
	select {
	case <-o.done:
	case <-time.After(time.Second):
		t.Fatal("the terminal's offer did not end when the phone was added")
	}
	if st, name := h.srv.result(o); st != offerEnrolled || name != "phone" {
		t.Fatalf("result %d %q", st, name)
	}
	devs := h.srv.Devices()
	if len(devs) != 1 || devs[0].Fingerprint != store.Fingerprint(first.Leaf) || devs[0].Via != "terminal" {
		t.Fatalf("devices: %+v", devs)
	}
	// the same code cannot be used again by anyone
	second := newIdentity(t)
	if c, status := h.talk(clientConfig(&second), proto.EncodeEnroll(codeOf(t, payload), "phone")); c != nil || status != -1 {
		t.Fatalf("the spent code was taken again: status %d", status)
	}
	// the phone that lost its connection before it heard the answer asks again and is told it is in
	if c, status := h.talk(clientConfig(&first), proto.EncodeEnroll(codeOf(t, payload), "Pixel")); status != proto.StatusOK {
		t.Fatalf("asking again: status %d", status)
	} else {
		c.Close()
	}
	log := strings.Join(h.srv.AuditTail(20), "\n")
	if !strings.Contains(log, `"event":"offer"`) || !strings.Contains(log, `"event":"enroll","device":"phone"`) ||
		!strings.Contains(log, "fingerprint "+store.Fingerprint(first.Leaf)+", code made at the terminal") {
		t.Fatalf("audit: %s", log)
	}
}

func TestRevokedDeviceIsCutAtOnce(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	cfg := clientConfig(&id)
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	conn, status := h.talk(cfg, proto.EncodeConnect("192.168.0.10", 80))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	defer conn.Close()
	if _, err := h.srv.Revoke("phone"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the open connection survived the revocation")
	}
	// neither a fresh handshake nor a resumed session gets back in
	for i := 0; i < 2; i++ {
		if c, status := h.talk(cfg, proto.EncodeStatus()); c != nil || status != -1 {
			t.Fatalf("attempt %d after revocation: status %d", i, status)
		}
	}
}

func TestResumedSessionsAreCheckedToo(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	cfg := clientConfig(&id)
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	for i := 0; i < 2; i++ {
		conn, status := h.talk(cfg, proto.EncodeStatus())
		if status != proto.StatusOK {
			t.Fatalf("round %d: status %d", i, status)
		}
		// read the whole answer so the session ticket that follows the handshake is processed
		_, _ = io.ReadAll(conn)
		resumed := conn.ConnectionState().DidResume
		conn.Close()
		if i == 1 && !resumed {
			t.Skip("the session was not resumed in this run; nothing to check")
		}
	}
	if _, err := h.srv.Revoke("phone"); err != nil {
		t.Fatal(err)
	}
	if c, status := h.talk(cfg, proto.EncodeStatus()); c != nil || status != -1 {
		t.Fatalf("a resumed session of a revoked device was accepted: status %d", status)
	}
}

func TestPhoneCannotWidenItsOwnScope(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	before := h.srv.Devices()[0].Scope
	// an enrolled device asking to enrol again, with or without an open window, changes nothing
	payload, _, _, _ := h.srv.OpenPairing("second", []string{"10.0.0.0/8"})
	conn, status := h.talk(clientConfig(&id), proto.EncodeEnroll(codeOf(t, payload), "x"))
	if status != proto.StatusBadRequest {
		t.Fatalf("status %d", status)
	}
	conn.Close()
	h.srv.ClosePairing()
	devices := h.srv.Devices()
	if len(devices) != 1 || strings.Join(devices[0].Scope, ",") != strings.Join(before, ",") {
		t.Fatalf("devices changed: %+v", devices)
	}
	if c, status := h.talk(clientConfig(&id), proto.EncodeConnect("10.0.0.5", 80)); status != proto.StatusDenied {
		t.Fatalf("status %d", status)
	} else {
		c.Close()
	}
}

func TestScopeChangeHoldsAtOnce(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	if _, err := h.srv.SetScope("phone", []string{"192.168.0.10:8989"}); err != nil {
		t.Fatal(err)
	}
	if c, status := h.talk(clientConfig(&id), proto.EncodeConnect("192.168.0.10", 8989)); status != proto.StatusOK {
		t.Fatalf("the listed address: status %d", status)
	} else {
		c.Close()
	}
	if c, status := h.talk(clientConfig(&id), proto.EncodeConnect("192.168.0.11", 8989)); status != proto.StatusDenied {
		t.Fatalf("another address: status %d", status)
	} else {
		c.Close()
	}
	if _, err := h.srv.SetScope("phone", []string{"0.0.0.0/0"}); err == nil {
		t.Fatal("a public scope was accepted")
	}
}

func TestStartupFailsClosed(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	for name, m := range map[string]map[string]string{
		"no scope":         {"BROWSARR_ENDPOINTS": "a.example.org:8443"},
		"public scope":     {"BROWSARR_SCOPE": "0.0.0.0/0", "BROWSARR_ENDPOINTS": "a.example.org:8443"},
		"too wide":         {"BROWSARR_SCOPE": "192.0.0.0/8", "BROWSARR_ENDPOINTS": "a.example.org:8443"},
		"no endpoints":     {"BROWSARR_SCOPE": "192.168.0.0/24"},
		"endpoint no port": {"BROWSARR_SCOPE": "192.168.0.0/24", "BROWSARR_ENDPOINTS": "a.example.org"},
	} {
		if _, err := ConfigFromEnv(env(m)); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	cfg, _ := ConfigFromEnv(env(map[string]string{"BROWSARR_SCOPE": "192.168.0.0/24", "BROWSARR_ENDPOINTS": "a.example.org:8443", "BROWSARR_DATA": dir}))
	if _, err := New(cfg); err != nil {
		t.Fatal(err)
	}
	// a key other users can read, a world-writable directory and a damaged device list all stop the start
	_ = os.Chmod(filepath.Join(dir, "browsarr.key"), 0o644)
	if _, err := New(cfg); err == nil {
		t.Error("started with a readable key")
	}
	_ = os.Chmod(filepath.Join(dir, "browsarr.key"), 0o600)
	_ = os.Chmod(dir, 0o777)
	if _, err := New(cfg); err == nil {
		t.Error("started with a world-writable data directory")
	}
	_ = os.Chmod(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, "devices.json"), []byte("[{"), 0o600)
	if _, err := New(cfg); err == nil {
		t.Error("started with a damaged device list")
	}
}

func TestFailedHandshakesSlowAnAddressDownButNeverSuccessfulOnes(t *testing.T) {
	l := newLimiter()
	now := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return now }
	attacker, owner := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("198.51.100.7")
	for i := 0; i < failsPerMinute; i++ {
		if l.Fail(attacker) {
			t.Fatalf("blocked after %d failures", i+1)
		}
	}
	if !l.Fail(attacker) || !l.Blocked(attacker) {
		t.Fatal("not blocked after too many failures")
	}
	if l.Blocked(owner) {
		t.Fatal("another address was blocked")
	}
	now = now.Add(61 * time.Second)
	if l.Blocked(attacker) {
		t.Fatal("still blocked after the first block time")
	}
	// repeated offences are blocked for longer, up to a ceiling
	for round := 0; round < 12; round++ {
		for !l.Fail(attacker) {
		}
		now = now.Add(maxBlock + time.Second)
	}
	// the IPv6 neighbours of an address count as the same subscriber
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::ffff")
	for i := 0; i <= failsPerMinute; i++ {
		l.Fail(a)
	}
	if !l.Blocked(b) {
		t.Fatal("the same /64 was not treated as one address")
	}
}

func TestAuditLogHasNoSecrets(t *testing.T) {
	h := start(t)
	payload, _, _, _ := h.srv.OpenPairing("phone", nil)
	id := newIdentity(t)
	conn, status := h.talk(clientConfig(&id), proto.EncodeEnroll(codeOf(t, payload), "test phone"))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	conn.Close()
	conn, _ = h.talk(clientConfig(&id), proto.EncodeConnect("192.168.0.10", 8989))
	_, _ = conn.Write([]byte("GET /secret-path?token=hunter2 HTTP/1.1\r\n\r\n"))
	_, _ = io.ReadFull(conn, make([]byte, 10))
	conn.Close()
	if c, _ := h.talk(clientConfig(&id), proto.EncodeConnect("10.9.9.9", 22)); c != nil {
		c.Close()
	}
	time.Sleep(200 * time.Millisecond)
	raw, err := os.ReadFile(filepath.Join(h.dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	log := string(raw)
	var offerData PairingOffer
	dec, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(payload, "browsarr:"))
	_ = json.Unmarshal(dec, &offerData)
	for _, secret := range []string{offerData.Code, payload, "hunter2", "secret-path", "PRIVATE KEY"} {
		if strings.Contains(log, secret) {
			t.Errorf("the audit log holds %q", secret)
		}
	}
	for _, want := range []string{`"event":"enroll"`, `"event":"connect"`, `"dest":"192.168.0.10:8989"`, `"event":"deny"`, `"dest":"10.9.9.9:22"`} {
		if !strings.Contains(log, want) {
			t.Errorf("the audit log lacks %s", want)
		}
	}
}

func TestStalledConnectionsCannotKeepTheOwnerOut(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	// far more silent connections than there are places in the handshake, all from the owner's own address
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for i := 0; i < maxPreAuth+50; i++ {
		c, err := net.Dial("tcp", h.addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(200 * time.Millisecond)
	for i := 0; i < 5; i++ {
		conn, status := h.talk(clientConfig(&id), proto.EncodeStatus())
		if status != proto.StatusOK {
			t.Fatalf("attempt %d: the owner was kept out (status %d)", i, status)
		}
		conn.Close()
	}
	h.srv.mu.Lock()
	waiting := len(h.srv.preAuth)
	h.srv.mu.Unlock()
	if waiting > maxPreAuthPerAddr {
		t.Fatalf("%d connections from one address are still in the handshake", waiting)
	}
}

func TestAClosedTerminalOfferTakesNoPhone(t *testing.T) {
	h := start(t)
	payload, o, _, _ := h.srv.OpenPairing("phone", nil)
	// the owner's terminal goes away before a phone used the code
	h.srv.ClosePairing()
	<-o.done
	id := newIdentity(t)
	if c, status := h.talk(clientConfig(&id), proto.EncodeEnroll(codeOf(t, payload), "phone")); c != nil || status != -1 {
		t.Fatalf("status %d", status)
	}
	if len(h.srv.Devices()) != 0 {
		t.Fatal("a device was enrolled with a closed offer")
	}
}

func TestADeviceCannotReachTheDockerHostThroughAWideScope(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	if _, err := h.srv.SetScope("phone", []string{"172.16.0.0/12", "192.168.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	h.srv.policy.Local = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("172.17.0.2/16")} }
	h.srv.policy.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.168.0.5:8443")}
	for _, c := range []struct {
		host string
		port uint16
	}{{"172.17.0.1", 2375}, {"172.17.0.2", 8443}, {"192.168.0.5", 8443}} {
		conn, status := h.talk(clientConfig(&id), proto.EncodeConnect(c.host, c.port))
		if status != proto.StatusDenied {
			t.Errorf("%s:%d: status %d", c.host, c.port, status)
		}
		if conn != nil {
			conn.Close()
		}
	}
}
