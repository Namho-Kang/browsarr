package server

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/store"
	"github.com/Namho-Kang/browsarr/server/internal/testclient"
	"github.com/Namho-Kang/browsarr/server/internal/ws"
)

// startWS is start with the reverse proxy listener on as well. The test plays the proxy: it connects to the
// listener the way Nginx Proxy Manager does after it has taken its own https off.
func startWS(t *testing.T, env map[string]string) (*harness, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	all := map[string]string{"BROWSARR_SCOPE": "192.168.0.0/24", "BROWSARR_DATA": dir, "BROWSARR_WS_LISTEN": "127.0.0.1:8080",
		"BROWSARR_ENDPOINTS": "home.example.org:8443,wss://browsarr.example.org"}
	for k, v := range env {
		all[k] = v
	}
	cfg, err := ConfigFromEnv(func(k string) string { return all[k] })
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
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if all["BROWSARR_WEB"] != "" {
		// the web page is on only when a test asks for it, so the tests from before it keep testing the same thing
		if err := srv.StartWeb(ctx); err != nil {
			cancel()
			t.Fatal(err)
		}
	}
	go srv.Serve(ctx, plain)
	go srv.ServeWS(ctx, proxied)
	t.Cleanup(func() {
		cancel()
		plain.Close()
		proxied.Close()
		echo.Close()
		done := make(chan struct{})
		go func() { srv.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	})
	return &harness{t: t, srv: srv, addr: plain.Addr().String(), dir: dir, echo: echo}, proxied.Addr().String()
}

// upgrade opens a WebSocket on the reverse proxy listener. extra are more header lines.
func upgrade(t *testing.T, addr, path string, extra ...string) (*testclient.WSConn, error) {
	t.Helper()
	tcp, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = tcp.SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := testclient.UpgradeWith(tcp, "browsarr.example.org", path, extra...)
	if err != nil {
		tcp.Close()
		return nil, err
	}
	_ = tcp.SetDeadline(time.Time{})
	t.Cleanup(func() { tcp.Close() })
	return conn, nil
}

// talkWS is talk through the reverse proxy listener.
func (h *harness) talkWS(addr string, d *testclient.Dialer, request []byte, extra ...string) (*testclient.Session, int) {
	h.t.Helper()
	conn, err := upgrade(h.t, addr, "/", extra...)
	if err != nil {
		return nil, -1
	}
	s, err := d.Over(conn)
	if err != nil {
		conn.Close()
		return nil, -1
	}
	status, err := s.Request(request, 5*time.Second)
	if err != nil {
		s.Close()
		return nil, -1
	}
	return s, status
}

func (h *harness) phone(id tls.Certificate) *testclient.Dialer {
	return &testclient.Dialer{Identity: id, Pin: h.srv.Pin(), Timeout: 5 * time.Second}
}

// answer reads everything the listener says to raw bytes until it closes the connection.
func answer(t *testing.T, addr string, send string, wait time.Duration) (string, time.Duration) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	if send != "" {
		if _, err := conn.Write([]byte(send)); err != nil {
			t.Fatal(err)
		}
	}
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	got, err := io.ReadAll(conn)
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		// Errorf, not Fatalf: this also runs outside the test's own goroutine
		t.Errorf("the connection was still open after %v (read %q)", wait, got)
		return string(got) + " (still open)", time.Hour
	}
	return string(got), time.Since(start)
}

const handshakeText = "GET / HTTP/1.1\r\nHost: browsarr.example.org\r\nUpgrade: websocket\r\nConnection: upgrade\r\n" +
	"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: browsarr.v1\r\n\r\n"

func TestThroughAReverseProxyTheSameSessionRuns(t *testing.T) {
	h, proxied := startWS(t, nil)
	// pairing through the proxy
	id := newIdentity(t)
	payload, _, _, err := h.srv.OpenPairing("phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	s, status := h.talkWS(proxied, h.phone(id), proto.EncodeEnroll(codeOf(t, payload), "test phone"))
	if status != proto.StatusOK {
		t.Fatalf("enrol through the proxy: status %d", status)
	}
	s.Close()
	// the key enrolled through the proxy is the same device on the plain port, and the other way round
	conn, status := h.talk(clientConfig(&id), proto.EncodeStatus())
	if status != proto.StatusOK {
		t.Fatalf("plain port: status %d", status)
	}
	conn.Close()
	// a destination inside the scope
	s, status = h.talkWS(proxied, h.phone(id), proto.EncodeConnect("192.168.0.10", 8989))
	if status != proto.StatusOK {
		t.Fatalf("connect: status %d", status)
	}
	big := make([]byte, 200_000) // more than one frame and more than one TLS record
	for i := range big {
		big[i] = byte(i * 7)
	}
	go func() { _, _ = s.Write(big) }()
	back := make([]byte, len(big))
	_ = s.Transport.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(s, back); err != nil || string(back) != string(big) {
		t.Fatalf("echo through the tunnel: %v", err)
	}
	// outside the scope: the same refusal as on the plain port
	denied, status := h.talkWS(proxied, h.phone(id), proto.EncodeConnect("10.9.9.9", 22))
	if status != proto.StatusDenied {
		t.Fatalf("outside the scope: status %d", status)
	}
	denied.Close()
	// revoking cuts the open tunnel and refuses the key from then on, on both ways in
	if _, err := h.srv.Revoke("phone"); err != nil {
		t.Fatal(err)
	}
	_ = s.Transport.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.Read(back[:1]); err == nil {
		t.Fatal("the tunnel survived the revocation")
	}
	if _, status := h.talkWS(proxied, h.phone(id), proto.EncodeStatus()); status != -1 {
		t.Fatalf("revoked key through the proxy: status %d", status)
	}
	if _, status := h.talk(clientConfig(&id), proto.EncodeStatus()); status != -1 {
		t.Fatalf("revoked key on the plain port: status %d", status)
	}
	h.srv.Wait()
	log, _ := os.ReadFile(filepath.Join(h.dir, "audit.log"))
	for _, want := range []string{`"event":"enroll","device":"phone","remote":"127.0.0.1","note":"fingerprint ` + store.Fingerprint(id.Leaf) + `, code made at the terminal","via":"proxy"`,
		`"event":"connect","device":"phone","dest":"192.168.0.10:8989"`, `"via":"proxy"`, `"event":"deny","device":"phone","dest":"10.9.9.9:22"`, `"event":"revoke"`} {
		if !strings.Contains(string(log), want) {
			t.Errorf("the audit log lacks %s", want)
		}
	}
}

func TestThroughAReverseProxyAnUnknownKeyLearnsNothing(t *testing.T) {
	h, proxied := startWS(t, nil)
	paired := h.enroll("phone")
	stranger := newIdentity(t)
	for name, d := range map[string]*testclient.Dialer{
		"an unknown key": h.phone(stranger),
		"no key at all":  {Pin: h.srv.Pin(), Timeout: 3 * time.Second, Inner: func(c *tls.Config) { c.Certificates = nil }},
		"TLS 1.2":        {Identity: paired, Pin: h.srv.Pin(), Timeout: 3 * time.Second, Inner: func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }},
		"another ALPN":   {Identity: paired, Pin: h.srv.Pin(), Timeout: 3 * time.Second, Inner: func(c *tls.Config) { c.NextProtos = []string{"h2"} }},
	} {
		for _, request := range [][]byte{proto.EncodeStatus(), proto.EncodeConnect("192.168.0.10", 8989), proto.EncodeEnroll(make([]byte, 16), "x")} {
			if s, status := h.talkWS(proxied, d, request); status != -1 {
				s.Close()
				t.Errorf("%s: got status %d", name, status)
			}
		}
	}
	// an unknown key is turned away inside the TLS handshake, before any request of its is read
	conn, err := upgrade(t, proxied, "/")
	if err != nil {
		t.Fatal(err)
	}
	if session, err := h.phone(stranger).Over(conn); err == nil {
		_, err = session.Request(proto.EncodeStatus(), 5*time.Second)
		if err == nil || !strings.Contains(err.Error(), "bad certificate") {
			t.Errorf("an unknown key was not refused by the handshake itself: %v", err)
		}
	}
	// what was not TLS inside the WebSocket gets no answer either
	conn, err = upgrade(t, proxied, "/")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("BRSR\x01\x03\x00\x00 and some more bytes that are not a TLS hello"))
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(conn)
	// Go's TLS answers a broken hello with a 7-byte alert, as it does on the plain port; nothing of Browsarr's
	if len(got) > 7 {
		t.Errorf("answer to bytes that are not TLS: %q", got)
	}
	h.srv.Wait()
	log, _ := os.ReadFile(filepath.Join(h.dir, "audit.log"))
	if !strings.Contains(string(log), `"event":"handshake_fail","remote":"127.0.0.1","via":"proxy"`) {
		t.Error("the failures are not in the audit log")
	}
}

func TestTheProxyListenerSaysTheSameToEverythingThatIsNotItsHandshake(t *testing.T) {
	h, proxied := startWS(t, map[string]string{"BROWSARR_ENDPOINTS": "wss://browsarr.example.org/in"})
	onPath := strings.Replace(handshakeText, "GET / ", "GET /in ", 1)
	for name, request := range map[string]string{
		"a page load":                   "GET / HTTP/1.1\r\nHost: browsarr.example.org\r\nUser-Agent: Mozilla/5.0\r\nAccept: text/html\r\n\r\n",
		"a page load of the path":       "GET /in HTTP/1.1\r\nHost: browsarr.example.org\r\n\r\n",
		"the handshake on another path": handshakeText,
		"the path with a query":         strings.Replace(onPath, "/in ", "/in?x=1 ", 1),
		"the path with a slash":         strings.Replace(onPath, "/in ", "/in/ ", 1),
		"the path in other case":        strings.Replace(onPath, "/in ", "/IN ", 1),
		"the path, encoded":             strings.Replace(onPath, "/in ", "/%69n ", 1),
		"POST":                          strings.Replace(onPath, "GET", "POST", 1),
		"HEAD":                          strings.Replace(onPath, "GET", "HEAD", 1),
		"another upgrade":               strings.Replace(onPath, "Upgrade: websocket", "Upgrade: h2c", 1),
		"no upgrade":                    strings.Replace(onPath, "Upgrade: websocket\r\n", "", 1),
		"from a web page":               strings.Replace(onPath, "\r\n\r\n", "\r\nOrigin: https://browsarr.example.org\r\n\r\n", 1),
		"another protocol":              strings.Replace(onPath, "browsarr.v1", "browsarr.v2", 1),
	} {
		got, _ := answer(t, proxied, request, 5*time.Second)
		if got != ws.NotFound {
			t.Errorf("%s: %q", name, got)
		}
	}
	// the answer names no software and repeats nothing of the request
	if strings.Contains(strings.ToLower(ws.NotFound), "server") || strings.Contains(strings.ToLower(ws.NotFound), "browsarr") {
		t.Error("the answer says what is answering")
	}
	// what is not a request at all gets no byte
	for name, request := range map[string]string{
		"a TLS hello":                  "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + strings.Repeat("\x00", 200) + "\r\n\r\n",
		"Browsarr's own request, bare": string(proto.EncodeStatus()) + "\r\n\r\n",
		"HTTP/1.0":                     "GET /in HTTP/1.0\r\n\r\n",
		"a body":                       strings.Replace(onPath, "\r\n\r\n", "\r\nContent-Length: 4\r\n\r\nabcd", 1),
		"a head over the limit":        "GET /in HTTP/1.1\r\nHost: a\r\n" + strings.Repeat("X-Pad: "+strings.Repeat("a", 1000)+"\r\n", 9) + "\r\n",
		"a line over the limit":        "GET /" + strings.Repeat("a", 5000) + " HTTP/1.1\r\nHost: a\r\n\r\n",
	} {
		got, took := answer(t, proxied, request, 5*time.Second)
		if got != "" || took > 2*time.Second {
			t.Errorf("%s: %q after %v", name, got, took)
		}
	}
	// and the real thing is answered
	if got, _ := answer(t, proxied, onPath, 5*time.Second); !strings.HasPrefix(got, "HTTP/1.1 101 ") {
		t.Errorf("the handshake: %q", got)
	}
	// none of this is held against the address or written down
	if h.srv.limiter.Blocked(netip.MustParseAddr("127.0.0.1")) {
		t.Error("requests that are not the handshake blocked the address")
	}
}

func TestSlowPeersAreCutOffThroughTheProxyListener(t *testing.T) {
	_, proxied := startWS(t, nil)
	limit := handshakeTimeout + 1500*time.Millisecond
	type result struct {
		name string
		got  string
		took time.Duration
	}
	cases := map[string]string{
		"says nothing":                     "",
		"a head that does not end":         "GET / HTTP/1.1\r\nHost: a\r\n",
		"the handshake, then nothing":      handshakeText,
		"the handshake, then half a frame": handshakeText + "\x82\xfe",
	}
	results := make(chan result, len(cases))
	for name, send := range cases {
		go func() {
			got, took := answer(t, proxied, send, limit+3*time.Second)
			results <- result{name, got, took}
		}()
	}
	for range cases {
		r := <-results
		if r.took > limit {
			t.Errorf("%s: open for %v", r.name, r.took)
		}
		if strings.HasPrefix(r.name, "the handshake") != strings.HasPrefix(r.got, "HTTP/1.1 101 ") {
			t.Errorf("%s: %q", r.name, r.got)
		}
	}
	// one that trickles bytes does not get more time for it
	conn, err := net.Dial("tcp", proxied)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	for i := 0; ; i++ {
		if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nX: "[:min(i+1, 19)][min(i, 18):])); err != nil {
			break
		}
		if time.Since(start) > limit+3*time.Second {
			t.Fatal("a trickling peer was kept")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (h *harness) places() (shared, others int) {
	h.srv.mu.Lock()
	defer h.srv.mu.Unlock()
	for _, e := range h.srv.preAuth {
		if e.key.shared {
			shared++
		} else {
			others++
		}
	}
	return
}

func TestConnectionsThroughTheProxyShareBoundedPlaces(t *testing.T) {
	h, proxied := startWS(t, nil)
	id := h.enroll("phone")
	hold := func(addr string, n int, send string) {
		for i := 0; i < n; i++ {
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			if send != "" {
				_, _ = c.Write([]byte(send))
			}
		}
	}
	// three phones are in the handshake on the plain port
	hold(h.addr, 3, "")
	time.Sleep(100 * time.Millisecond)
	// far more connections arrive through the proxy than all places together; all of them look like the proxy
	hold(proxied, maxPreAuth+100, "")
	hold(proxied, 100, handshakeText)
	time.Sleep(300 * time.Millisecond)
	shared, others := h.places()
	if shared > maxPreAuthShared {
		t.Errorf("%d connections through the proxy are in the handshake, limit %d", shared, maxPreAuthShared)
	}
	if others != 3 {
		t.Errorf("the plain port's connections were pushed out: %d left of 3", others)
	}
	// the owner still gets in, both ways
	for i := 0; i < 3; i++ {
		s, status := h.talkWS(proxied, h.phone(id), proto.EncodeStatus())
		if status != proto.StatusOK {
			t.Fatalf("through the proxy: the owner was kept out (status %d)", status)
		}
		s.Close()
		conn, status := h.talk(clientConfig(&id), proto.EncodeStatus())
		if status != proto.StatusOK {
			t.Fatalf("plain port: the owner was kept out (status %d)", status)
		}
		conn.Close()
	}
}

func TestFailuresThroughTheProxyAreNotHeldAgainstAnAddress(t *testing.T) {
	// with the proxy's address named and without: what a header says about the address behind it is never used
	for name, env := range map[string]map[string]string{"proxy not named": nil, "proxy named": {"BROWSARR_WS_PROXY": "127.0.0.1"}} {
		h, proxied := startWS(t, env)
		id := h.enroll("phone")
		stranger := newIdentity(t)
		claims := []string{"X-Forwarded-For: 198.51.100.7", "X-Real-IP: 198.51.100.7", "Forwarded: for=198.51.100.7"}
		for i := 0; i < 3*failsPerMinute; i++ {
			if _, status := h.talkWS(proxied, h.phone(stranger), proto.EncodeStatus(), claims...); status != -1 {
				t.Fatalf("%s: a stranger got an answer", name)
			}
		}
		h.srv.limiter.mu.Lock()
		entries := len(h.srv.limiter.entries)
		h.srv.limiter.mu.Unlock()
		if entries != 0 {
			t.Fatalf("%s: %d addresses are being slowed down; neither the proxy nor a claimed address may be", name, entries)
		}
		s, status := h.talkWS(proxied, h.phone(id), proto.EncodeStatus(), claims...)
		if status != proto.StatusOK {
			t.Fatalf("%s: the owner was locked out by a stranger's failures (status %d)", name, status)
		}
		s.Close()
		// the plain port is not touched by any of it
		conn, status := h.talk(clientConfig(&id), proto.EncodeStatus())
		if status != proto.StatusOK {
			t.Fatalf("%s: plain port: status %d", name, status)
		}
		conn.Close()
		// the flood wrote a bounded number of lines, and none of them holds what a header claimed
		h.srv.Wait()
		log, _ := os.ReadFile(filepath.Join(h.dir, "audit.log"))
		if n := strings.Count(string(log), `"handshake_fail"`); n == 0 || n > 60 {
			t.Errorf("%s: %d handshake_fail lines", name, n)
		}
		if strings.Contains(string(log), "198.51.100.7") {
			t.Errorf("%s: an address claimed in a header reached the log", name)
		}
	}
}

func TestOnlyTheNamedProxyMayConnect(t *testing.T) {
	// the proxy is said to be somewhere else: this test's own address is then nobody
	_, proxied := startWS(t, map[string]string{"BROWSARR_WS_PROXY": "10.255.255.1,fd00::/64"})
	for _, send := range []string{handshakeText, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", ""} {
		got, took := answer(t, proxied, send, 5*time.Second)
		if got != "" || took > time.Second {
			t.Errorf("an address that is not the proxy got %q after %v", got, took)
		}
	}
}

func TestAQuietConnectionThroughAProxyIsKeptAwake(t *testing.T) {
	h, proxied := startWS(t, nil)
	// as started, the container pings well inside the 60 to 100 seconds after which proxies drop a quiet connection
	if h.srv.ping <= 0 || h.srv.ping > 30*time.Second {
		t.Fatalf("pings every %v", h.srv.ping)
	}
	h.srv.ping = 40 * time.Millisecond
	// a phone that opened the connection and is quiet before it sends its code
	payload, _, _, _ := h.srv.OpenPairing("phone", nil)
	id := newIdentity(t)
	conn, err := upgrade(t, proxied, "/")
	if err != nil {
		t.Fatal(err)
	}
	s, err := h.phone(id).Over(conn)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	status, err := s.Request(proto.EncodeEnroll(codeOf(t, payload), "phone"), 5*time.Second)
	if err != nil || status != proto.StatusOK {
		t.Fatalf("enrol: %d, %v", status, err)
	}
	if n := conn.PingCount(); n < 5 {
		t.Errorf("%d pings while the phone was quiet", n)
	}
	// an open tunnel nothing moves through
	conn, err = upgrade(t, proxied, "/")
	if err != nil {
		t.Fatal(err)
	}
	if s, err = h.phone(id).Over(conn); err != nil {
		t.Fatal(err)
	}
	if status, _ := s.Request(proto.EncodeConnect("192.168.0.10", 8989), 5*time.Second); status != proto.StatusOK {
		t.Fatalf("connect: %d", status)
	}
	go func() {
		time.Sleep(400 * time.Millisecond)
		_, _ = s.Write([]byte("still here"))
	}()
	back := make([]byte, 10)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(s, back); err != nil || string(back) != "still here" {
		t.Fatalf("after the quiet time: %q, %v", back, err)
	}
	if n := conn.PingCount(); n < 5 {
		t.Errorf("%d pings on the quiet tunnel", n)
	}
}

// A proxy that does more than pass bytes on: it ends the session inside and starts its own towards the
// container, the way it would have to in order to read anything.
func TestAProxyThatOpensTheSessionFailsOnBothSides(t *testing.T) {
	h, proxied := startWS(t, nil)
	id := h.enroll("phone")
	evil := newIdentity(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sawFromPhone := make(chan int, 1)
	towardsContainer := make(chan int, 1)
	go func() {
		tcp, err := ln.Accept()
		if err != nil {
			return
		}
		defer tcp.Close()
		br := ws.NewReader(tcp)
		req, err := ws.ReadRequest(br)
		if err != nil {
			return
		}
		_, _ = tcp.Write([]byte(ws.Response(req.Key)))
		// towards the phone it has to present some key, and it does not have the container's
		inner := tls.Server(ws.NewConn(tcp, br, 0), &tls.Config{Certificates: []tls.Certificate{evil}, MinVersion: tls.VersionTLS13,
			NextProtos: []string{proto.ALPN}, ClientAuth: tls.RequireAnyClientCert})
		_ = tcp.SetDeadline(time.Now().Add(5 * time.Second))
		n := 0
		if inner.Handshake() == nil {
			buf := make([]byte, 64)
			n, _ = inner.Read(buf)
		}
		sawFromPhone <- n
		// towards the container it has to present some key, and it does not have the phone's
		_, status := h.talkWS(proxied, &testclient.Dialer{Identity: evil, Pin: h.srv.Pin(), Timeout: 3 * time.Second}, proto.EncodeConnect("192.168.0.10", 8989))
		towardsContainer <- status
	}()
	conn, err := upgrade(t, ln.Addr().String(), "/")
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.phone(id).Over(conn)
	if !errors.Is(err, testclient.ErrPin) {
		t.Fatalf("the phone accepted a session that does not end at its container: %v", err)
	}
	conn.Close()
	if n := <-sawFromPhone; n != 0 {
		t.Fatalf("the proxy read %d bytes of the phone's request", n)
	}
	if status := <-towardsContainer; status != -1 {
		t.Fatalf("the container answered the proxy's own key with status %d", status)
	}
}

// A proxy that passes the bytes on but changes one of them.
func TestAProxyThatChangesAByteEndsTheSession(t *testing.T) {
	h, proxied := startWS(t, nil)
	id := h.enroll("phone")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		phone, err := ln.Accept()
		if err != nil {
			return
		}
		defer phone.Close()
		box, err := net.Dial("tcp", proxied)
		if err != nil {
			return
		}
		defer box.Close()
		go io.Copy(phone, box)
		buf := make([]byte, 32*1024)
		seen := 0
		for {
			n, err := phone.Read(buf)
			if n > 0 {
				// past the WebSocket handshake and the TLS handshake: inside the first protected request
				if seen < 2500 && seen+n >= 2500 {
					buf[n-1] ^= 0x01
				}
				seen += n
				if _, werr := box.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	conn, err := upgrade(t, ln.Addr().String(), "/")
	if err != nil {
		t.Fatal(err)
	}
	s, err := h.phone(id).Over(conn)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := s.Request(proto.EncodeConnect("192.168.0.10", 8989), 5*time.Second); status != proto.StatusOK {
		t.Fatalf("connect: %d", status)
	}
	_, _ = s.Write(make([]byte, 4000))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(s)
	if len(got) >= 4000 {
		t.Fatal("changed bytes were passed on to the destination and back")
	}
}

func TestTheProxyListenerIsOffUnlessAskedForAndNeverHalfOn(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	base := map[string]string{"BROWSARR_SCOPE": "192.168.0.0/24", "BROWSARR_ENDPOINTS": "a.example.org:8443"}
	cfg, err := ConfigFromEnv(env(base))
	if err != nil || cfg.WSListen != "" || len(cfg.WSEndpoints) != 0 || len(cfg.WSProxies) != 0 {
		t.Fatalf("the plain configuration turned something on: %+v, %v", cfg, err)
	}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for name, m := range map[string]map[string]string{
		"a wss address without the listener": with(map[string]string{"BROWSARR_ENDPOINTS": "a.example.org:8443,wss://b.example.org"}),
		"a proxy without the listener":       with(map[string]string{"BROWSARR_WS_PROXY": "172.18.0.3"}),
		"the same port twice":                with(map[string]string{"BROWSARR_WS_LISTEN": ":8443", "BROWSARR_ENDPOINTS": "wss://b.example.org"}),
		"a listener without a port":          with(map[string]string{"BROWSARR_WS_LISTEN": "8080", "BROWSARR_ENDPOINTS": "wss://b.example.org"}),
		"every address as the proxy":         with(map[string]string{"BROWSARR_WS_LISTEN": ":8080", "BROWSARR_ENDPOINTS": "wss://b.example.org", "BROWSARR_WS_PROXY": "0.0.0.0/0"}),
		"a name as the proxy":                with(map[string]string{"BROWSARR_WS_LISTEN": ":8080", "BROWSARR_ENDPOINTS": "wss://b.example.org", "BROWSARR_WS_PROXY": "npm"}),
		"ws:// without TLS":                  with(map[string]string{"BROWSARR_WS_LISTEN": ":8080", "BROWSARR_ENDPOINTS": "ws://b.example.org"}),
		"https://":                           with(map[string]string{"BROWSARR_WS_LISTEN": ":8080", "BROWSARR_ENDPOINTS": "https://b.example.org"}),
	} {
		if _, err := ConfigFromEnv(env(m)); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	// since 0.1.4 the listener may be on before the proxy's name is known: one compose file turns it on for
	// everyone, and nothing is served there until the name is added
	if cfg, err := ConfigFromEnv(env(with(map[string]string{"BROWSARR_WS_LISTEN": ":8080"}))); err != nil || len(cfg.WSEndpoints) != 0 {
		t.Errorf("the listener without a wss address: %v", err)
	}
	cfg, err = ConfigFromEnv(env(with(map[string]string{"BROWSARR_WS_LISTEN": ":8080", "BROWSARR_ENDPOINTS": "wss://B.Example.org", "BROWSARR_WS_PROXY": "172.18.0.3, 172.19.0.0/16"})))
	if err != nil || len(cfg.Endpoints) != 0 || cfg.WSEndpoints[0].String() != "wss://b.example.org" || len(cfg.WSProxies) != 2 {
		t.Fatalf("only through a proxy: %+v, %v", cfg, err)
	}
}

func TestProxiedAddresses(t *testing.T) {
	raw, err := os.ReadFile("../ws/testdata/transport-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Endpoints []struct {
			In   string
			Host *string
			Port uint16
			Path string
		} `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Endpoints) == 0 {
		t.Fatal(err)
	}
	for _, e := range v.Endpoints {
		got, err := ParseWSEndpoint(e.In)
		if e.Host == nil {
			if err == nil {
				t.Errorf("%s: accepted", e.In)
			}
			continue
		}
		if err != nil || got.Host != *e.Host || got.Port != e.Port || got.Path != e.Path || got.String() != e.In {
			t.Errorf("%s: %+v (%s), %v", e.In, got, got, err)
		}
	}
	for _, bad := range []string{"wss://-a.example.org", "wss://a..b", "wss://a_b.example.org", "wss://exa mple.org", "wss://a.example.org:443x",
		"wss://a.example.org:08443", "wss://fd00::5", "wss://[fe80::1%eth0]", "wss://a.example.org/" + strings.Repeat("a", 128)} {
		if _, err := ParseWSEndpoint(bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestThePairingTextCarriesBothKindsOfAddress(t *testing.T) {
	offerOf := func(h *harness) map[string]any {
		payload, _, _, err := h.srv.OpenPairing("phone", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer h.srv.ClosePairing()
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(payload, "browsarr:"))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if _, _, err := testclient.ParseOffer(payload); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// without the proxy way the text has exactly the fields it always had
	old := offerOf(start(t))
	if len(old) != 4 || old["ws"] != nil || len(old["endpoints"].([]any)) != 1 {
		t.Errorf("the text changed for a container without a proxy: %v fields", len(old))
	}
	h, _ := startWS(t, map[string]string{"BROWSARR_ENDPOINTS": "home.example.org:8443,wss://browsarr.example.org,192.168.0.5:8443,wss://other.example.org:8443/in"})
	both := offerOf(h)
	if got := both["endpoints"].([]any); len(got) != 2 || got[0] != "home.example.org:8443" || got[1] != "192.168.0.5:8443" {
		t.Errorf("endpoints: %v", got)
	}
	if got := both["ws"].([]any); len(got) != 2 || got[0] != "wss://browsarr.example.org" || got[1] != "wss://other.example.org:8443/in" {
		t.Errorf("ws: %v", got)
	}
	h, _ = startWS(t, map[string]string{"BROWSARR_ENDPOINTS": "wss://browsarr.example.org"})
	only := offerOf(h)
	if got, ok := only["endpoints"].([]any); !ok || len(got) != 0 {
		t.Errorf("endpoints must stay a list: %v", only["endpoints"])
	}
}

func TestTheContainersOwnProxiedNameIsNeverADestination(t *testing.T) {
	h, proxied := startWS(t, map[string]string{"BROWSARR_ENDPOINTS": "home.example.org:8443,wss://browsarr.example.org,wss://home.example.org:444/in,wss://192.168.0.5:8444"})
	id := h.enroll("phone")
	for _, c := range []struct {
		host string
		port uint16
	}{{"browsarr.example.org", 443}, {"home.example.org", 444}, {"home.example.org", 8443}, {"192.168.0.5", 8444}} {
		s, status := h.talkWS(proxied, h.phone(id), proto.EncodeConnect(c.host, c.port))
		if status != proto.StatusDenied {
			t.Errorf("%s:%d: status %d", c.host, c.port, status)
		}
		if s != nil {
			s.Close()
		}
	}
	// another port of that machine is an ordinary destination
	s, status := h.talkWS(proxied, h.phone(id), proto.EncodeConnect("192.168.0.5", 8989))
	if status != proto.StatusOK {
		t.Errorf("192.168.0.5:8989: status %d", status)
	}
	if s != nil {
		s.Close()
	}
}
