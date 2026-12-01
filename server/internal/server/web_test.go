package server

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"html"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/store"
)

const testPassword = "correct horse battery"

// browser speaks to the page the way a browser does: over the https port (a TLS handshake that offers http/1.1
// and has no client certificate), or through the reverse proxy listener as Nginx Proxy Manager forwards it.
type browser struct {
	t      *testing.T
	base   string
	host   string // the Host header; "" = the address in base
	origin string // the Origin header on POST; "" = none
	cookie string
	check  string // the reverse proxy check's id
	proxy  string // the listener's address, for the check's WebSocket
	client *http.Client
	asked  *bool // set when the server asked for a client certificate
}

func (h *harness) browser() *browser {
	asked := false
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"},
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				asked = true
				return &tls.Certificate{}, nil
			}},
		DisableKeepAlives: true,
	}
	return &browser{t: h.t, base: "https://" + h.addr, origin: "https://" + h.addr, asked: &asked,
		client: &http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// proxied is a browser behind the reverse proxy: the request reaches the listener as plain http with the name.
// It has passed the WebSocket check, as the page's script does in a real browser.
func proxied(t *testing.T, addr string) *browser {
	b := unchecked(t, addr)
	if got := b.wsCheck(nil); !strings.HasPrefix(got, "HTTP/1.1 101") {
		t.Fatalf("the WebSocket check: %q", got)
	}
	return b
}

func unchecked(t *testing.T, addr string) *browser {
	return &browser{t: t, base: "http://" + addr, proxy: addr, host: "browsarr.example.org", origin: "https://browsarr.example.org",
		client: &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 20 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// wsCheck gets a check id from the page (when it has none) and opens the check WebSocket the way a browser
// does through the proxy. change edits the request lines before they are sent. It returns what came back.
func (b *browser) wsCheck(change func(lines []string) []string) string {
	b.t.Helper()
	if b.check == "" {
		b.do("GET", "/", nil)
	}
	lines := []string{"GET " + checkPath + " HTTP/1.1", "Host: browsarr.example.org", "Upgrade: websocket", "Connection: Upgrade",
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Protocol: " + checkProtocol,
		"Origin: https://browsarr.example.org", "Cookie: " + checkCookie + "=" + b.check}
	if change != nil {
		lines = change(lines)
	}
	got, _ := answer(b.t, b.proxy, strings.Join(lines, "\r\n")+"\r\n\r\n", 2*time.Second)
	return got
}

func (b *browser) do(method, path string, form url.Values, header ...string) (int, string, http.Header) {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, b.base+path, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if b.host != "" {
		req.Host = b.host
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if b.origin != "" {
			req.Header.Set("Origin", b.origin)
		}
	}
	var cookies []string
	if b.cookie != "" {
		cookies = append(cookies, sessionCookie+"="+b.cookie)
	}
	if b.check != "" {
		cookies = append(cookies, checkCookie+"="+b.check)
	}
	if len(cookies) > 0 {
		req.Header.Set("Cookie", strings.Join(cookies, "; "))
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return -1, err.Error(), nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	for _, c := range resp.Cookies() {
		if c.Name == checkCookie {
			b.check = c.Value
		}
		if c.Name == sessionCookie {
			if c.MaxAge < 0 {
				b.cookie = ""
			} else {
				b.cookie = c.Value
			}
		}
	}
	return resp.StatusCode, string(raw), resp.Header
}

var csrfField = regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`)

func (b *browser) csrf() string {
	b.t.Helper()
	_, page, _ := b.do("GET", "/", nil)
	m := csrfField.FindStringSubmatch(page)
	if m == nil {
		b.t.Fatalf("no csrf token on the page: %.300s", page)
	}
	return m[1]
}

func (b *browser) setup(user, password string) int {
	status, _, _ := b.do("POST", "/setup", url.Values{"user": {user}, "password": {password}, "password2": {password}})
	return status
}

func (b *browser) login(user, password string) (int, string) {
	status, page, _ := b.do("POST", "/login", url.Values{"user": {user}, "password": {password}})
	return status, page
}

func (b *browser) post(path string, form url.Values) (int, string, http.Header) {
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", b.csrf())
	return b.do("POST", path, form)
}

func startWeb(t *testing.T, env map[string]string) (*harness, string) {
	if env == nil {
		env = map[string]string{}
	}
	if env["BROWSARR_WEB"] == "" {
		env["BROWSARR_WEB"] = "on"
	}
	return startWS(t, env)
}

func (h *harness) audit() string {
	raw, _ := os.ReadFile(filepath.Join(h.dir, "audit.log"))
	return string(raw)
}

func (h *harness) shift(d time.Duration) {
	later := func() time.Time { return time.Now().Add(d) }
	h.srv.clock.Store(&later)
}

func TestABrowserGetsThePageOnTheHTTPSPortAndIsNeverAskedForACertificate(t *testing.T) {
	h, _ := startWeb(t, nil)
	b := h.browser()
	status, page, _ := b.do("GET", "/", nil)
	if status != 200 || !strings.Contains(page, `action="/setup"`) {
		t.Fatalf("status %d: %.200s", status, page)
	}
	if *b.asked {
		t.Fatal("a browser was asked for a client certificate")
	}
	// the app on the same port is exactly as before: an enrolled phone is served, an unknown key fails inside the
	// handshake, with or without a browser's protocols offered next to the app's
	id := h.enroll("phone")
	if conn, status := h.talk(clientConfig(&id), proto.EncodeConnect("192.168.0.10", 80)); status != proto.StatusOK {
		t.Fatalf("the enrolled phone: status %d", status)
	} else {
		conn.Close()
	}
	stranger := newIdentity(t)
	for _, protos := range [][]string{{proto.ALPN}, {"http/1.1", proto.ALPN}, {proto.ALPN, "h2"}} {
		cfg := clientConfig(&stranger)
		cfg.NextProtos = protos
		if conn, status := h.talk(cfg, proto.EncodeStatus()); conn != nil || status != -1 {
			t.Errorf("an unknown key offering %v got status %d", protos, status)
		}
	}
	// a client that offers only protocols nobody speaks here gets no handshake at all
	cfg := clientConfig(nil)
	cfg.NextProtos = []string{"h2"}
	if c, err := tls.Dial("tcp", h.addr, cfg); err == nil {
		c.Close()
		t.Error("an h2-only handshake was accepted")
	}
}

func TestWithThePageOffABrowserGetsNoHandshake(t *testing.T) {
	h, proxy := startWeb(t, map[string]string{"BROWSARR_WEB": "off"})
	if h.srv.web != nil {
		t.Fatal("the page is on")
	}
	if status, _, _ := h.browser().do("GET", "/", nil); status != -1 {
		t.Fatalf("status %d", status)
	}
	// through the proxy listener: the empty 404 of before
	got, _ := answer(t, proxy, "GET / HTTP/1.1\r\nHost: browsarr.example.org\r\n\r\n", time.Second)
	if got != "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" {
		t.Fatalf("proxy listener: %q", got)
	}
}

func TestTheFirstVisitorCreatesTheAccountAndAfterThatOnlyTheLoginIsShown(t *testing.T) {
	h, _ := startWeb(t, nil)
	first := h.browser()
	if status := first.setup("owner", "short"); status != 200 || h.srv.accounts.Exists() {
		t.Fatal("a short password was taken")
	}
	if status, page, _ := first.do("POST", "/setup", url.Values{"user": {"owner"}, "password": {testPassword}, "password2": {testPassword + "x"}}); status != 200 || h.srv.accounts.Exists() || !strings.Contains(page, texts["en"]["err_password_again"]) {
		t.Fatal("two different passwords were taken")
	}
	if status := first.setup("owner", testPassword); status != http.StatusSeeOther || first.cookie == "" {
		t.Fatalf("setup: status %d", status)
	}
	if status, page, _ := first.do("GET", "/", nil); status != 200 || !strings.Contains(page, `action="/add"`) {
		t.Fatalf("after setup: %d %.200s", status, page)
	}
	second := h.browser()
	_, page, _ := second.do("GET", "/", nil)
	if strings.Contains(page, `action="/setup"`) || !strings.Contains(page, `action="/login"`) {
		t.Fatalf("the second visitor was offered to create an account: %.300s", page)
	}
	second.setup("intruder", "another long password")
	if h.srv.accounts.User() != "owner" || !h.srv.accounts.Check("owner", testPassword) {
		t.Fatal("the account was replaced")
	}
	if second.cookie != "" {
		t.Fatal("the second visitor got a session")
	}
	if !strings.Contains(h.audit(), `"event":"account_create","remote":"127.0.0.1","note":"on the page"`) {
		t.Fatalf("audit: %s", h.audit())
	}
}

func TestTheAccountCanBeSetInTheComposeFileWithThePasswordInAFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(file, []byte(testPassword+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h, _ := startWeb(t, map[string]string{"BROWSARR_ADMIN_USER": "owner", "BROWSARR_ADMIN_PASSWORD_FILE": file})
	b := h.browser()
	if _, page, _ := b.do("GET", "/", nil); !strings.Contains(page, `action="/login"`) {
		t.Fatal("the page offers to create an account although one was set")
	}
	if status, _ := b.login("owner", testPassword); status != http.StatusSeeOther {
		t.Fatalf("login: %d", status)
	}
	if strings.Contains(h.audit(), testPassword) {
		t.Fatal("the password is in the audit log")
	}
	// a password in the environment is refused: it would show in docker inspect
	env := func(k string) string {
		return map[string]string{"BROWSARR_SCOPE": "192.168.0.0/24", "BROWSARR_ENDPOINTS": "a.example.org:8443", "BROWSARR_ADMIN_USER": "owner", "BROWSARR_ADMIN_PASSWORD": testPassword}[k]
	}
	if _, err := ConfigFromEnv(env); err == nil || strings.Contains(err.Error(), testPassword) {
		t.Fatalf("a password in the environment: %v", err)
	}
	// a short password in the file stops the start
	weak := filepath.Join(t.TempDir(), "weak")
	_ = os.WriteFile(weak, []byte("short"), 0o600)
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	cfg, _ := ConfigFromEnv(func(k string) string {
		return map[string]string{"BROWSARR_SCOPE": "192.168.0.0/24", "BROWSARR_ENDPOINTS": "a.example.org:8443", "BROWSARR_DATA": dir, "BROWSARR_ADMIN_USER": "owner", "BROWSARR_ADMIN_PASSWORD_FILE": weak}[k]
	})
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.presetAccount(); err == nil {
		t.Fatalf("a short password in the file: %v", err)
	}
}

func TestLoginsAreLimitedAndComeBackByThemselves(t *testing.T) {
	h, proxy := startWeb(t, map[string]string{"BROWSARR_ADMIN_USER": "owner", "BROWSARR_ADMIN_PASSWORD_FILE": passwordFile(t)})
	b := h.browser()
	for i := 0; i < loginBurst; i++ {
		if status, page := b.login("owner", "wrong password "+string(rune('a'+i))); status != 200 || !strings.Contains(page, texts["en"]["err_login"]) {
			t.Fatalf("attempt %d: %d", i, status)
		}
	}
	// the places are used up: even the right password waits, and says so in the same words for everyone
	if status, page := b.login("owner", testPassword); status != http.StatusTooManyRequests || !strings.Contains(page, texts["en"]["err_wait"]) || b.cookie != "" {
		t.Fatalf("after %d failures: %d", loginBurst, status)
	}
	// a wrong user name and a wrong password look the same
	_, a := h.browser().login("nobody", "wrong password")
	_, c := h.browser().login("owner", "wrong password")
	if !strings.Contains(a, texts["en"]["err_wait"]) || !strings.Contains(c, texts["en"]["err_wait"]) {
		t.Fatal("other visitors from the same address were not limited too")
	}
	// the proxy's way has its own places: the owner away from home is not locked out by a guesser at home
	p := proxied(t, proxy)
	if status, _ := p.login("owner", testPassword); status != http.StatusSeeOther {
		t.Fatalf("through the proxy: %d", status)
	}
	// nothing stays blocked: one place comes back every 30 seconds
	h.shift(loginRefill + time.Second)
	if status, _ := b.login("owner", testPassword); status != http.StatusSeeOther {
		t.Fatalf("after the wait: %d", status)
	}
	// through the proxy every visitor shares the places, and a success gives its place back
	h.shift(0)
	q := proxied(t, proxy)
	for i := 0; i < loginBurst; i++ {
		q.login("owner", "wrong")
	}
	if status, _ := proxied(t, proxy).login("owner", testPassword); status != http.StatusTooManyRequests {
		t.Fatalf("the proxy's places: %d", status)
	}
	if strings.Contains(h.audit(), "wrong password") || strings.Contains(h.audit(), testPassword) {
		t.Fatal("a typed password is in the audit log")
	}
	if n := strings.Count(h.audit(), `"event":"login_fail"`); n != 2*loginBurst {
		t.Errorf("login_fail lines: %d", n)
	}
}

func passwordFile(t *testing.T) string {
	file := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(file, []byte(testPassword), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func loggedIn(t *testing.T) (*harness, string, *browser) {
	h, proxy := startWeb(t, map[string]string{"BROWSARR_ADMIN_USER": "owner", "BROWSARR_ADMIN_PASSWORD_FILE": passwordFile(t)})
	b := h.browser()
	if status, _ := b.login("owner", testPassword); status != http.StatusSeeOther {
		t.Fatalf("login: %d", status)
	}
	return h, proxy, b
}

func TestSessions(t *testing.T) {
	h, _, b := loggedIn(t)
	// a session id chosen before the login is never taken over: the login makes a new one
	fixed := strings.Repeat("ab", 32)
	other := h.browser()
	other.cookie = fixed
	other.login("owner", testPassword)
	if other.cookie == fixed || other.cookie == "" {
		t.Fatal("the login kept a session id the visitor brought")
	}
	forged := h.browser()
	forged.cookie = fixed
	if _, page, _ := forged.do("GET", "/", nil); !strings.Contains(page, `action="/login"`) {
		t.Fatal("a made-up session id was accepted")
	}
	// the cookie: only over https, not for scripts, not for other sites
	resp := h.browser()
	_, _, hdr := resp.do("POST", "/login", url.Values{"user": {"owner"}, "password": {testPassword}})
	set := hdr.Get("Set-Cookie")
	for _, want := range []string{"__Host-browsarr=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(set, want) {
			t.Errorf("Set-Cookie %q lacks %s", set, want)
		}
	}
	if strings.Contains(set, "Domain") || strings.Contains(set, "Max-Age") || strings.Contains(set, "Expires") {
		t.Errorf("Set-Cookie %q", set)
	}
	// logout ends it on the server, not only in the browser
	kept := b.cookie
	b.post("/logout", nil)
	b.cookie = kept
	if _, page, _ := b.do("GET", "/", nil); !strings.Contains(page, `action="/login"`) {
		t.Fatal("a logged out session still works")
	}
	// idle for more than 30 minutes, or older than 12 hours, ends
	c := h.browser()
	c.login("owner", testPassword)
	h.shift(sessionIdle + time.Minute)
	if _, page, _ := c.do("GET", "/", nil); !strings.Contains(page, `action="/login"`) {
		t.Fatal("an idle session still works")
	}
	h.shift(0)
	d := h.browser()
	d.login("owner", testPassword)
	for step := time.Duration(0); step <= sessionMax; step += 20 * time.Minute {
		h.shift(step)
		d.do("GET", "/", nil)
	}
	h.shift(sessionMax + time.Minute)
	if _, page, _ := d.do("GET", "/", nil); !strings.Contains(page, `action="/login"`) {
		t.Fatal("a session older than its limit still works")
	}
	h.shift(0)
	// a password change ends every other session; the browser that made it gets a new one
	e, f := h.browser(), h.browser()
	e.login("owner", testPassword)
	f.login("owner", testPassword)
	before := e.cookie
	next := "a different long password"
	if status, _, _ := e.post("/password", url.Values{"current": {testPassword}, "password": {next}, "password2": {next}}); status != http.StatusSeeOther {
		t.Fatalf("password change: %d", status)
	}
	if e.cookie == before {
		t.Fatal("the session id stayed the same over a password change")
	}
	if _, page, _ := f.do("GET", "/", nil); !strings.Contains(page, `action="/login"`) {
		t.Fatal("another session survived the password change")
	}
	if _, page, _ := e.do("GET", "/", nil); !strings.Contains(page, `action="/add"`) {
		t.Fatal("the browser that changed the password was logged out")
	}
	if strings.Contains(h.audit(), next) {
		t.Fatal("the new password is in the audit log")
	}
}

func TestAFormFromAnotherSiteIsRefused(t *testing.T) {
	h, _, b := loggedIn(t)
	token := b.csrf()
	tries := map[string][]string{
		"another origin":   {"Origin", "https://evil.example.com"},
		"null origin":      {"Origin", "null"},
		"http origin":      {"Origin", "http://" + h.addr},
		"cross-site fetch": {"Origin", "", "Sec-Fetch-Site", "cross-site"},
		"same-site fetch":  {"Origin", "", "Sec-Fetch-Site", "same-site"},
	}
	for name, header := range tries {
		before := h.offerCount()
		saved := b.origin
		b.origin = ""
		status, _, _ := b.do("POST", "/add", url.Values{"csrf": {token}}, header...)
		b.origin = saved
		if status != http.StatusForbidden || h.offerCount() != before {
			t.Errorf("%s: status %d, offers %d", name, status, h.offerCount())
		}
	}
	// the right origin but no token, or another session's token
	if status, _, _ := b.do("POST", "/add", url.Values{}); status != http.StatusForbidden {
		t.Errorf("no token: %d", status)
	}
	if status, _, _ := b.do("POST", "/add", url.Values{"csrf": {strings.Repeat("0", 64)}}); status != http.StatusForbidden {
		t.Errorf("a wrong token: %d", status)
	}
	// a login from another site is refused too (login CSRF)
	other := h.browser()
	other.origin = "https://evil.example.com"
	if status, _ := other.login("owner", testPassword); status != http.StatusForbidden {
		t.Errorf("a login form on another site: %d", status)
	}
	// GET never changes anything
	if status, _, _ := b.do("GET", "/add", nil); status != http.StatusMethodNotAllowed || h.offerCount() != 0 {
		t.Errorf("GET /add: %d, offers %d", status, h.offerCount())
	}
	if status, _, _ := b.post("/add", nil); status != http.StatusSeeOther || h.offerCount() != 1 {
		t.Errorf("the page's own form: %d", status)
	}
}

func TestOnlyKnownHostNamesAreServed(t *testing.T) {
	h, proxy, b := loggedIn(t)
	// DNS rebinding: a page elsewhere points its own name at the container's address
	b.host = "evil.example.com:8443"
	if status, page, _ := b.do("GET", "/", nil); status != http.StatusMisdirectedRequest || strings.Contains(page, `action="/add"`) {
		t.Fatalf("a foreign name: %d", status)
	}
	b.host = "HOME.example.org:18443"
	if status, page, _ := b.do("GET", "/", nil); status != 200 || !strings.Contains(page, `action="/add"`) {
		t.Fatalf("a configured name: %d", status)
	}
	// through the proxy only the proxy's name; its address (plain http inside the network) is told to use https
	p := proxied(t, proxy)
	p.host = "192.168.0.5:8080"
	if status, page, _ := p.do("GET", "/", nil); status != http.StatusMisdirectedRequest || !strings.Contains(page, "https://192.168.0.5:8443") {
		t.Fatalf("the proxy listener by address: %d %.300s", status, page)
	}
	p.host = "home.example.org"
	if status, _, _ := p.do("GET", "/", nil); status != http.StatusMisdirectedRequest {
		t.Fatalf("the proxy listener by the forwarded port's name: %d", status)
	}
	_ = h
}

func TestEveryAnswerCarriesTheSecurityHeaders(t *testing.T) {
	h, proxy, b := loggedIn(t)
	want := map[string]string{
		"Content-Security-Policy": contentSecurity, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
		"Referrer-Policy": "same-origin", "Cache-Control": "no-store",
	}
	check := func(name string, hdr http.Header) {
		for k, v := range want {
			if hdr.Get(k) != v && !(k == "Cache-Control" && hdr.Get(k) == "no-cache" && strings.HasPrefix(name, "asset")) {
				t.Errorf("%s: %s = %q", name, k, hdr.Get(k))
			}
		}
		if csp := hdr.Get("Content-Security-Policy"); strings.Contains(csp, "unsafe") || !strings.Contains(csp, "script-src 'self';") {
			t.Errorf("%s: scripts other than the page's own file are allowed", name)
		}
	}
	for _, path := range []string{"/", "/nothing", "/offer?id=00", "/password", "/../etc/passwd", "/app.css", "/app.js", "/favicon.svg"} {
		name := path
		if path == "/app.css" || path == "/app.js" || path == "/favicon.svg" {
			name = "asset " + path
		}
		_, _, hdr := b.do("GET", path, nil)
		check(name, hdr)
	}
	_, _, hdr := b.do("PUT", "/", nil)
	check("PUT", hdr)
	b.host = "evil.example.com"
	_, _, hdr = b.do("GET", "/", nil)
	check("foreign host", hdr)
	_, _, hdr = h.browser().do("GET", "/", nil)
	check("logged out", hdr)
	_, _, hdr = proxied(t, proxy).do("GET", "/", nil)
	check("through the proxy", hdr)
}

// phoneWaits presents a pairing text's code like a phone and returns the status the container answers.
func (h *harness) phoneWaits(text string, id tls.Certificate) <-chan int {
	result := make(chan int, 1)
	go func() {
		cfg := clientConfig(&id)
		conn, err := tls.Dial("tcp", h.addr, cfg)
		if err != nil {
			result <- -1
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		_, _ = conn.Write(proto.EncodeEnroll(codeOf(h.t, text), "Pixel 9"))
		var b [1]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			result <- -1
			return
		}
		result <- int(b[0])
	}()
	return result
}

var pairingField = regexp.MustCompile(`<textarea class="mono" id="pairing-text" readonly rows="5" aria-label="[^"]*">(browsarr:[A-Za-z0-9_-]+)</textarea>`)

func (b *browser) addPhone() (id, text string) {
	b.t.Helper()
	status, _, hdr := b.post("/add", nil)
	loc := hdr.Get("Location")
	if status != http.StatusSeeOther || !strings.HasPrefix(loc, "/offer?id=") {
		b.t.Fatalf("add: %d %q", status, loc)
	}
	_, page, _ := b.do("GET", loc, nil)
	m := pairingField.FindStringSubmatch(page)
	if m == nil {
		b.t.Fatalf("no pairing text on the offer page: %.500s", page)
	}
	return strings.TrimPrefix(loc, "/offer?id="), m[1]
}

func (h *harness) waitState(id string, want offerState) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		h.srv.mu.Lock()
		o := h.srv.offers[id]
		st := offerWaiting
		if o != nil {
			st = o.state
		}
		h.srv.mu.Unlock()
		if st == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Fatalf("offer %s never reached state %d", id, want)
}

func TestAPhoneWithThePagesCodeIsAddedAtOnce(t *testing.T) {
	h, _, b := loggedIn(t)
	id, text := b.addPhone()
	// the pairing text carries the address the page was opened at, for use at home
	if !strings.Contains(string(mustOffer(t, text)), `"`+h.addr+`"`) {
		t.Errorf("the page's own address is not in the pairing text")
	}
	if status, body, hdr := b.do("GET", "/offer/qr?id="+id, nil); status != 200 || hdr.Get("Content-Type") != "image/png" || !strings.HasPrefix(body, "\x89PNG") {
		t.Fatalf("QR: %d %s", status, hdr.Get("Content-Type"))
	}
	phone := newIdentity(t)
	fp := store.Fingerprint(phone.Leaf)
	// nothing to press on the page: the phone that has the code is in
	if got := <-h.phoneWaits(text, phone); got != proto.StatusOK {
		t.Fatalf("the phone got %d", got)
	}
	h.waitState(id, offerEnrolled)
	_, page, _ := b.do("GET", "/offer?id="+id, nil)
	if !strings.Contains(page, "Connected: Pixel 9") || !strings.Contains(page, short(fp)) || strings.Contains(page, `value="allow"`) {
		t.Fatalf("the page does not say the phone is connected: %.600s", page)
	}
	// the answers of 0.1.4 are gone
	if status, _, _ := b.post("/offer/answer", url.Values{"id": {id}, "fp": {fp}, "answer": {"allow"}}); status != http.StatusBadRequest {
		t.Fatalf("allow: %d", status)
	}
	devs := h.srv.Devices()
	if len(devs) != 1 || devs[0].Name != "Pixel 9" || devs[0].Via != "page" {
		t.Fatalf("devices: %+v", devs)
	}
	conn, status := h.talk(clientConfig(&phone), proto.EncodeConnect("192.168.0.10", 80))
	if status != proto.StatusOK {
		t.Fatalf("the new phone: %d", status)
	}
	// the code is spent
	if got := <-h.phoneWaits(text, newIdentity(t)); got != -1 {
		t.Fatalf("the spent code: %d", got)
	}
	// rename, then remove: the open tunnel is cut at once
	if status, _, _ := b.post("/phone/rename", url.Values{"fp": {fp}, "name": {"내 폰"}}); status != http.StatusSeeOther || h.srv.Devices()[0].Name != "내 폰" {
		t.Fatalf("rename: %d %+v", status, h.srv.Devices())
	}
	if status, _, _ := b.post("/phone/rename", url.Values{"fp": {fp}, "name": {"bad‮name"}}); status != http.StatusBadRequest {
		t.Fatalf("a name with a direction override: %d", status)
	}
	if status, page, _ := b.do("GET", "/phone/remove?fp="+fp, nil); status != 200 || len(h.srv.Devices()) != 1 || h.srv.Devices()[0].Revoked || !strings.Contains(page, "내 폰") {
		t.Fatalf("GET remove changed something: %d", status)
	}
	if status, _, _ := b.post("/phone/remove", url.Values{"fp": {fp}}); status != 200 {
		t.Fatalf("remove: %d", status)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("the removed phone's tunnel stayed open")
	}
	if c, status := h.talk(clientConfig(&phone), proto.EncodeStatus()); c != nil || status != -1 {
		t.Fatal("the removed phone still gets in")
	}
	log := h.audit()
	for _, want := range []string{`"event":"offer"`, `"event":"enroll","device":"Pixel 9"`, "fingerprint " + fp + ", code made on the page", `"event":"rename","device":"내 폰"`, `"event":"revoke","device":"내 폰"`} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

func mustOffer(t *testing.T, text string) []byte {
	raw, err := base64url(strings.TrimPrefix(text, "browsarr:"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestACancelledExpiredOrAlreadyKnownRequestEnrolsNothing(t *testing.T) {
	h, _, b := loggedIn(t)
	// cancelled on the page before a phone used it
	id, text := b.addPhone()
	b.post("/offer/answer", url.Values{"id": {id}, "answer": {"cancel"}})
	h.waitState(id, offerExpired)
	if got := <-h.phoneWaits(text, newIdentity(t)); got != -1 {
		t.Fatalf("cancelled: the phone got %d", got)
	}
	// a key that is connected already cannot be added a second time with a new code
	known := h.enroll("known")
	id, text = b.addPhone()
	if c, status := h.talk(clientConfig(&known), proto.EncodeEnroll(codeOf(t, text), "again")); status != proto.StatusBadRequest {
		t.Fatalf("a known key with a new code: %d", status)
	} else if c != nil {
		c.Close()
	}
	h.srv.Revoke(store.Fingerprint(known.Leaf))
	// a phone that lost its connection right after it sent the code asks again with the same key and code and
	// hears it is in; another key with the spent code gets nothing
	id, text = b.addPhone()
	away := newIdentity(t)
	conn, err := tls.Dial("tcp", h.addr, clientConfig(&away))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(proto.EncodeEnroll(codeOf(t, text), "leaver"))
	h.waitState(id, offerEnrolled)
	conn.Close()
	if got := <-h.phoneWaits(text, away); got != proto.StatusOK {
		t.Fatalf("the phone back after it was added: %d", got)
	}
	if got := <-h.phoneWaits(text, newIdentity(t)); got != -1 {
		t.Fatalf("another key with the spent code: %d", got)
	}
	h.srv.Revoke(store.Fingerprint(away.Leaf))
	// a code nobody used, after its ten minutes
	_, text = b.addPhone()
	h.shift(pairingWindow + time.Second)
	if got := <-h.phoneWaits(text, newIdentity(t)); got != -1 {
		t.Fatalf("an expired code: %d", got)
	}
	h.shift(0)
	n := 0
	for _, d := range h.srv.Devices() {
		if !d.Revoked {
			n++
		}
	}
	if n != 0 {
		t.Fatalf("%d devices enrolled", n)
	}
}

func TestThePageKeepsAtMostThreeOffersOpen(t *testing.T) {
	h, _, b := loggedIn(t)
	var texts []string
	for i := 0; i < maxPageOffers+1; i++ {
		_, text := b.addPhone()
		texts = append(texts, text)
	}
	open := 0
	h.srv.mu.Lock()
	for _, o := range h.srv.offers {
		if o.state == offerWaiting {
			open++
		}
	}
	h.srv.mu.Unlock()
	if open != maxPageOffers {
		t.Fatalf("%d offers open", open)
	}
	// the oldest was closed: its code no longer works, the newest does
	if got := <-h.phoneWaits(texts[0], newIdentity(t)); got != -1 {
		t.Fatalf("the oldest code: %d", got)
	}
	// and the terminal's own offer is not pushed out by the page
	h.srv.OpenPairing("terminal phone", nil)
	_, _ = b.addPhone()
	h.srv.mu.Lock()
	terminal := 0
	for _, o := range h.srv.offers {
		if o.origin == "terminal" && o.state == offerWaiting {
			terminal++
		}
	}
	h.srv.mu.Unlock()
	if terminal != 1 {
		t.Fatal("the page closed the terminal's offer")
	}
}

func TestThePageAndThePhonesShareTheProxyHost(t *testing.T) {
	h, proxy := startWeb(t, map[string]string{"BROWSARR_ADMIN_USER": "owner", "BROWSARR_ADMIN_PASSWORD_FILE": passwordFile(t)})
	p := proxied(t, proxy)
	if status, _ := p.login("owner", testPassword); status != http.StatusSeeOther {
		t.Fatalf("login through the proxy: %d", status)
	}
	_, text := p.addPhone()
	if strings.Contains(string(mustOffer(t, text)), "8080") {
		t.Error("the proxy listener's own address is in the pairing text")
	}
	// the phone pairs through the same listener, inside its WebSocket
	phone := newIdentity(t)
	d := h.phone(phone)
	done := make(chan int, 1)
	go func() {
		s, status := h.talkWS(proxy, d, proto.EncodeEnroll(codeOf(t, text), "iPhone"))
		if s != nil {
			s.Close()
		}
		done <- status
	}()
	if got := <-done; got != proto.StatusOK {
		t.Fatalf("the phone through the proxy: %d", got)
	}
	if s, status := h.talkWS(proxy, d, proto.EncodeConnect("192.168.0.10", 80)); status != proto.StatusOK {
		t.Fatalf("connect through the proxy: %d", status)
	} else {
		s.Close()
	}
	// the browser's Origin keeps the port of the proxy's https; the Host the proxy passes on does not have it
	p.origin = "https://browsarr.example.org:18444"
	if status, _, _ := p.post("/add", nil); status != http.StatusSeeOther {
		t.Errorf("an Origin with the proxy's port: %d", status)
	}
	p.origin = "https://evil.example.org"
	if status, _, _ := p.post("/add", nil); status != http.StatusForbidden {
		t.Errorf("another site through the proxy: %d", status)
	}
	p.origin = "http://browsarr.example.org"
	if status, _, _ := p.post("/add", nil); status != http.StatusForbidden {
		t.Errorf("plain http through the proxy: %d", status)
	}
	// a head that is not HTTP gets nothing; one too long gets nothing
	if got, _ := answer(t, proxy, "\x16\x03\x01garbage\r\n\r\n", time.Second); got != "" {
		t.Errorf("garbage: %q", got)
	}
	if got, _ := answer(t, proxy, "GET / HTTP/1.1\r\nHost: browsarr.example.org\r\nX: "+strings.Repeat("a", 9000)+"\r\n\r\n", time.Second); got != "" {
		t.Errorf("a long head: %q", got)
	}
}

func TestWithThePageOnlyAtHomeTheProxyDoesNotServeIt(t *testing.T) {
	h, proxy := startWeb(t, map[string]string{"BROWSARR_WEB": "lan"})
	got, _ := answer(t, proxy, "GET / HTTP/1.1\r\nHost: browsarr.example.org\r\n\r\n", time.Second)
	if got != "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" {
		t.Fatalf("proxy listener: %q", got)
	}
	// 127.0.0.1 is not an address of the home network: the https port does not serve it either
	if status, _, _ := h.browser().do("GET", "/", nil); status != -1 {
		t.Fatalf("loopback with lan: %d", status)
	}
	// the container's own Docker network (where Docker's own forwarding comes from) is not the home network
	own := []netip.Prefix{netip.MustParsePrefix("172.18.0.2/16"), netip.MustParsePrefix("127.0.0.1/8")}
	for addr, want := range map[string]bool{"192.168.0.23": true, "10.1.2.3": true, "127.0.0.1": false, "8.8.8.8": false,
		"169.254.1.1": false, "172.18.0.1": false, "172.18.0.9": false, "fd00::5": true, "2001:db8::1": false} {
		if got := lanSource(mustAddr(addr), own); got != want {
			t.Errorf("lanSource(%s) = %v", addr, got)
		}
	}
}

func TestAnAccountResetEndsSessionsAndKeepsPhones(t *testing.T) {
	h, _, b := loggedIn(t)
	h.enroll("phone")
	if err := h.srv.ResetAccount(); err != nil {
		t.Fatal(err)
	}
	if _, page, _ := b.do("GET", "/", nil); !strings.Contains(page, `action="/setup"`) {
		t.Fatal("after a reset the page does not offer a new account")
	}
	if len(h.srv.Devices()) != 1 {
		t.Fatal("the reset removed phones")
	}
	if !strings.Contains(h.audit(), `"event":"account_reset"`) {
		t.Fatal("the reset is not in the audit log")
	}
}

func TestLanguage(t *testing.T) {
	for in, want := range map[string]string{
		"": "en", "ko-KR,ko;q=0.9,en-US;q=0.8": "ko", "en-US,en;q=0.9,ko;q=0.8": "en", "ko": "ko", "de,ko;q=0.5": "en",
		"en;q=0.5,ko;q=0.9": "ko", "*": "en", "kok": "en",
	} {
		if got := pickLanguage(in); got != want {
			t.Errorf("%q: %s", in, got)
		}
	}
	// every word the page uses exists in both languages
	raw, _ := webAssets.ReadFile("webassets/layout.html")
	for _, m := range regexp.MustCompile(`\.T\.([a-z_]+)`).FindAllStringSubmatch(string(raw), -1) {
		for lang, words := range texts {
			if words[m[1]] == "" {
				t.Errorf("%s lacks %s", lang, m[1])
			}
		}
	}
	for k := range texts["ko"] {
		if texts["en"][k] == "" {
			t.Errorf("en lacks %s", k)
		}
	}
	for _, words := range texts {
		for k, v := range words {
			if strings.Contains(strings.ToLower(v), "relay") {
				t.Errorf("%s says relay", k)
			}
		}
	}
}

func TestNothingSecretReachesTheAuditLog(t *testing.T) {
	h, _, b := loggedIn(t)
	b.login("owner", "a wrong guess 12345")
	_, text := b.addPhone()
	id := newIdentity(t)
	<-h.phoneWaits(text, id)
	log := h.audit()
	code := strings.TrimPrefix(text, "browsarr:")
	off := string(mustOffer(t, text))
	for _, secret := range []string{testPassword, "a wrong guess", b.cookie, code[:20], off[strings.Index(off, `"code":"`)+8:][:16], b.csrf()} {
		if strings.Contains(log, secret) {
			t.Errorf("the audit log holds %q", secret)
		}
	}
	// the login records where it came from
	if !strings.Contains(log, `"event":"login","remote":"127.0.0.1"`) {
		t.Errorf("audit: %s", log)
	}
}

func FuzzProxyHead(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n"))
	f.Add([]byte("POST /login HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc"))
	f.Add([]byte("\r\n\r\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		br := bufio.NewReaderSize(bytes.NewReader(in), 8192)
		up, err := asksForUpgrade(br)
		end := bytes.Index(in, []byte("\r\n\r\n"))
		if end < 0 || end+4 > 8192 {
			if err == nil {
				t.Fatalf("a head without its end was taken: %q", in)
			}
			return
		}
		first := in[:end]
		if i := bytes.Index(first, []byte("\r\n")); i >= 0 {
			first = first[:i]
		}
		if !requestLine.Match(first) {
			if err == nil {
				t.Fatalf("a head that is not HTTP was taken: %q", in)
			}
			return
		}
		if err != nil {
			t.Fatalf("a whole head was refused: %q", in)
		}
		// nothing was consumed
		rest, _ := io.ReadAll(br)
		if !bytes.Equal(rest, in) {
			t.Fatal("the head was consumed")
		}
		_ = up
		_ = pickLanguage(string(in))
	})
}

var _ sync.Mutex
var _ = net.Dial

func base64url(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func (h *harness) offerCount() int {
	h.srv.mu.Lock()
	defer h.srv.mu.Unlock()
	return len(h.srv.offers)
}

// The phone apps are tested against the same file (shared/pairing-vectors.json in the apps' repository).
func TestPairingVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/pairing-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Status map[string]int `json:"status"`
		Links  []struct {
			In        string   `json:"in"`
			Valid     bool     `json:"valid"`
			Pin       string   `json:"pin"`
			Endpoints []string `json:"endpoints"`
			WS        []string `json:"ws"`
		} `json:"links"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{"ok": proto.StatusOK, "denied": proto.StatusDenied, "unreachable": proto.StatusUnreachable, "badRequest": proto.StatusBadRequest, "expired": proto.StatusExpired} {
		if v.Status[name] != want {
			t.Errorf("status %s: %d in the file, %d here", name, v.Status[name], want)
		}
	}
	for _, l := range v.Links {
		if !l.Valid {
			continue
		}
		var o PairingOffer
		body, err := base64url(strings.TrimPrefix(l.In, "browsarr:"))
		if err != nil || json.Unmarshal(body, &o) != nil || o.V != 1 || o.Pin != l.Pin || strings.Join(o.Endpoints, ",") != strings.Join(l.Endpoints, ",") || strings.Join(o.WS, ",") != strings.Join(l.WS, ",") {
			t.Errorf("%s does not read as %+v", l.In, l)
		}
	}
	// what the page makes is read the same way: the link is the pairing text, and the text is a valid URI
	h, _, b := loggedIn(t)
	_, text := b.addPhone()
	if u, err := url.Parse(text); err != nil || u.Scheme != "browsarr" || u.Opaque == "" {
		t.Fatalf("the pairing text is not a browsarr: link: %v", err)
	}
	_ = h
}

// A browser that does not trust the container's own certificate ends the handshake (and opens spare connections
// it drops). However often that happens, the address is not slowed down: the app on it must still get in.
func TestABrowserThatRefusesTheCertificateDoesNotSlowItsAddressDown(t *testing.T) {
	h, _ := startWeb(t, nil)
	id := h.enroll("phone")
	for i := 0; i < 3*failsPerMinute; i++ {
		cfg := &tls.Config{NextProtos: []string{"h2", "http/1.1"}} // no InsecureSkipVerify: the certificate is refused
		if c, err := tls.Dial("tcp", h.addr, cfg); err == nil {
			c.Close()
			t.Fatal("a browser trusted the container's own certificate")
		}
	}
	if h.srv.limiter.Blocked(mustAddr("127.0.0.1")) {
		t.Fatal("the address was blocked for a browser's refused certificates")
	}
	if conn, status := h.talk(clientConfig(&id), proto.EncodeStatus()); status != proto.StatusOK {
		t.Fatalf("the phone on the same address: %d", status)
	} else {
		conn.Close()
	}
	// the app's own failures still count as before
	stranger := newIdentity(t)
	for i := 0; i <= failsPerMinute; i++ {
		h.talk(clientConfig(&stranger), proto.EncodeStatus())
	}
	if !h.srv.limiter.Blocked(mustAddr("127.0.0.1")) {
		t.Fatal("failed app handshakes no longer slow an address down")
	}
}

// Opened from another app, a browser leaves out the SameSite=Strict cookie, shows the login form, and then sends
// the form with the cookie: that is a login like any other.
func TestALoginFormSentWithAStillValidSessionLogsIn(t *testing.T) {
	_, _, b := loggedIn(t)
	before := b.cookie
	if status, _ := b.login("owner", testPassword); status != http.StatusSeeOther || b.cookie == before || b.cookie == "" {
		t.Fatalf("status %d", status)
	}
	if _, page, _ := b.do("GET", "/", nil); !strings.Contains(page, `action="/add"`) {
		t.Fatal("not logged in")
	}
	if status, _ := b.login("owner", "wrong password!!"); status != 200 {
		t.Fatalf("a wrong password with a session: %d", status)
	}
}

// Through a reverse proxy the page lets nobody in until the browser's WebSocket came through that proxy: a proxy
// host without WebSockets would let the owner in but never the phones.
func TestThroughAProxyThePageWantsAWebSocketFirst(t *testing.T) {
	h, proxy := startWeb(t, map[string]string{"BROWSARR_ADMIN_USER": "owner", "BROWSARR_ADMIN_PASSWORD_FILE": passwordFile(t)})
	b := unchecked(t, proxy)
	status, page, _ := b.do("GET", "/", nil)
	if status != 200 || !strings.Contains(page, "data-wscheck") || strings.Contains(page, `action="/login"`) || strings.Contains(page, `action="/setup"`) {
		t.Fatalf("before the check: %d %.300s", status, page)
	}
	if b.check == "" {
		t.Fatal("no check id")
	}
	// the login form sent directly is refused, and so is a session made at the https port
	if status, _ := b.login("owner", testPassword); status != http.StatusForbidden || b.cookie != "" {
		t.Fatalf("a login before the check: %d", status)
	}
	direct := h.browser()
	direct.login("owner", testPassword)
	b.cookie = direct.cookie
	if status, page, _ := b.do("GET", "/", nil); status != 200 || strings.Contains(page, `action="/add"`) {
		t.Fatal("a session from the https port opened the page through the proxy without the check")
	}
	if status, _, _ := b.do("POST", "/add", url.Values{"csrf": {csrfField.FindStringSubmatch(func() string { _, p, _ := direct.do("GET", "/", nil); return p }())[1]}}); status != http.StatusForbidden || h.offerCount() != 0 {
		t.Fatalf("an action with a valid session and token but without the check: %d", status)
	}
	b.cookie = ""
	// what does not count as the check: each answered with the empty 404 and nothing marked
	for name, change := range map[string]func([]string) []string{
		"no Origin":        func(l []string) []string { return l[:7] },
		"another Origin":   func(l []string) []string { l[7] = "Origin: https://evil.example.org"; return l },
		"plain http":       func(l []string) []string { l[7] = "Origin: http://browsarr.example.org"; return l },
		"no id":            func(l []string) []string { return l[:8] },
		"a made-up id":     func(l []string) []string { l[8] = "Cookie: " + checkCookie + "=" + strings.Repeat("ab", 32); return l },
		"the phones' name": func(l []string) []string { l[6] = "Sec-WebSocket-Protocol: browsarr.v1"; return l },
		"another host":     func(l []string) []string { l[1] = "Host: evil.example.org"; return l },
		"no upgrade":       func(l []string) []string { l[3] = "Connection: keep-alive"; return l },
	} {
		if got := b.wsCheck(change); got != "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" {
			t.Errorf("%s: %q", name, got)
		}
		if _, page, _ := b.do("GET", "/", nil); !strings.Contains(page, "data-wscheck") {
			t.Fatalf("%s passed the check", name)
		}
	}
	// the check: answered, closed at once, and carries nothing (a TLS hello after it gets no answer)
	got := b.wsCheck(func(l []string) []string {
		l[len(l)-1] += "\r\n\r\n\x16\x03\x01\x00\x05hello"
		return l
	})
	if !strings.HasPrefix(got, "HTTP/1.1 101") || !strings.Contains(got, "Sec-WebSocket-Protocol: "+checkProtocol) || !strings.HasSuffix(got, "\x88\x02\x03\xe8") {
		t.Fatalf("the check: %q", got)
	}
	if status, page, _ := b.do("GET", "/", nil); status != 200 || !strings.Contains(page, `action="/login"`) {
		t.Fatalf("after the check: %d", status)
	}
	if status, _ := b.login("owner", testPassword); status != http.StatusSeeOther {
		t.Fatalf("login after the check: %d", status)
	}
	// the phones' tunnel does not answer the check's name, and a phone's handshake on the check path is not the check
	if got, _ := answer(t, proxy, "GET / HTTP/1.1\r\nHost: browsarr.example.org\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: "+checkProtocol+"\r\n\r\n", time.Second); got != "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" {
		t.Errorf("the tunnel asked with the check's name: %q", got)
	}
	if got, _ := answer(t, proxy, "GET "+checkPath+" HTTP/1.1\r\nHost: browsarr.example.org\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: browsarr.v1\r\n\r\n", time.Second); strings.HasPrefix(got, "HTTP/1.1 101") {
		t.Errorf("the check path opened a tunnel: %q", got)
	}
	// the https port has no such gate
	if _, page, _ := h.browser().do("GET", "/", nil); !strings.Contains(page, `action="/login"`) {
		t.Fatal("the https port asks for the check")
	}
}

// "Connect this phone" (0.1.5): an intent URL for the app's package on Android, with this page as the fallback
// when no app takes it; browsarr://pair/<payload> elsewhere. The forms are the ones in the shared vectors, which
// the apps read. The page never leaves the phone without a way on: the explanation is there with noapp=1 (and
// under the button for browsers without a script), with the text to copy.
func TestTheConnectLinkHasAFormForEachBrowserAndAWayOnWhenNoAppTakesIt(t *testing.T) {
	raw, err := os.ReadFile("testdata/pairing-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Emit map[string]string `json:"emit"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	h, _, b := loggedIn(t)
	id, text := b.addPhone()
	payload := strings.TrimPrefix(text, "browsarr:")
	fallback := url.QueryEscape("https://" + h.addr + "/noapp?id=" + id)
	fill := func(form string) string {
		return strings.NewReplacer("{payload}", payload, "{fallback}", fallback).Replace(form)
	}
	href := regexp.MustCompile(`id="applink" href="([^"]+)"`)
	for _, c := range []struct{ ua, want string }{
		{"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36", fill(v.Emit["android"])},
		{"Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S921N) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0 Mobile Safari/537.36", fill(v.Emit["android"])},
		{"Mozilla/5.0 (Android 15; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0", fill(v.Emit["android"])},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", fill(v.Emit["other"])},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1", fill(v.Emit["other"])},
		{"", fill(v.Emit["other"])},
	} {
		_, page, _ := b.do("GET", "/offer?id="+id, nil, "User-Agent", c.ua)
		m := href.FindStringSubmatch(page)
		if m == nil {
			t.Fatalf("%s: no link: %.400s", c.ua, page)
		}
		if got := html.UnescapeString(m[1]); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.ua, got, c.want)
		}
		// the explanation and the copy button: hidden until no app took the link; the hint under the button always
		if !strings.Contains(page, `id="applink-failed" role="alert" hidden`) || strings.Contains(page, `id="as-text" open`) ||
			!strings.Contains(page, "If it does not, use \"Enter as text\" below.") && !strings.Contains(page, "If it does not, use &#34;Enter as text&#34; below.") ||
			!strings.Contains(page, `id="copy-text" hidden`) || !strings.Contains(page, `<noscript><meta http-equiv="refresh" content="4"></noscript>`) {
			t.Fatalf("%s: the page lacks its way on: %.2000s", c.ua, page)
		}
	}
	// Chrome's fallback (or the page's script) says no app took the link: the page says so, and keeps the text open
	for lang, want := range map[string]string{"en-US,en;q=0.9": "The Browsarr app did not open.", "ko-KR,ko;q=0.9,en;q=0.8": "Browsarr 앱이 열리지 않았습니다."} {
		_, page, _ := b.do("GET", "/offer?id="+id+"&noapp=1", nil, "Accept-Language", lang)
		if strings.Contains(page, `id="applink-failed" role="alert" hidden`) || !strings.Contains(page, `id="as-text" open`) ||
			!strings.Contains(page, want) || !strings.Contains(page, ">"+text+"</textarea>") || !strings.Contains(page, "0.1.20") {
			t.Fatalf("%s: noapp=1 does not explain: %.2000s", lang, page)
		}
	}
	// Chrome's fallback page: no login needed (Chrome's own navigation carries no SameSite=Strict cookie), no secret
	// on it, a link back to the offer with the text open; an id that is not one is not put into the link
	for _, c := range []struct{ id, next string }{{id, "/offer?id=" + id + "&amp;noapp=1"}, {"x\"><script>", "/"}, {"", "/"}} {
		anon := h.browser()
		status, page, _ := anon.do("GET", "/noapp?id="+url.QueryEscape(c.id), nil, "Accept-Language", "ko")
		if status != 200 || !strings.Contains(page, "Browsarr 앱이 열리지 않았습니다.") || !strings.Contains(page, `href="`+c.next+`"`) ||
			strings.Contains(page, payload[:20]) || strings.Contains(page, "<script>") {
			t.Fatalf("/noapp?id=%q: %d %.1500s", c.id, status, page)
		}
	}
	// through the reverse proxy the fallback is the proxy's address; the link still names the app's package
	if got := pairingLink(text, "Android", ""); got != fill(v.Emit["androidNoFallback"]) {
		t.Errorf("without a fallback: %s", got)
	}
	// the script the page loads is the page's own file (CSP script-src 'self'), and it handles the link and the copy
	if status, js, _ := b.do("GET", "/app.js", nil); status != 200 || !strings.Contains(js, `getElementById("applink")`) || !strings.Contains(js, "clipboard") {
		t.Fatalf("app.js: %d", status)
	}
}

func TestThePageOriginThroughTheProxyIsTheConfiguredAddress(t *testing.T) {
	w := &webState{s: &Server{cfg: Config{WSEndpoints: []WSEndpoint{{Host: "browsarr.example.org", Port: 18444, Path: "/"}, {Host: "other.example.org", Port: 443, Path: "/x"}}}}}
	for host, want := range map[string]string{"browsarr.example.org": "https://browsarr.example.org:18444", "Browsarr.Example.org:443": "https://browsarr.example.org:18444", "other.example.org": "", "x.example.org": ""} {
		q := &request{r: &http.Request{Host: host}, from: session{via: "proxy"}}
		if got := w.pageOrigin(q); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
	q := &request{r: &http.Request{Host: "192.168.0.5:8443"}}
	if got := w.pageOrigin(q); got != "https://192.168.0.5:8443" {
		t.Errorf("on the https port: %q", got)
	}
}

// 0.1.7: the proxy listener opened directly (by an address, or by a name of the https port) sends a browser to the
// https page, and only ever to one of the container's own configured addresses inside the home network.
func TestTheProxyListenerOpenedDirectlySendsTheBrowserToTheHTTPSPage(t *testing.T) {
	_, proxy := startWeb(t, map[string]string{"BROWSARR_ENDPOINTS": "home.example.org:8443,192.168.0.5:8443,nas.lan:9443,wss://browsarr.example.org"})
	p := unchecked(t, proxy)
	for _, c := range []struct{ host, to string }{
		{"192.168.0.5:8444", "https://192.168.0.5:8443/"},
		{"192.168.0.9:8444", "https://192.168.0.5:8443/"}, // another address: the first home endpoint, never the request's
		{"nas.lan:8444", "https://nas.lan:9443/"},
		{"NAS.LAN", "https://nas.lan:9443/"},
		{"10.9.9.9", "https://192.168.0.5:8443/"},
		{"[fd00::1]:8444", "https://192.168.0.5:8443/"},
		{"home.example.org", "https://192.168.0.5:8443/"}, // a name of the https port: the page at home
	} {
		p.host = c.host
		for _, method := range []string{"GET", "HEAD"} {
			status, _, hdr := p.do(method, "/some/path?x=1", nil)
			if status != http.StatusFound || hdr.Get("Location") != c.to || hdr.Get("Browsarr-Page") != c.to {
				t.Errorf("%s %s: %d %q %q", method, c.host, status, hdr.Get("Location"), hdr.Get("Browsarr-Page"))
			}
			if hdr.Get("Cache-Control") != "no-store" {
				t.Errorf("%s %s: the redirect may be cached: %q", method, c.host, hdr.Get("Cache-Control"))
			}
		}
	}
	// an unknown name stays an unknown name, and a form is not redirected
	for _, host := range []string{"evil.example.com", "192.168.0.5.evil.example.com", "nas.lan.evil.example.com"} {
		p.host = host
		if status, _, hdr := p.do("GET", "/", nil); status != http.StatusMisdirectedRequest || hdr.Get("Location") != "" {
			t.Errorf("%s: %d %q", host, status, hdr.Get("Location"))
		}
	}
	p.host = "192.168.0.5:8444"
	if status, _, hdr := p.do("POST", "/login", url.Values{"user": {"x"}}); status == http.StatusFound || hdr.Get("Location") != "" {
		t.Errorf("a form on the listener by address: %d %q", status, hdr.Get("Location"))
	}
	// the proxy's own name is served as before
	p.host = "browsarr.example.org"
	if status, _, hdr := p.do("GET", "/", nil); status == http.StatusFound || hdr.Get("Location") != "" {
		t.Errorf("the proxy's name: %d %q", status, hdr.Get("Location"))
	}
}

// Without an endpoint inside the home network the listener by address keeps its note, now with a link.
func TestTheProxyListenerWithoutAHomeEndpointLinksToHTTPS(t *testing.T) {
	_, proxy := startWeb(t, nil)
	p := unchecked(t, proxy)
	p.host = "192.168.0.5:8080"
	status, page, hdr := p.do("GET", "/", nil)
	if status != http.StatusMisdirectedRequest || hdr.Get("Location") != "" || !strings.Contains(page, `href="https://192.168.0.5:8443/"`) {
		t.Errorf("%d %q %.400s", status, hdr.Get("Location"), page)
	}
	p.host = "203.0.113.7"
	if _, page, _ = p.do("GET", "/", nil); strings.Contains(page, `href="https://203.0.113.7`) {
		t.Errorf("a public address became a link: %.400s", page)
	}
}

// The page's icons are served before login, to anyone, and are real pictures of the mark.
func TestTheIconsAreServedBeforeLogin(t *testing.T) {
	h, proxy := startWeb(t, nil)
	b := h.browser()
	for _, c := range []struct{ path, kind, magic string }{
		{"/favicon.ico", "image/x-icon", "\x00\x00\x01\x00"},
		{"/apple-touch-icon.png", "image/png", "\x89PNG"},
		{"/favicon.svg", "image/svg+xml", "<svg"},
	} {
		for _, br := range []*browser{b, unchecked(t, proxy)} {
			status, body, hdr := br.do("GET", c.path, nil)
			if status != 200 || hdr.Get("Content-Type") != c.kind || !strings.HasPrefix(body, c.magic) || len(body) > 64*1024 {
				t.Errorf("%s: %d %q %d bytes", c.path, status, hdr.Get("Content-Type"), len(body))
			}
		}
	}
	_, page, _ := b.do("GET", "/", nil)
	for _, link := range []string{`href="/favicon.ico"`, `rel="apple-touch-icon" href="/apple-touch-icon.png"`} {
		if !strings.Contains(page, link) {
			t.Errorf("the page does not link %s", link)
		}
	}
	// the icon file holds 16, 32 and 48 pixels, each a PNG
	_, ico, _ := b.do("GET", "/favicon.ico", nil)
	raw := []byte(ico)
	if len(raw) < 6+3*16 || raw[4] != 3 {
		t.Fatalf("favicon.ico entries: % x", raw[:6])
	}
	for i, want := range []int{16, 32, 48} {
		e := raw[6+16*i:]
		off := int(e[12]) | int(e[13])<<8 | int(e[14])<<16 | int(e[15])<<24
		if int(e[0]) != want || off >= len(raw) || !strings.HasPrefix(string(raw[off:]), "\x89PNG") {
			t.Errorf("entry %d: %d px at %d", i, e[0], off)
		}
	}
	_, touch, _ := b.do("GET", "/apple-touch-icon.png", nil)
	img, err := png.Decode(strings.NewReader(touch))
	if err != nil || img.Bounds().Dx() != 180 || img.Bounds().Dy() != 180 {
		t.Fatalf("apple-touch-icon.png: %v", err)
	}
	// navy plate at the corner, off-white stem, teal dot: the mark of mark.svg
	for _, c := range []struct {
		x, y    int
		r, g, b uint32
	}{{2, 2, 0x0D, 0x11, 0x1C}, {62, 90, 0xF4, 0xF6, 0xFA}, {97, 107, 0x6F, 0xD3, 0xC4}} {
		r, g, bl, _ := img.At(c.x, c.y).RGBA()
		if r>>8 != c.r || g>>8 != c.g || bl>>8 != c.b {
			t.Errorf("(%d,%d) = %02x%02x%02x", c.x, c.y, r>>8, g>>8, bl>>8)
		}
	}
}
