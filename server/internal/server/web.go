package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"rsc.io/qr"

	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/store"
	"github.com/Namho-Kang/browsarr/server/internal/ws"
)

// The web page: one account logs in and adds, renames and removes phones. It is reached on the https port (a
// browser's TLS handshake, told apart from the app's by ALPN) and, when a reverse proxy is set up, through the
// proxy host that also carries the phones' connections. Everything it needs is inside the binary.

//go:embed webassets
var webAssets embed.FS

const (
	sessionCookie   = "__Host-browsarr" // __Host-: the browser keeps it only over https, for this host, for every path
	checkCookie     = "__Host-browsarr-ws"
	checkPath       = "/.browsarr-check"  // the WebSocket the page opens through a reverse proxy to show it passes WebSockets
	checkProtocol   = "browsarr.check.v1" // its subprotocol; the phones' tunnel is browsarr.v1 and never answers this
	checkWait       = 10 * time.Minute    // a visitor who has not passed the check yet
	maxChecks       = 1024
	sessionIdle     = 30 * time.Minute
	sessionMax      = 12 * time.Hour
	maxSessions     = 20
	maxWebConns     = 32
	maxFormBytes    = 8 << 10
	loginBurst      = 5                // failed logins an address (or the proxy, or the internet as a whole) may make at once
	loginRefill     = 30 * time.Second // and then one more every 30 seconds
	publicBurst     = 10
	maxThrottleKeys = 10000
	contentSecurity = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

type webSession struct {
	csrf       string
	created    time.Time
	seen       time.Time
	generation int
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) take(now time.Time, burst float64) bool {
	if b.last.IsZero() {
		b.tokens = burst
	} else {
		b.tokens += now.Sub(b.last).Seconds() / loginRefill.Seconds()
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (b *bucket) give(burst float64) {
	if b.tokens++; b.tokens > burst {
		b.tokens = burst
	}
}

type webState struct {
	s     *Server
	srv   *http.Server
	ln    *connListener
	slots chan struct{}
	hash  chan struct{} // slow hashes running at once
	pages *template.Template

	mu       sync.Mutex
	sessions map[[32]byte]*webSession
	checks   map[[32]byte]*wsCheck    // visitors through the reverse proxy, and whether their WebSocket came through
	proxy    bucket                   // every login through the reverse proxy: they all come from the proxy's address
	public   bucket                   // every login from a public address on the https port, together
	per      map[netip.Prefix]*bucket // each address on the https port
}

// webConn is a connection handed to the page, with where it came from.
type webConn struct {
	net.Conn
	from session
	once sync.Once
	free func()
}

func (c *webConn) Close() error {
	c.once.Do(c.free)
	return c.Conn.Close()
}

// connListener gives net/http the connections the listeners hand over.
type connListener struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *connListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *connListener) Addr() net.Addr { return &net.TCPAddr{} }

type connKey struct{}

func (s *Server) webOn() bool { return s.web != nil }

// webOnProxy: the page is served through the reverse proxy as well (BROWSARR_WEB=on).
func (s *Server) webOnProxy() bool { return s.web != nil && s.cfg.Web == "on" }

func newWeb(s *Server) (*webState, error) {
	pages, err := template.ParseFS(webAssets, "webassets/*.html")
	if err != nil {
		return nil, err
	}
	w := &webState{
		s: s, slots: make(chan struct{}, maxWebConns), hash: make(chan struct{}, 2), pages: pages,
		sessions: map[[32]byte]*webSession{}, per: map[netip.Prefix]*bucket{}, checks: map[[32]byte]*wsCheck{},
		ln: &connListener{ch: make(chan net.Conn), done: make(chan struct{})},
	}
	w.srv = &http.Server{
		Handler:           w,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
		// nothing a visitor sends ends up on the container's output
		ErrorLog:    log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) },
	}
	return w, nil
}

func (w *webState) run(ctx context.Context) {
	go func() {
		<-ctx.Done()
		w.ln.Close()
		_ = w.srv.Close()
	}()
	_ = w.srv.Serve(w.ln)
}

// take hands a connection to the page, or closes it when the page may not serve it or all places are taken.
func (w *webState) take(conn net.Conn, from session) {
	if w.s.cfg.Web == "lan" && (from.via != "" || !lanSource(from.remote, localNetworks())) {
		conn.Close()
		return
	}
	select {
	case w.slots <- struct{}{}:
	default:
		conn.Close()
		return
	}
	c := &webConn{Conn: conn, from: from, free: func() { <-w.slots }}
	select {
	case w.ln.ch <- c:
	case <-w.ln.done:
		c.Close()
	case <-time.After(handshakeTimeout):
		c.Close()
	}
}

// lanSource: a private address that is not on the container's own (Docker) networks. Connections that Docker
// itself forwards (from the host, over IPv6, rootless Docker) come from the container's own network and are
// not counted as the home network.
func lanSource(addr netip.Addr, own []netip.Prefix) bool {
	if !addr.IsValid() || !addr.IsPrivate() {
		return false
	}
	for _, p := range own {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// ---- the request path ----

type request struct {
	w       http.ResponseWriter
	r       *http.Request
	from    session
	lang    string
	t       map[string]string
	sess    *webSession
	sessKey [32]byte
}

func (w *webState) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	h := rw.Header()
	h.Set("Content-Security-Policy", contentSecurity)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	// not no-referrer: with it, browsers send "Origin: null" with the page's own forms, and those are told apart by Origin
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	conn, _ := r.Context().Value(connKey{}).(*webConn)
	if conn == nil {
		http.Error(rw, "", http.StatusInternalServerError)
		return
	}
	lang := pickLanguage(r.Header.Get("Accept-Language"))
	q := &request{w: rw, r: r, from: conn.from, lang: lang, t: texts[lang]}
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodHead {
		h.Set("Allow", "GET, POST")
		w.message(q, http.StatusMethodNotAllowed, q.t["err_method"], "")
		return
	}
	// the style sheet and the mark are the same for everyone, also on the page that explains an unknown name
	switch r.URL.Path {
	case "/favicon.svg":
		w.asset(q, "webassets/mark.svg", "image/svg+xml")
		return
	case "/favicon.ico":
		w.asset(q, "webassets/favicon.ico", "image/x-icon")
		return
	case "/apple-touch-icon.png":
		w.asset(q, "webassets/apple-touch-icon.png", "image/png")
		return
	case "/app.css":
		w.asset(q, "webassets/app.css", "text/css; charset=utf-8")
		return
	case "/app.js":
		w.asset(q, "webassets/app.js", "text/javascript; charset=utf-8")
		return
	}
	if !w.knownHost(q) {
		return
	}
	// Through a reverse proxy nothing but the explanation is shown until the browser has opened a WebSocket
	// through that same proxy: a proxy host that does not pass WebSockets would let the owner in but never the
	// phones, so it is caught here, at the first visit.
	if q.from.via != "" && !w.checkPassed(q) {
		w.gate(q)
		return
	}
	// Chrome's fallback when no app took "Connect this phone". Chrome opens it as a new navigation, which carries no
	// SameSite=Strict cookie: the page holds no secret and leads back to the offer by a link of this page.
	if r.URL.Path == "/noapp" && r.Method != http.MethodPost {
		w.noApp(q)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(rw, r.Body, maxFormBytes)
		if !sameOrigin(r, q.from.via != "") {
			w.message(q, http.StatusForbidden, q.t["err_origin"], "/")
			return
		}
		if err := r.ParseForm(); err != nil {
			w.message(q, http.StatusBadRequest, q.t["err_form"], "/")
			return
		}
	}
	if !w.s.accounts.Exists() {
		w.firstRun(q)
		return
	}
	// A login form is always taken as one, also from a browser that still has a session: with SameSite=Strict
	// the browser does not send the cookie when the page was opened from another app (the phone app's "Open in
	// browser"), so the owner sees the login form although the session is still there.
	if !w.session(q) || (r.Method == http.MethodPost && r.URL.Path == "/login") {
		q.sess = nil
		w.loggedOut(q)
		return
	}
	if r.Method == http.MethodPost && subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(q.sess.csrf)) != 1 {
		w.message(q, http.StatusForbidden, q.t["err_origin"], "/")
		return
	}
	w.loggedIn(q)
}

// knownHost refuses a Host the container was not told about. A web page elsewhere that points a name of its own
// at the container's address (DNS rebinding) sends that name, and gets nothing.
func (w *webState) knownHost(q *request) bool {
	host := strings.ToLower(q.r.Host)
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	name = strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")
	literal := false
	if addr, err := netip.ParseAddr(name); err == nil && addr.Zone() == "" {
		literal = true
	}
	if q.from.via == "" {
		// on the https port: the owner's own address for the container, or a configured name
		if literal || w.s.knownName(name, false) {
			return true
		}
	} else {
		if !literal && w.s.knownName(name, true) {
			return true
		}
		if literal || w.s.knownName(name, false) {
			// The proxy listener opened directly (by its address inside the network, or by a name of the https
			// port): plain http, no place for a password. A browser is sent to the https page, and only ever to
			// one of the container's own configured addresses: the request picks among them, nothing more.
			if page := w.s.pageAddress(name); page != "" && (q.r.Method == http.MethodGet || q.r.Method == http.MethodHead) {
				q.w.Header().Set(pageHeader, page)
				http.Redirect(q.w, q.r, page, http.StatusFound)
				return false
			}
			if literal {
				next := ""
				if addr, err := netip.ParseAddr(name); err == nil && addr.IsPrivate() {
					next = "https://" + net.JoinHostPort(addr.String(), "8443") + "/"
				}
				w.messageArgs(q, http.StatusMisdirectedRequest, q.t["err_plain"], next, name)
				return false
			}
		}
	}
	w.messageArgs(q, http.StatusMisdirectedRequest, q.t["err_host"], "", name)
	return false
}

// pageHeader marks the redirect from the proxy listener to the https page (0.1.7): the phone app recognises it by
// this header having the same value as Location, and then keeps the https address for the tile.
const pageHeader = "Browsarr-Page"

// pageAddress is the https page a browser on the proxy listener is sent to: the configured host:port endpoint
// inside the home network whose host is [name], else the first such endpoint; "" when none is configured.
func (s *Server) pageAddress(name string) string {
	first := ""
	for _, e := range s.cfg.Endpoints {
		h, _, err := net.SplitHostPort(e)
		if err != nil || !homeHost(h) {
			continue
		}
		page := "https://" + e + "/"
		if strings.EqualFold(h, name) {
			return page
		}
		if first == "" {
			first = page
		}
	}
	return first
}

// homeHost: an address or name that only exists inside a home network (a private or link-local IP address, a
// name without a dot, or a name under .local, .lan, .home, .home.arpa or .internal).
func homeHost(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.IsPrivate() || addr.IsLinkLocalUnicast()
	}
	if h == "" || h == "localhost" {
		return false
	}
	if !strings.Contains(h, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".lan", ".home", ".home.arpa", ".internal"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return false
}

func (s *Server) knownName(name string, proxied bool) bool {
	if !proxied {
		for _, e := range s.cfg.Endpoints {
			if h, _, err := net.SplitHostPort(e); err == nil && strings.EqualFold(h, name) {
				return true
			}
		}
	}
	for _, e := range s.cfg.WSEndpoints {
		if strings.EqualFold(e.Host, name) {
			return true
		}
	}
	return false
}

// sameOrigin: a form may only be sent from the page itself. Browsers send Origin with every POST; a request from
// another site (or a sandboxed "null" origin) is refused, and so is anything Fetch Metadata calls cross-site.
// Through a reverse proxy the Host the container sees has lost the port the browser used (Nginx Proxy Manager
// passes $host), so there the names are compared without ports.
func sameOrigin(r *http.Request, proxied bool) bool {
	if o := r.Header.Get("Origin"); o != "" {
		if proxied {
			u, err := url.Parse(o)
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if err != nil || u.Scheme != "https" || u.Path != "" || !strings.EqualFold(u.Hostname(), host) {
				return false
			}
		} else if o != "https://"+r.Host {
			return false
		}
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return false
	}
	return true
}

func pickLanguage(accept string) string {
	// the language the browser puts first, by its weight; Korean only when that is Korean
	best, bestQ := "", -1.0
	for _, part := range strings.Split(accept, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				q = f
			}
		}
		if tag != "" && tag != "*" && q > bestQ {
			best, bestQ = strings.ToLower(tag), q
		}
	}
	if best == "ko" || strings.HasPrefix(best, "ko-") {
		return "ko"
	}
	return "en"
}

func (w *webState) asset(q *request, path, kind string) {
	raw, err := webAssets.ReadFile(path)
	if err != nil {
		http.NotFound(q.w, q.r)
		return
	}
	q.w.Header().Set("Content-Type", kind)
	q.w.Header().Set("Cache-Control", "no-cache")
	_, _ = q.w.Write(raw)
}

// ---- the WebSocket check through a reverse proxy ----

type wsCheck struct {
	created time.Time
	passed  time.Time // zero until the WebSocket came through
}

func cookieKey(r *http.Request, name string) ([32]byte, bool) {
	c, err := r.Cookie(name)
	if err != nil || len(c.Value) != 64 {
		return [32]byte{}, false
	}
	raw, err := hex.DecodeString(c.Value)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(raw), true
}

// checkPassed: this browser opened the check WebSocket through the proxy, within the last 12 hours.
func (w *webState) checkPassed(q *request) bool {
	key, ok := cookieKey(q.r, checkCookie)
	if !ok {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	c := w.checks[key]
	return c != nil && !c.passed.IsZero() && w.s.now().Sub(c.passed) < sessionMax
}

// gate shows the explanation and gives the browser the id its check WebSocket will carry. Nothing else is
// served: no login, no account creation, no page behind the login.
func (w *webState) gate(q *request) {
	if q.r.URL.Path == checkPath {
		// the check's own address without an upgrade: the proxy dropped it
		http.NotFound(q.w, q.r)
		return
	}
	now := w.s.now()
	key, ok := cookieKey(q.r, checkCookie)
	w.mu.Lock()
	if ok {
		if c := w.checks[key]; c == nil || now.Sub(c.created) > checkWait {
			ok = false
		}
	}
	if !ok {
		for k, c := range w.checks {
			if now.Sub(c.created) > checkWait && (c.passed.IsZero() || now.Sub(c.passed) > sessionMax) {
				delete(w.checks, k)
			}
		}
		if len(w.checks) >= maxChecks {
			var oldest [32]byte
			var at time.Time
			for k, c := range w.checks {
				if at.IsZero() || c.created.Before(at) {
					oldest, at = k, c.created
				}
			}
			delete(w.checks, oldest)
		}
		id := make([]byte, 32)
		if _, err := rand.Read(id); err != nil {
			panic(err)
		}
		w.checks[sha256.Sum256(id)] = &wsCheck{created: now}
		http.SetCookie(q.w, &http.Cookie{Name: checkCookie, Value: hex.EncodeToString(id), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	w.mu.Unlock()
	status := http.StatusOK
	if q.r.Method == http.MethodPost {
		status = http.StatusForbidden
	}
	w.render(q, status, page{View: "wsgate", WSCheck: true})
}

// passCheck answers the check WebSocket that came through the reverse proxy listener (head already peeked in br):
// with a well-formed upgrade from the page's own origin carrying a check id this container gave out, the id is
// marked and the WebSocket is answered and closed at once. It carries nothing: no byte after the upgrade is read.
func (w *webState) passCheck(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	origin, err := url.Parse(req.Header.Get("Origin"))
	key := req.Header.Get("Sec-WebSocket-Key")
	rawKey, kerr := base64.StdEncoding.DecodeString(key)
	offered := false
	for _, v := range req.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			offered = offered || strings.TrimSpace(p) == checkProtocol
		}
	}
	id, idOK := cookieKey(req, checkCookie)
	good := req.Method == http.MethodGet && req.URL.Path == checkPath && req.URL.RawQuery == "" && req.ContentLength <= 0 &&
		strings.EqualFold(req.Header.Get("Upgrade"), "websocket") && headerHas(req.Header.Get("Connection"), "upgrade") &&
		req.Header.Get("Sec-WebSocket-Version") == "13" && kerr == nil && len(rawKey) == 16 && offered &&
		w.s.knownName(strings.ToLower(host), true) && err == nil && origin.Scheme == "https" && strings.EqualFold(origin.Hostname(), host) && idOK
	if good {
		now := w.s.now()
		w.mu.Lock()
		c := w.checks[id]
		good = c != nil && now.Sub(c.created) <= checkWait
		if good {
			c.passed = now
		}
		w.mu.Unlock()
	}
	if !good {
		_, _ = conn.Write([]byte(ws.NotFound))
		return
	}
	_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		ws.AcceptKey(key) + "\r\nSec-WebSocket-Protocol: " + checkProtocol + "\r\n\r\n"))
	// a close frame (normal closure) and the end of the connection
	_, _ = conn.Write([]byte{0x88, 0x02, 0x03, 0xe8})
}

func headerHas(value, token string) bool {
	for _, p := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(p), token) {
			return true
		}
	}
	return false
}

// ---- sessions ----

func (w *webState) session(q *request) bool {
	c, err := q.r.Cookie(sessionCookie)
	if err != nil || len(c.Value) != 64 {
		return false
	}
	raw, err := hex.DecodeString(c.Value)
	if err != nil {
		return false
	}
	key := sha256.Sum256(raw)
	now := w.s.now()
	gen := w.s.accounts.Generation()
	w.mu.Lock()
	defer w.mu.Unlock()
	sess, ok := w.sessions[key]
	if !ok {
		return false
	}
	if now.Sub(sess.seen) > sessionIdle || now.Sub(sess.created) > sessionMax || sess.generation != gen {
		delete(w.sessions, key)
		return false
	}
	sess.seen = now
	q.sess, q.sessKey = sess, key
	return true
}

// login starts a new session (a new id every time: an id from before the login is never taken over).
func (w *webState) login(q *request) {
	id := make([]byte, 32)
	csrf := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		panic(err)
	}
	if _, err := rand.Read(csrf); err != nil {
		panic(err)
	}
	now := w.s.now()
	key := sha256.Sum256(id)
	w.mu.Lock()
	if len(w.sessions) >= maxSessions {
		var oldest [32]byte
		var oldestSeen time.Time
		for k, s := range w.sessions {
			if oldestSeen.IsZero() || s.seen.Before(oldestSeen) {
				oldest, oldestSeen = k, s.seen
			}
		}
		delete(w.sessions, oldest)
	}
	w.sessions[key] = &webSession{csrf: hex.EncodeToString(csrf), created: now, seen: now, generation: w.s.accounts.Generation()}
	w.mu.Unlock()
	http.SetCookie(q.w, &http.Cookie{Name: sessionCookie, Value: hex.EncodeToString(id), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (w *webState) logout(q *request) {
	w.mu.Lock()
	delete(w.sessions, q.sessKey)
	w.mu.Unlock()
	http.SetCookie(q.w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

// dropAll ends every session (the account was reset or its password changed).
func (w *webState) dropAll() {
	w.mu.Lock()
	w.sessions = map[[32]byte]*webSession{}
	w.mu.Unlock()
}

// ---- password attempts ----

// attempt takes a place for one password check, or says to wait. Failures are limited per address on the https
// port, for all public addresses together, and for everything through the reverse proxy together (which all
// comes from the proxy's address). A success gives the place back. Nothing stays blocked: places come back one
// every 30 seconds.
func (w *webState) attempt(q *request) (done func(ok bool), allowed bool) {
	now := w.s.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	if q.from.via != "" {
		if !w.proxy.take(now, loginBurst) {
			return nil, false
		}
		return func(ok bool) {
			if ok {
				w.mu.Lock()
				w.proxy.give(loginBurst)
				w.mu.Unlock()
			}
		}, true
	}
	key := limitKey(q.from.remote)
	b := w.per[key]
	if b == nil {
		if len(w.per) >= maxThrottleKeys {
			// forget the addresses that have all their places back: they lose nothing by being forgotten
			for k, other := range w.per {
				if other.tokens+now.Sub(other.last).Seconds()/loginRefill.Seconds() >= loginBurst {
					delete(w.per, k)
				}
			}
		}
		b = &bucket{}
		w.per[key] = b
	}
	public := !q.from.remote.IsPrivate()
	if !b.take(now, loginBurst) {
		return nil, false
	}
	if public && !w.public.take(now, publicBurst) {
		b.give(loginBurst)
		return nil, false
	}
	return func(ok bool) {
		if ok {
			w.mu.Lock()
			b.give(loginBurst)
			if public {
				w.public.give(publicBurst)
			}
			w.mu.Unlock()
		}
	}, true
}

// slow runs a password hash; at most two run at once, so a flood of logins cannot take the whole machine.
func (w *webState) slow(ctx context.Context, f func() bool) bool {
	select {
	case w.hash <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-w.hash }()
	return f()
}

// ---- pages ----

type page struct {
	T       map[string]string
	Lang    string
	View    string
	CSRF    string
	Error   string
	Notice  string
	Refresh int
	Next    string

	User      string
	Phones    []phoneRow
	Offers    []offerRow
	Version   string
	PinShort  string
	Pin       string
	CertSum   string
	Endpoints []string
	ProxyOn   bool
	Offer     *offerRow
	Phone     *phoneRow
	WSCheck   bool
	NoApp     bool
}

type phoneRow struct {
	Name, FP, FPShort, Added, Seen, Scope, Via string
}

type offerRow struct {
	ID, State, Link, Text, Left, Phone, PhoneFP, PhoneFPShort, Device string
	LinkURL                                                           template.URL
}

func (w *webState) render(q *request, status int, p page) {
	p.T, p.Lang = q.t, q.lang
	if q.sess != nil {
		p.CSRF = q.sess.csrf
	}
	var buf bytes.Buffer
	if err := w.pages.ExecuteTemplate(&buf, "layout.html", p); err != nil {
		http.Error(q.w, "", http.StatusInternalServerError)
		return
	}
	q.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	q.w.WriteHeader(status)
	_, _ = q.w.Write(buf.Bytes())
}

func (w *webState) message(q *request, status int, text, next string) {
	w.render(q, status, page{View: "message", Error: text, Next: next})
}

func (w *webState) messageArgs(q *request, status int, text, next string, args ...string) {
	for _, a := range args {
		text = strings.Replace(text, "%s", a, 1)
	}
	w.message(q, status, text, next)
}

func (w *webState) redirect(q *request, to string) {
	http.Redirect(q.w, q.r, to, http.StatusSeeOther)
}

func (w *webState) audit(q *request, e store.Entry) {
	e.Remote, e.Via = q.from.remote.String(), q.from.via
	w.s.audit.Write(e)
}

// firstRun: there is no account yet. Whoever opens the page first makes it (the owner's choice); after that the
// page only ever shows the login.
func (w *webState) firstRun(q *request) {
	if q.r.URL.Path != "/" && q.r.URL.Path != "/setup" {
		w.redirect(q, "/")
		return
	}
	if q.r.Method != http.MethodPost {
		w.render(q, http.StatusOK, page{View: "setup"})
		return
	}
	user, pass, again := q.r.PostFormValue("user"), q.r.PostFormValue("password"), q.r.PostFormValue("password2")
	fail := func(text string) { w.render(q, http.StatusOK, page{View: "setup", Error: text, User: user}) }
	switch {
	case store.CheckUser(user) != nil:
		fail(q.t["err_user"])
		return
	case store.CheckPassword(pass) != nil:
		fail(q.t["err_password_short"])
		return
	case pass != again:
		fail(q.t["err_password_again"])
		return
	}
	done, ok := w.attempt(q)
	if !ok {
		fail(q.t["err_wait"])
		return
	}
	var err error
	w.slow(q.r.Context(), func() bool { err = w.s.accounts.Create(user, pass, w.s.now()); return err == nil })
	done(err == nil)
	if errors.Is(err, store.ErrAccountExists) {
		w.redirect(q, "/")
		return
	}
	if err != nil {
		fail(q.t["err_save"])
		return
	}
	w.audit(q, store.Entry{Event: "account_create", Note: "on the page"})
	w.login(q)
	w.redirect(q, "/")
}

func (w *webState) loggedOut(q *request) {
	if q.r.URL.Path != "/login" || q.r.Method != http.MethodPost {
		if q.r.Method == http.MethodPost {
			w.message(q, http.StatusForbidden, q.t["err_logged_out"], "/")
			return
		}
		if q.r.URL.Path != "/" {
			w.redirect(q, "/")
			return
		}
		w.render(q, http.StatusOK, page{View: "login"})
		return
	}
	user, pass := q.r.PostFormValue("user"), q.r.PostFormValue("password")
	done, ok := w.attempt(q)
	if !ok {
		w.render(q, http.StatusTooManyRequests, page{View: "login", Error: q.t["err_wait"], User: user})
		return
	}
	good := w.slow(q.r.Context(), func() bool { return w.s.accounts.Check(user, pass) })
	done(good)
	if !good {
		// the user name is not written down: people type their password into it by mistake
		w.audit(q, store.Entry{Event: "login_fail"})
		w.render(q, http.StatusOK, page{View: "login", Error: q.t["err_login"], User: user})
		return
	}
	w.audit(q, store.Entry{Event: "login"})
	w.login(q)
	w.redirect(q, "/")
}

func (w *webState) loggedIn(q *request) {
	get := q.r.Method != http.MethodPost
	switch q.r.URL.Path {
	case "/":
		if get {
			w.home(q, "")
			return
		}
	case "/logout":
		if !get {
			w.audit(q, store.Entry{Event: "logout"})
			w.logout(q)
			w.redirect(q, "/")
			return
		}
	case "/password":
		w.password(q)
		return
	case "/add":
		if !get {
			o, _, err := w.s.openOffer("page", "", nil, pageAddress(q.r.Host, q.from.via))
			if err != nil {
				w.message(q, http.StatusInternalServerError, q.t["err_save"], "/")
				return
			}
			w.audit(q, store.Entry{Event: "offer", Note: "a phone may be added for ten minutes"})
			w.redirect(q, "/offer?id="+o.id)
			return
		}
	case "/offer":
		if get {
			w.offerPage(q)
			return
		}
	case "/offer/qr":
		if get {
			w.offerQR(q)
			return
		}
	case "/offer/answer":
		if !get {
			w.offerAnswer(q)
			return
		}
	case "/phone/remove":
		w.remove(q)
		return
	case "/phone/rename":
		if !get {
			w.rename(q)
			return
		}
	default:
		w.message(q, http.StatusNotFound, q.t["err_not_found"], "/")
		return
	}
	w.message(q, http.StatusMethodNotAllowed, q.t["err_method"], "/")
}

func short(fp string) string {
	if len(fp) < 24 {
		return fp
	}
	var groups []string
	for i := 0; i < 24; i += 4 {
		groups = append(groups, fp[i:i+4])
	}
	return strings.Join(groups, " ")
}

func (w *webState) ago(q *request, t time.Time) string {
	d := w.s.now().Sub(t)
	switch {
	case t.IsZero():
		return "-"
	case d < 2*time.Minute:
		return q.t["ago_now"]
	case d < 2*time.Hour:
		return strings.Replace(q.t["ago_min"], "%d", strconv.Itoa(int(d.Minutes())), 1)
	case d < 48*time.Hour:
		return strings.Replace(q.t["ago_hour"], "%d", strconv.Itoa(int(d.Hours())), 1)
	default:
		return strings.Replace(q.t["ago_day"], "%d", strconv.Itoa(int(d.Hours()/24)), 1)
	}
}

func (w *webState) phones(q *request) []phoneRow {
	var rows []phoneRow
	for _, d := range w.s.Devices() {
		if d.Revoked {
			continue
		}
		scope := d.Scope
		if len(scope) == 0 {
			scope = w.s.cfg.ScopeText
		}
		via := q.t["via_terminal"]
		if d.Via == "page" {
			via = q.t["via_page"]
		}
		rows = append(rows, phoneRow{Name: d.Name, FP: d.Fingerprint, FPShort: short(d.Fingerprint), Added: d.Created.UTC().Format("2006-01-02"),
			Seen: w.ago(q, d.LastSeen), Scope: strings.Join(scope, ", "), Via: via})
	}
	return rows
}

func (w *webState) home(q *request, notice string) {
	var endpoints []string
	endpoints = append(endpoints, w.s.cfg.Endpoints...)
	for _, e := range w.s.cfg.WSEndpoints {
		endpoints = append(endpoints, e.String())
	}
	var offers []offerRow
	w.s.mu.Lock()
	now := w.s.now()
	var open []*offer
	for _, o := range w.s.offers {
		if o.origin == "page" && o.state == offerWaiting && now.Before(o.expires) {
			open = append(open, o)
		}
	}
	sort.Slice(open, func(i, j int) bool { return open[i].opened.Before(open[j].opened) })
	for _, o := range open {
		offers = append(offers, w.offerRow(q, o, now))
	}
	w.s.mu.Unlock()
	sum := sha256.Sum256(w.s.cert.Certificate[0])
	w.render(q, http.StatusOK, page{View: "home", Notice: notice, User: w.s.accounts.User(), Phones: w.phones(q), Offers: offers,
		Version: Version, Pin: w.s.pin, PinShort: short(w.s.pin), CertSum: colonHex(sum[:]), Endpoints: endpoints, ProxyOn: w.s.cfg.WSListen != ""})
}

func colonHex(b []byte) string {
	var parts []string
	for _, c := range b {
		parts = append(parts, strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return strings.Join(parts, ":")
}

// offerRow describes an offer for the page. Called with the server's lock held.
func (w *webState) offerRow(q *request, o *offer, now time.Time) offerRow {
	row := offerRow{ID: o.id, Phone: o.candidate.PhoneName, PhoneFP: o.candidate.Fingerprint, PhoneFPShort: short(o.candidate.Fingerprint), Device: o.device}
	switch o.state {
	case offerWaiting:
		row.State = "waiting"
		if !now.Before(o.expires) {
			row.State = "expired"
		}
	case offerDeciding:
		row.State = "deciding"
	case offerEnrolled:
		row.State = "enrolled"
	case offerDenied:
		row.State = "denied"
	default:
		row.State = "expired"
	}
	minutes := int(o.expires.Sub(now).Minutes()) + 1
	if minutes < 1 {
		minutes = 1
	}
	row.Left = strings.Replace(q.t["offer_left"], "%d", strconv.Itoa(minutes), 1)
	return row
}

func (w *webState) findOffer(id string) *offer {
	w.s.mu.Lock()
	defer w.s.mu.Unlock()
	o := w.s.offers[id]
	if o == nil || o.origin != "page" {
		return nil
	}
	return o
}

func (w *webState) offerPage(q *request) {
	o := w.findOffer(q.r.URL.Query().Get("id"))
	if o == nil {
		w.message(q, http.StatusNotFound, q.t["err_offer_gone"], "/")
		return
	}
	w.s.mu.Lock()
	row := w.offerRow(q, o, w.s.now())
	w.s.mu.Unlock()
	if row.State == "waiting" {
		row.Text = w.s.pairingText(o)
		// "Connect this phone" opens the app with the pairing text; the copy and QR below hold the plain text
		fallback := ""
		if origin := w.pageOrigin(q); origin != "" {
			fallback = origin + "/noapp?id=" + url.QueryEscape(o.id)
		}
		row.LinkURL = template.URL(pairingLink(row.Text, q.r.UserAgent(), fallback))
	}
	refresh := 0
	switch row.State {
	case "waiting":
		refresh = 4
	case "deciding":
		refresh = 1
	}
	// noapp=1: the browser came back because no app took the link (Chrome's fallback, or the page's own script)
	noApp := row.State == "waiting" && q.r.URL.Query().Get("noapp") == "1"
	w.render(q, http.StatusOK, page{View: "offer", Offer: &row, Refresh: refresh, NoApp: noApp})
}

// noApp says that the app did not open and leads back to the offer with the text to copy open. The id is only
// put into the link back (16 hex digits or nothing); the offer itself needs the login.
func (w *webState) noApp(q *request) {
	id := q.r.URL.Query().Get("id")
	next := "/"
	if len(id) == 16 && strings.Trim(id, "0123456789abcdef") == "" {
		next = "/offer?id=" + id + "&noapp=1"
	}
	w.render(q, http.StatusOK, page{View: "noapp", Next: next})
}

// pairingLink is where "Connect this phone" points. The app takes every form (and the plain pairing text):
//   - Android browsers: an intent URL for the app's package (app.browsarr), so that no other app that claims the
//     browsarr scheme gets the code. Chrome, Samsung Internet and Firefox hand it to the app; when the app is not
//     there (or too old to have the scheme) Chrome opens fallback (this page, saying so) instead of doing nothing.
//   - everything else (Safari, Chrome and others on iPhone, desktop browsers): browsarr://pair/<payload>. The
//     payload is in the path, not the host: some browsers change a host to lower case.
const androidPackage = "app.browsarr"

func pairingLink(text, userAgent, fallback string) string {
	payload := strings.TrimPrefix(text, "browsarr:")
	if !strings.Contains(userAgent, "Android") {
		return "browsarr://pair/" + payload
	}
	link := "intent://pair/" + payload + "#Intent;scheme=browsarr;package=" + androidPackage + ";action=android.intent.action.VIEW;category=android.intent.category.BROWSABLE;"
	if fallback != "" {
		link += "S.browser_fallback_url=" + url.QueryEscape(fallback) + ";"
	}
	return link + "end"
}

// pageOrigin is the page's own address as the browser sees it ("https://host:port"), or "" when it cannot be known:
// through a reverse proxy the Host has lost the port, so there it is the configured proxy address of that name.
func (w *webState) pageOrigin(q *request) string {
	if q.from.via == "" {
		return "https://" + q.r.Host
	}
	host := q.r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	for _, e := range w.s.cfg.WSEndpoints {
		if strings.EqualFold(e.Host, host) && e.Path == "/" {
			return "https" + strings.TrimPrefix(e.String(), "wss")
		}
	}
	return ""
}

func (w *webState) offerQR(q *request) {
	o := w.findOffer(q.r.URL.Query().Get("id"))
	if o == nil {
		http.NotFound(q.w, q.r)
		return
	}
	w.s.mu.Lock()
	waiting := o.state == offerWaiting && w.s.now().Before(o.expires)
	w.s.mu.Unlock()
	if !waiting {
		http.NotFound(q.w, q.r)
		return
	}
	code, err := qr.Encode(w.s.pairingText(o), qr.M)
	if err != nil {
		http.NotFound(q.w, q.r)
		return
	}
	code.Scale = 6
	q.w.Header().Set("Content-Type", "image/png")
	_, _ = q.w.Write(code.PNG())
}

func (w *webState) offerAnswer(q *request) {
	o := w.findOffer(q.r.PostFormValue("id"))
	if o == nil {
		w.message(q, http.StatusNotFound, q.t["err_offer_gone"], "/")
		return
	}
	switch q.r.PostFormValue("answer") {
	case "cancel":
		w.s.closeOffer(o)
		w.redirect(q, "/")
		return
	default:
		// "allow" and "deny" were answers before 0.1.5: a phone with the code is now added at once
		w.message(q, http.StatusBadRequest, q.t["err_form"], "/")
		return
	}
}

func (w *webState) findPhone(fp string) *store.Device {
	if len(fp) != 64 {
		return nil
	}
	for _, d := range w.s.Devices() {
		if !d.Revoked && subtle.ConstantTimeCompare([]byte(d.Fingerprint), []byte(fp)) == 1 {
			return &d
		}
	}
	return nil
}

func (w *webState) remove(q *request) {
	fp := q.r.FormValue("fp")
	d := w.findPhone(fp)
	if d == nil {
		w.message(q, http.StatusNotFound, q.t["err_phone_gone"], "/")
		return
	}
	if q.r.Method != http.MethodPost {
		rows := w.phones(q)
		for i := range rows {
			if rows[i].FP == d.Fingerprint {
				w.render(q, http.StatusOK, page{View: "remove", Phone: &rows[i]})
				return
			}
		}
		w.message(q, http.StatusNotFound, q.t["err_phone_gone"], "/")
		return
	}
	// as Revoke, with the page's own line in the audit log (where the request came from)
	if _, err := w.s.devices.Revoke(d.Fingerprint); err != nil {
		w.message(q, http.StatusInternalServerError, q.t["err_save"], "/")
		return
	}
	w.s.cut(d.Fingerprint)
	w.audit(q, store.Entry{Event: "revoke", Device: d.Name, Note: "on the page"})
	w.home(q, strings.Replace(q.t["notice_removed"], "%s", d.Name, 1))
}

func (w *webState) rename(q *request) {
	d := w.findPhone(q.r.PostFormValue("fp"))
	if d == nil {
		w.message(q, http.StatusNotFound, q.t["err_phone_gone"], "/")
		return
	}
	name := strings.TrimSpace(q.r.PostFormValue("name"))
	if name == "" || len(name) > proto.MaxNameLen || !printableName(name) {
		w.message(q, http.StatusBadRequest, q.t["err_name"], "/")
		return
	}
	if _, err := w.s.devices.Rename(d.Fingerprint, name); err != nil {
		w.message(q, http.StatusConflict, q.t["err_name_taken"], "/")
		return
	}
	w.audit(q, store.Entry{Event: "rename", Device: name, Note: "was " + d.Name})
	w.redirect(q, "/")
}

func printableName(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	_, err := proto.ReadRequest(bytes.NewReader(proto.EncodeEnroll(make([]byte, proto.CodeLen), s)))
	return err == nil
}

func (w *webState) password(q *request) {
	if q.r.Method != http.MethodPost {
		w.render(q, http.StatusOK, page{View: "password"})
		return
	}
	current, next, again := q.r.PostFormValue("current"), q.r.PostFormValue("password"), q.r.PostFormValue("password2")
	fail := func(text string) { w.render(q, http.StatusOK, page{View: "password", Error: text}) }
	if store.CheckPassword(next) != nil {
		fail(q.t["err_password_short"])
		return
	}
	if next != again {
		fail(q.t["err_password_again"])
		return
	}
	done, ok := w.attempt(q)
	if !ok {
		fail(q.t["err_wait"])
		return
	}
	user := w.s.accounts.User()
	good := w.slow(q.r.Context(), func() bool { return w.s.accounts.Check(user, current) })
	done(good)
	if !good {
		fail(q.t["err_current"])
		return
	}
	var err error
	w.slow(q.r.Context(), func() bool { err = w.s.accounts.SetPassword(next); return err == nil })
	if err != nil {
		fail(q.t["err_save"])
		return
	}
	w.audit(q, store.Entry{Event: "password_change"})
	// every session ends, this one included; this browser gets a fresh one
	w.dropAll()
	w.login(q)
	w.redirect(q, "/")
}

// presetAccount makes the account from BROWSARR_ADMIN_USER and the file BROWSARR_ADMIN_PASSWORD_FILE names, when
// there is none yet. The password is read from the file only, never from the environment.
func (s *Server) presetAccount() error {
	if s.cfg.AdminUser == "" || s.accounts.Exists() {
		return nil
	}
	raw, err := os.ReadFile(s.cfg.AdminPasswordFile)
	if err != nil {
		return errors.New("BROWSARR_ADMIN_PASSWORD_FILE cannot be read")
	}
	password := strings.TrimRight(string(raw), "\r\n")
	if err := store.CheckUser(s.cfg.AdminUser); err != nil {
		return errors.New("BROWSARR_ADMIN_USER: " + err.Error())
	}
	if err := store.CheckPassword(password); err != nil {
		return errors.New("the password in BROWSARR_ADMIN_PASSWORD_FILE: " + err.Error())
	}
	if err := s.accounts.Create(s.cfg.AdminUser, password, s.now()); err != nil {
		return err
	}
	s.audit.Write(store.Entry{Event: "account_create", Note: "from BROWSARR_ADMIN_USER"})
	return nil
}

// ResetAccount removes the account and ends every session (`browsarr admin reset`).
func (s *Server) ResetAccount() error {
	if err := s.accounts.Reset(); err != nil {
		return err
	}
	if s.web != nil {
		s.web.dropAll()
	}
	s.audit.Write(store.Entry{Event: "account_reset", Note: "at the terminal"})
	return nil
}

// StartWeb turns the page on (unless BROWSARR_WEB=off) and runs it until ctx ends.
func (s *Server) StartWeb(ctx context.Context) error {
	if err := s.presetAccount(); err != nil {
		return err
	}
	if s.cfg.Web == "off" {
		return nil
	}
	w, err := newWeb(s)
	if err != nil {
		return err
	}
	s.web = w
	go w.run(ctx)
	return nil
}

// CertificateSum is the SHA-256 of the container's certificate, as browsers show it.
func (s *Server) CertificateSum() string {
	sum := sha256.Sum256(s.cert.Certificate[0])
	return colonHex(sum[:])
}

// WebAddresses are the addresses the page can be opened at, for the start-up message.
func (s *Server) WebAddresses() []string {
	var out []string
	for _, e := range s.cfg.Endpoints {
		out = append(out, "https://"+e+"/")
	}
	if s.cfg.Web == "on" {
		for _, e := range s.cfg.WSEndpoints {
			host := e.Host
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			if e.Port != 443 {
				host += ":" + strconv.Itoa(int(e.Port))
			}
			out = append(out, "https://"+host+"/")
		}
	}
	return out
}
