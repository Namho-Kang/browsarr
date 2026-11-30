package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/ws"
)

// ServeWS accepts connections from a reverse proxy until the listener is closed. The proxy ends its own https
// and forwards a WebSocket; inside that WebSocket runs exactly the TLS 1.3 session the plain port runs, with
// the same keys, the same pairing and the same checks. The proxy is a piece of the network like any other: it
// sees and can change only what the internet between phone and home could.
func (s *Server) ServeWS(ctx context.Context, ln net.Listener) error {
	return s.accept(ctx, ln, s.handleWS)
}

func (s *Server) handleWS(ctx context.Context, tcp net.Conn) {
	handed := false
	defer func() {
		if !handed {
			tcp.Close()
		}
	}()
	peer := remoteAddr(tcp)
	// when the owner said where the proxy is, nobody else gets to send this listener a single byte
	if len(s.cfg.WSProxies) > 0 && !s.isProxy(peer) {
		return
	}
	// Every connection here comes from the proxy's address, whoever is behind it, so they all share one set of
	// places. Those are a part of all places: connections through the proxy cannot push out the plain port's.
	// What the proxy says about the address behind it (X-Forwarded-For and the like) is not used for this or
	// anything else: with common proxy settings a stranger can choose that value, and limits keyed by a value a
	// stranger chooses would let him take the owner's places or have the owner's address slowed down.
	s.admit(tcp, admitKey{shared: true})
	_ = tcp.SetDeadline(s.now().Add(handshakeTimeout))
	br := ws.NewReader(tcp)
	if s.webOnProxy() {
		// The same proxy host serves the web page: a request that asks for a WebSocket goes on as before, any
		// other is handed to the page. Only the request head is looked at here, within the same limits.
		br = bufio.NewReaderSize(tcp, ws.MaxHead)
		upgrade, err := asksForUpgrade(br)
		if err != nil {
			s.release(tcp)
			return
		}
		if !upgrade {
			s.release(tcp)
			_ = tcp.SetDeadline(time.Time{})
			handed = true
			s.web.take(&bufferedConn{Conn: tcp, r: br}, session{remote: peer, via: "proxy"})
			return
		}
		// the page's check that the proxy passes WebSockets: answered and closed by the page, never the tunnel
		if head, _ := br.Peek(br.Buffered()); bytes.HasPrefix(head, []byte("GET "+checkPath+" ")) {
			s.web.passCheck(tcp, br)
			s.release(tcp)
			return
		}
	}
	req, err := ws.ReadRequest(br)
	if err == nil && !s.wsPath(req.Path) {
		err = ws.ErrNotHandshake
	}
	if err != nil {
		s.release(tcp)
		if err == ws.ErrNotHandshake {
			_, _ = tcp.Write([]byte(ws.NotFound))
		}
		return
	}
	from := session{remote: peer, via: "proxy"}
	if _, err := tcp.Write([]byte(ws.Response(req.Key))); err != nil {
		s.release(tcp)
		return
	}
	conn := ws.NewConn(tcp, br, s.ping)
	defer conn.Close()
	s.serve(ctx, conn, tcp, from)
}

func (s *Server) isProxy(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range s.cfg.WSProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// wsPath reports whether path is the path of one of the configured wss:// addresses.
func (s *Server) wsPath(path string) bool {
	ok := 0
	for _, e := range s.cfg.WSEndpoints {
		ok |= subtle.ConstantTimeCompare([]byte(path), []byte(e.Path))
	}
	return ok == 1
}

var errHead = errors.New("malformed request head")

// requestLine is a plain HTTP/1.x request line: a method of capital letters, an absolute path of visible ASCII.
var requestLine = regexp.MustCompile(`^[A-Z]{1,16} /[!-~]* HTTP/1\.[01]$`)

// asksForUpgrade waits for a whole request head (at most ws.MaxHead bytes) without consuming it and says whether
// it has an Upgrade header line.
func asksForUpgrade(br *bufio.Reader) (bool, error) {
	n := 1
	for {
		head, err := br.Peek(n)
		if i := bytes.Index(head, []byte("\r\n\r\n")); i >= 0 {
			lines := bytes.Split(head[:i], []byte("\r\n"))
			if !requestLine.Match(lines[0]) {
				// not an HTTP request: no answer at all, as before the page existed
				return false, errHead
			}
			for _, line := range lines[1:] {
				name, _, ok := bytes.Cut(line, []byte(":"))
				if ok && bytes.EqualFold(bytes.TrimSpace(name), []byte("upgrade")) {
					return true, nil
				}
			}
			return false, nil
		}
		if err != nil || n >= ws.MaxHead {
			return false, errHead
		}
		n = len(head) + 1
		if b := br.Buffered(); b > n {
			n = b
		}
	}
}

// bufferedConn is a connection whose first bytes were already read into r.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
