package server

import (
	"context"
	"crypto/subtle"
	"net"
	"net/netip"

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
	defer tcp.Close()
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
