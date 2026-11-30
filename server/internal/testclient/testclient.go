// Package testclient is a phone, as far as the container can tell: it speaks both ways in (the plain port and
// the WebSocket through a reverse proxy) the way the apps must. The tests and test/refclient use it; the
// container's own program does not, so none of it is in the image.
//
// It shares no code with the container's WebSocket side (internal/ws): what the two agree on is the wire.
package testclient

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Offer is what a pairing text holds.
type Offer struct {
	V         int      `json:"v"`
	Pin       string   `json:"pin"`
	Code      string   `json:"code"`
	Endpoints []string `json:"endpoints"` // host:port, the plain port
	WS        []string `json:"ws"`        // wss://name[:port][/path], through a reverse proxy
}

// ParseOffer reads "browsarr:<base64url of JSON>".
func ParseOffer(text string) (Offer, []byte, error) {
	var o Offer
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(text), "browsarr:"))
	if err != nil {
		return o, nil, errors.New("not a pairing text")
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return o, nil, errors.New("not a pairing text")
	}
	code, err := base64.RawURLEncoding.DecodeString(o.Code)
	if err != nil || o.V != 1 || len(o.Pin) != 64 || len(code) != 16 || len(o.Endpoints)+len(o.WS) == 0 {
		return o, nil, errors.New("not a pairing text")
	}
	for _, e := range o.WS {
		if _, _, _, err := SplitWS(e); err != nil {
			return o, nil, err
		}
	}
	return o, code, nil
}

// SplitWS splits "wss://host[:port][/path]". The port is 443 and the path "/" when they are left out.
func SplitWS(endpoint string) (host string, port int, path string, err error) {
	rest, ok := strings.CutPrefix(endpoint, "wss://")
	if !ok || rest == "" || strings.ContainsAny(rest, "?#@ ") {
		return "", 0, "", fmt.Errorf("%q is not a wss:// address", endpoint)
	}
	hostport, path := rest, "/"
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		hostport, path = rest[:i], rest[i:]
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/-_.~", c) >= 0) {
			return "", 0, "", fmt.Errorf("%q is not a wss:// address", endpoint)
		}
	}
	host, port = hostport, 443
	if strings.HasPrefix(hostport, "[") || strings.Count(hostport, ":") == 1 {
		h, p, serr := net.SplitHostPort(hostport)
		if serr != nil {
			if !strings.HasPrefix(hostport, "[") || !strings.HasSuffix(hostport, "]") {
				return "", 0, "", fmt.Errorf("%q is not a wss:// address", endpoint)
			}
			h, p = hostport[1:len(hostport)-1], "443"
		}
		n, perr := strconv.Atoi(p)
		if perr != nil || n < 1 || n > 65535 {
			return "", 0, "", fmt.Errorf("%q is not a wss:// address", endpoint)
		}
		host, port = h, n
	}
	if host == "" {
		return "", 0, "", fmt.Errorf("%q is not a wss:// address", endpoint)
	}
	return host, port, path, nil
}

// Dialer opens sessions with one container.
type Dialer struct {
	Identity tls.Certificate // the phone's own key
	Pin      string          // SHA-256 of the container's SubjectPublicKeyInfo, hex
	// OuterRoots are the authorities believed for the reverse proxy's certificate; nil means the system's.
	// Nothing rests on this check: whoever passes it still has to be the pinned container inside.
	OuterRoots *x509.CertPool
	// Resolve replaces the address a "host:port" is dialed at (the name is still what TLS and Host say).
	Resolve map[string]string
	Timeout time.Duration
	// Inner, when set, changes the TLS settings of the end-to-end session. Tests use it to misbehave.
	Inner func(*tls.Config)
}

// ErrPin: the other end of the end-to-end session is not the container this phone was paired with.
var ErrPin = errors.New("the container's key is not the pinned one")

func (d *Dialer) timeout() time.Duration {
	if d.Timeout > 0 {
		return d.Timeout
	}
	return 10 * time.Second
}

func (d *Dialer) dialTCP(hostport string) (net.Conn, error) {
	if to, ok := d.Resolve[hostport]; ok {
		hostport = to
	}
	return net.DialTimeout("tcp", hostport, d.timeout())
}

// Transport opens the byte stream the end-to-end session runs on: a TCP connection for "host:port", a
// WebSocket inside the reverse proxy's https for "wss://...".
func (d *Dialer) Transport(endpoint string) (net.Conn, error) {
	if !strings.HasPrefix(endpoint, "wss://") {
		return d.dialTCP(endpoint)
	}
	host, port, path, err := SplitWS(endpoint)
	if err != nil {
		return nil, err
	}
	hostport := net.JoinHostPort(host, strconv.Itoa(port))
	tcp, err := d.dialTCP(hostport)
	if err != nil {
		return nil, err
	}
	// the outer https: an ordinary web connection to the proxy, HTTP/1.1 because the upgrade needs it
	outer := tls.Client(tcp, &tls.Config{ServerName: host, RootCAs: d.OuterRoots, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	_ = tcp.SetDeadline(time.Now().Add(d.timeout()))
	if err := outer.Handshake(); err != nil {
		tcp.Close()
		return nil, fmt.Errorf("https to the reverse proxy: %w", err)
	}
	hostHeader := host
	if strings.Contains(host, ":") {
		hostHeader = "[" + host + "]"
	}
	if port != 443 {
		hostHeader += ":" + strconv.Itoa(port)
	}
	conn, err := Upgrade(outer, hostHeader, path)
	if err != nil {
		tcp.Close()
		return nil, err
	}
	_ = tcp.SetDeadline(time.Time{})
	return conn, nil
}

// HandshakeError is an answer other than "101 Switching Protocols".
type HandshakeError struct{ Status string }

func (e *HandshakeError) Error() string { return "the reverse proxy answered: " + e.Status }

// Upgrade performs the WebSocket handshake on an open connection and returns the stream.
func Upgrade(conn net.Conn, host, path string) (*WSConn, error) { return UpgradeWith(conn, host, path) }

// UpgradeWith is Upgrade with more header lines, the way a proxy in the path adds them.
func UpgradeWith(conn net.Conn, host, path string, extra ...string) (*WSConn, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	request := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: browsarr.v1\r\n"
	for _, line := range extra {
		request += line + "\r\n"
	}
	request += "\r\n"
	if _, err := conn.Write([]byte(request)); err != nil {
		return nil, err
	}
	br := newReader(conn)
	status, err := readLine(br)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(status, "HTTP/1.1 101") {
		return nil, &HandshakeError{Status: status}
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept, protocol := false, false
	for {
		line, err := readLine(br)
		if err != nil {
			return nil, err
		}
		if line == "" {
			break
		}
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "sec-websocket-accept":
			accept = value == base64.StdEncoding.EncodeToString(sum[:])
		case "sec-websocket-protocol":
			protocol = value == "browsarr.v1"
		case "sec-websocket-extensions":
			return nil, errors.New("the other side agreed on an extension nobody asked for")
		}
	}
	if !accept || !protocol {
		return nil, errors.New("the answer is not from a Browsarr container")
	}
	return &WSConn{raw: conn, br: br}, nil
}

func newReader(conn net.Conn) *bufio.Reader { return bufio.NewReaderSize(conn, 4096) }

func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	if len(line) > 4096 {
		return "", errors.New("line too long")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// WSConn is the client side of the stream: it masks what it sends, answers pings, and hands the payload of
// binary frames to the reader.
type WSConn struct {
	raw       net.Conn
	br        *bufio.Reader
	remaining int64
	wmu       sync.Mutex
	// Pings counts the pings the container sent; tests read it.
	Pings int
	// Silent, when set, leaves pings unanswered.
	Silent bool
}

func (c *WSConn) Read(p []byte) (int, error) {
	for c.remaining == 0 {
		var head [2]byte
		if _, err := io.ReadFull(c.br, head[:]); err != nil {
			return 0, err
		}
		if head[0]&0x70 != 0 || head[1]&0x80 != 0 {
			return 0, errors.New("websocket: reserved bits or a masked frame from the container")
		}
		length := int64(head[1] & 0x7f)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.br, ext[:]); err != nil {
				return 0, err
			}
			v := binary.BigEndian.Uint64(ext[:])
			if v > 1<<20 {
				return 0, errors.New("websocket: frame too large")
			}
			length = int64(v)
		}
		switch head[0] & 0x0f {
		case 0x0, 0x2:
			c.remaining = length
		case 0x8:
			return 0, io.EOF
		case 0x9, 0xA:
			payload := make([]byte, length)
			if _, err := io.ReadFull(c.br, payload); err != nil {
				return 0, err
			}
			if head[0]&0x0f == 0x9 {
				c.wmu.Lock()
				c.Pings++
				silent := c.Silent
				c.wmu.Unlock()
				if !silent {
					if err := c.WriteFrame(0xA, payload); err != nil {
						return 0, err
					}
				}
			}
		default:
			return 0, errors.New("websocket: unexpected frame type")
		}
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.br.Read(p)
	c.remaining -= int64(n)
	return n, err
}

func (c *WSConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 16384 {
			chunk = chunk[:16384]
		}
		if err := c.WriteFrame(0x2, chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// WriteFrame sends one final frame with a fresh random mask.
func (c *WSConn) WriteFrame(op byte, payload []byte) error {
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	_, err := c.WriteRaw(EncodeFrame(true, op, mask, payload))
	return err
}

// WriteRaw sends bytes as they are; tests use it to break the rules.
func (c *WSConn) WriteRaw(b []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.raw.Write(b)
}

// PingCount is the number of pings received so far.
func (c *WSConn) PingCount() int {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	return c.Pings
}

// EncodeFrame builds a client frame: masked, with the shortest length form.
func EncodeFrame(fin bool, op byte, mask [4]byte, payload []byte) []byte {
	b := make([]byte, 0, 14+len(payload))
	first := op
	if fin {
		first |= 0x80
	}
	b = append(b, first)
	switch {
	case len(payload) < 126:
		b = append(b, 0x80|byte(len(payload)))
	case len(payload) < 1<<16:
		b = append(b, 0x80|126, byte(len(payload)>>8), byte(len(payload)))
	default:
		b = append(b, 0x80|127)
		b = binary.BigEndian.AppendUint64(b, uint64(len(payload)))
	}
	b = append(b, mask[:]...)
	for i, v := range payload {
		b = append(b, v^mask[i&3])
	}
	return b
}

func (c *WSConn) Close() error                       { return c.raw.Close() }
func (c *WSConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *WSConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *WSConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *WSConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *WSConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// Session is the end-to-end TLS 1.3 session with the container, over either transport.
type Session struct {
	*tls.Conn
	Transport net.Conn
}

// Open opens the transport and runs the end-to-end handshake: TLS 1.3 only, ALPN browsarr/1, the phone's
// certificate, and the container's key compared with the pin. Certificate names and authorities play no part.
func (d *Dialer) Open(endpoint string) (*Session, error) {
	transport, err := d.Transport(endpoint)
	if err != nil {
		return nil, err
	}
	s, err := d.Over(transport)
	if err != nil {
		transport.Close()
		return nil, err
	}
	return s, nil
}

// Over runs the end-to-end handshake on an open transport.
func (d *Dialer) Over(transport net.Conn) (*Session, error) {
	cfg := &tls.Config{
		Certificates:       []tls.Certificate{d.Identity},
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"browsarr/1"},
		InsecureSkipVerify: true, // the pin below is the whole check
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrPin
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if hex.EncodeToString(sum[:]) != strings.ToLower(d.Pin) {
				return ErrPin
			}
			return nil
		},
	}
	if d.Inner != nil {
		d.Inner(cfg)
	}
	conn := tls.Client(transport, cfg)
	_ = transport.SetDeadline(time.Now().Add(d.timeout()))
	if err := conn.Handshake(); err != nil {
		return nil, err
	}
	_ = transport.SetDeadline(time.Time{})
	return &Session{Conn: conn, Transport: transport}, nil
}

// Request sends one request and returns the status byte.
func (s *Session) Request(request []byte, wait time.Duration) (int, error) {
	_ = s.Transport.SetDeadline(time.Now().Add(wait))
	defer s.Transport.SetDeadline(time.Time{})
	if _, err := s.Write(request); err != nil {
		return -1, err
	}
	var status [1]byte
	if _, err := io.ReadFull(s, status[:]); err != nil {
		return -1, err
	}
	return int(status[0]), nil
}
