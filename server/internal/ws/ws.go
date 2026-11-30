// Package ws is the small part of WebSocket (RFC 6455) Browsarr needs to be reached through a reverse proxy: the
// server side of the opening handshake, and binary frames carrying one byte stream. It protects nothing by
// itself. The stream it carries is the same mutually authenticated TLS 1.3 session the plain port carries, so a
// proxy in the path sees and can change only what any network in the path could.
//
// Everything here runs before the peer is authenticated, so the parser is strict and every size is bounded.
package ws

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// Subprotocol is the name a client must offer in Sec-WebSocket-Protocol.
	Subprotocol = "browsarr.v1"

	MaxLine       = 4096    // one line of the request head, with its line end
	MaxHead       = 8192    // the whole request head
	MaxHeaders    = 64      // header lines
	MaxFrame      = 1 << 20 // payload of one frame from the client
	MaxWriteFrame = 16384   // payload of one frame Browsarr sends
	maxControl    = 125

	opContinuation = 0x0
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA

	guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

// NotFound is the one answer to every well-formed request that is not Browsarr's handshake: another path,
// another method's worth of headers, no upgrade. It is the same bytes in every case and repeats nothing the
// peer sent.
const NotFound = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

var (
	// ErrMalformed: not a request this parser accepts. The caller closes the connection without answering.
	ErrMalformed = errors.New("malformed request")
	// ErrNotHandshake: a well-formed request that is not the handshake. The caller answers NotFound.
	ErrNotHandshake = errors.New("not the handshake")
	// ErrProtocol: the peer broke the frame rules. The connection ends.
	ErrProtocol = errors.New("websocket protocol error")
)

// Request is what the handshake request said, as far as Browsarr uses it.
type Request struct {
	Path string // exactly as sent
	Key  string // Sec-WebSocket-Key
}

// Nothing a proxy says about where a connection came from (X-Forwarded-For, X-Real-IP, Forwarded) is read.
// Those lines are only as good as the proxy's own settings, and a value that can be chosen by a stranger is
// worse than none.

// NewReader is the reader ReadRequest and NewConn expect: its buffer bounds the length of one line.
func NewReader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, MaxLine) }

// ReadRequest reads one request head and says whether it is the handshake. On ErrNotHandshake the head was
// well-formed and has been read completely.
func ReadRequest(br *bufio.Reader) (Request, error) {
	total := 0
	line := func() (string, error) {
		raw, err := br.ReadSlice('\n')
		total += len(raw)
		if err != nil || len(raw) > MaxLine || total > MaxHead || len(raw) < 2 || raw[len(raw)-2] != '\r' {
			return "", ErrMalformed
		}
		return string(raw[:len(raw)-2]), nil
	}
	first, err := line()
	if err != nil {
		return Request{}, err
	}
	method, rest, ok := strings.Cut(first, " ")
	if !ok || !token(method) {
		return Request{}, ErrMalformed
	}
	path, version, ok := strings.Cut(rest, " ")
	if !ok || version != "HTTP/1.1" || !target(path) {
		return Request{}, ErrMalformed
	}
	req := Request{Path: path}
	var (
		hosts, upgrades, versions, keys int
		upgrade, version13, key         string
		connectionUpgrade, offered      bool
		origin                          bool
	)
	for n := 0; ; n++ {
		l, err := line()
		if err != nil {
			return Request{}, err
		}
		if l == "" {
			break
		}
		if n >= MaxHeaders {
			return Request{}, ErrMalformed
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok || !token(name) || !fieldValue(value) {
			return Request{}, ErrMalformed
		}
		value = strings.Trim(value, " \t")
		switch strings.ToLower(name) {
		case "host":
			hosts++
		case "content-length":
			if value != "0" {
				return Request{}, ErrMalformed // the handshake has no body, and nothing else is read after it
			}
		case "transfer-encoding":
			return Request{}, ErrMalformed
		case "upgrade":
			upgrades++
			upgrade = value
		case "connection":
			if hasToken(value, "upgrade") {
				connectionUpgrade = true
			}
		case "sec-websocket-version":
			versions++
			version13 = value
		case "sec-websocket-key":
			keys++
			key = value
		case "sec-websocket-protocol":
			if hasToken(value, Subprotocol) {
				offered = true
			}
		case "origin":
			origin = true
		}
	}
	if hosts != 1 {
		return Request{}, ErrMalformed
	}
	// A page in a browser always sends Origin, the apps never do: no web page can open this.
	if method != "GET" || origin || upgrades != 1 || !strings.EqualFold(upgrade, "websocket") || !connectionUpgrade ||
		versions != 1 || version13 != "13" || keys != 1 || !offered {
		return Request{}, ErrNotHandshake
	}
	if raw, err := base64.StdEncoding.DecodeString(key); err != nil || len(raw) != 16 || len(key) != 24 {
		return Request{}, ErrNotHandshake
	}
	req.Key = key
	return req, nil
}

// AcceptKey is the Sec-WebSocket-Accept value for a Sec-WebSocket-Key. SHA-1 is what RFC 6455 prescribes for
// this echo; nothing secret or trusted depends on it.
func AcceptKey(key string) string {
	sum := sha1.Sum([]byte(key + guid))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// Response is the answer that completes the handshake.
func Response(key string) string {
	return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
		AcceptKey(key) + "\r\nSec-WebSocket-Protocol: " + Subprotocol + "\r\n\r\n"
}

func token(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return false
		}
	}
	return true
}

// target accepts an absolute path of visible ASCII. Nothing is decoded or normalised: the caller compares it
// byte for byte.
func target(s string) bool {
	if s == "" || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// fieldValue refuses control characters. A line that starts with a space (an old way to continue the line
// before) has an empty name and is refused with it.
func fieldValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

func hasToken(list, want string) bool {
	for _, part := range strings.Split(list, ",") {
		if strings.EqualFold(strings.Trim(part, " \t"), want) {
			return true
		}
	}
	return false
}

// Conn carries a byte stream in binary frames. Read returns the payload bytes of the client's frames in order;
// Write sends its bytes as one or more frames. It is a net.Conn so that TLS can run on top of it.
type Conn struct {
	raw net.Conn
	br  *bufio.Reader

	// reading: used by one goroutine at a time
	remaining  int64 // payload bytes of the current frame not yet returned
	mask       [4]byte
	maskPos    int
	fragmented bool // a message was started with FIN=0 and has not ended
	readErr    error

	wmu  sync.Mutex
	wbuf []byte

	pong chan []byte // the latest ping waiting for its answer
	done chan struct{}
	once sync.Once
}

// NewConn wraps a connection on which the handshake has been answered. br must be the reader the request was
// read from. A ping is sent every pingEvery so that a proxy in the path does not take a quiet connection for a
// dead one; zero sends none.
func NewConn(raw net.Conn, br *bufio.Reader, pingEvery time.Duration) *Conn {
	c := &Conn{raw: raw, br: br, pong: make(chan []byte, 1), done: make(chan struct{})}
	go c.control(pingEvery)
	return c
}

// control writes the frames that are not data. Read never writes: a peer that sends pings and reads nothing
// cannot make a reader wait for it.
func (c *Conn) control(pingEvery time.Duration) {
	var tick <-chan time.Time
	if pingEvery > 0 {
		t := time.NewTicker(pingEvery)
		defer t.Stop()
		tick = t.C
	}
	for {
		var err error
		select {
		case <-c.done:
			return
		case <-tick:
			err = c.writeFrame(opPing, nil)
		case payload := <-c.pong:
			err = c.writeFrame(opPong, payload)
		}
		if err != nil {
			return
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if c.readErr != nil {
		return 0, c.readErr
	}
	if len(p) == 0 {
		return 0, nil
	}
	for c.remaining == 0 {
		if err := c.nextFrame(); err != nil {
			c.readErr = err
			return 0, err
		}
	}
	if int64(len(p)) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.br.Read(p)
	for i := 0; i < n; i++ {
		p[i] ^= c.mask[(c.maskPos+i)&3]
	}
	c.maskPos = (c.maskPos + n) & 3
	c.remaining -= int64(n)
	if err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		c.readErr = err
	}
	return n, err
}

// nextFrame reads frame headers until one announces data. Control frames are handled on the way.
func (c *Conn) nextFrame() error {
	var head [2]byte
	if _, err := io.ReadFull(c.br, head[:]); err != nil {
		return err
	}
	fin := head[0]&0x80 != 0
	op := head[0] & 0x0f
	if head[0]&0x70 != 0 || head[1]&0x80 == 0 {
		return ErrProtocol // no extension is ever agreed on, and a client always masks
	}
	length := int64(head[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return unexpected(err)
		}
		length = int64(binary.BigEndian.Uint16(ext[:]))
		if length < 126 {
			return ErrProtocol
		}
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return unexpected(err)
		}
		v := binary.BigEndian.Uint64(ext[:])
		if v > MaxFrame || v < 1<<16 {
			return ErrProtocol
		}
		length = int64(v)
	}
	// the two shorter forms cannot say more than 65535, so the check above is the whole size limit
	if _, err := io.ReadFull(c.br, c.mask[:]); err != nil {
		return unexpected(err)
	}
	c.maskPos = 0
	switch op {
	case opBinary:
		if c.fragmented {
			return ErrProtocol
		}
		c.fragmented = !fin
		c.remaining = length
		return nil
	case opContinuation:
		if !c.fragmented {
			return ErrProtocol
		}
		c.fragmented = !fin
		c.remaining = length
		return nil
	case opClose, opPing, opPong:
		if !fin || length > maxControl {
			return ErrProtocol
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return unexpected(err)
		}
		for i := range payload {
			payload[i] ^= c.mask[i&3]
		}
		switch op {
		case opClose:
			return io.EOF
		case opPing:
			// only the newest ping is answered, as the RFC allows
			select {
			case <-c.pong:
			default:
			}
			select {
			case c.pong <- payload:
			default:
			}
		}
		return nil
	}
	return ErrProtocol // text frames and reserved opcodes
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

func (c *Conn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > MaxWriteFrame {
			chunk = chunk[:MaxWriteFrame]
		}
		if err := c.writeFrame(opBinary, chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// writeFrame sends one whole, unmasked frame. payload is at most MaxWriteFrame bytes.
func (c *Conn) writeFrame(op byte, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	b := append(c.wbuf[:0], 0x80|op)
	if len(payload) < 126 {
		b = append(b, byte(len(payload)))
	} else {
		b = append(b, 126, byte(len(payload)>>8), byte(len(payload)))
	}
	b = append(b, payload...)
	c.wbuf = b[:0]
	_, err := c.raw.Write(b)
	return err
}

// Close ends the connection. No closing frame is sent: the stream inside has its own authenticated end.
func (c *Conn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.raw.Close()
}

func (c *Conn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }
