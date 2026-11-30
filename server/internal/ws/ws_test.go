package ws

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

const goodKey = "dGhlIHNhbXBsZSBub25jZQ=="

// asNPM is the request as Nginx Proxy Manager forwards it with "Websockets Support" on.
func asNPM(path string, extra ...string) string {
	lines := []string{
		"GET " + path + " HTTP/1.1",
		"Host: browsarr.example.org",
		"Upgrade: websocket",
		"Connection: upgrade",
		"X-Forwarded-Scheme: https",
		"X-Forwarded-Proto: https",
		"X-Forwarded-For: 203.0.113.9",
		"X-Real-IP: 203.0.113.9",
		"Sec-WebSocket-Key: " + goodKey,
		"Sec-WebSocket-Version: 13",
		"Sec-WebSocket-Protocol: browsarr.v1",
	}
	lines = append(lines, extra...)
	return strings.Join(lines, "\r\n") + "\r\n\r\n"
}

func parse(s string) (Request, error) { return ReadRequest(NewReader(strings.NewReader(s))) }

func TestTheHandshakeIsAccepted(t *testing.T) {
	req, err := parse(asNPM("/"))
	if err != nil {
		t.Fatal(err)
	}
	if req.Path != "/" || req.Key != goodKey {
		t.Fatalf("%+v", req)
	}
	// the example of RFC 6455, section 1.3
	if got := AcceptKey(goodKey); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal(got)
	}
	// what other clients and proxies send in other spellings
	for name, text := range map[string]string{
		"header names in other case": strings.NewReplacer("Upgrade:", "UPGRADE:", "Sec-WebSocket-Key", "sec-websocket-key").Replace(asNPM("/")),
		"keep-alive, Upgrade":        strings.Replace(asNPM("/"), "Connection: upgrade", "Connection: keep-alive, Upgrade", 1),
		"several protocols offered":  strings.Replace(asNPM("/"), "Protocol: browsarr.v1", "Protocol: other, browsarr.v1", 1),
		"an extension offered":       asNPM("/", "Sec-WebSocket-Extensions: permessage-deflate"),
		"Content-Length: 0":          asNPM("/", "Content-Length: 0"),
		"a path":                     asNPM("/a/b-c_d.e~f"),
	} {
		if _, err := parse(text); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if strings.Contains(Response(goodKey), "Extensions") {
		t.Fatal("an extension was agreed on")
	}
}

func TestEverythingElseWellFormedIsNotTheHandshake(t *testing.T) {
	drop := func(line string) string { return strings.Replace(asNPM("/"), line+"\r\n", "", 1) }
	for name, text := range map[string]string{
		"a browser's page load":    "GET / HTTP/1.1\r\nHost: browsarr.example.org\r\nUser-Agent: x\r\nAccept: */*\r\n\r\n",
		"another method":           strings.Replace(asNPM("/"), "GET", "POST", 1),
		"no Upgrade":               drop("Upgrade: websocket"),
		"another Upgrade":          strings.Replace(asNPM("/"), "Upgrade: websocket", "Upgrade: h2c", 1),
		"two Upgrade lines":        asNPM("/", "Upgrade: websocket"),
		"Connection: close":        strings.Replace(asNPM("/"), "Connection: upgrade", "Connection: close", 1),
		"no key":                   drop("Sec-WebSocket-Key: " + goodKey),
		"a short key":              strings.Replace(asNPM("/"), goodKey, "c2hvcnQ=", 1),
		"a key that is not base64": strings.Replace(asNPM("/"), goodKey, "!!!!!!!!!!!!!!!!!!!!!!==", 1),
		"two keys":                 asNPM("/", "Sec-WebSocket-Key: "+goodKey),
		"version 8":                strings.Replace(asNPM("/"), "Version: 13", "Version: 8", 1),
		"no protocol":              drop("Sec-WebSocket-Protocol: browsarr.v1"),
		"another protocol":         strings.Replace(asNPM("/"), "browsarr.v1", "chat", 1),
		"from a web page":          asNPM("/", "Origin: https://evil.example"),
	} {
		if _, err := parse(text); err != ErrNotHandshake {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMalformedRequestsAreRefused(t *testing.T) {
	many := make([]string, MaxHeaders)
	for i := range many {
		many[i] = "X-A: b"
	}
	for name, text := range map[string]string{
		"nothing":                        "",
		"binary":                         "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",
		"no line end":                    "GET / HTTP/1.1",
		"bare line feeds":                strings.ReplaceAll(asNPM("/"), "\r\n", "\n"),
		"HTTP/1.0":                       strings.Replace(asNPM("/"), "HTTP/1.1", "HTTP/1.0", 1),
		"HTTP/2 preface":                 "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"two spaces":                     strings.Replace(asNPM("/"), "GET /", "GET  /", 1),
		"a full address as target":       strings.Replace(asNPM("/"), "GET /", "GET http://x/", 1),
		"a star as target":               strings.Replace(asNPM("/"), "GET /", "OPTIONS *", 1),
		"a control byte in the path":     asNPM("/a\x01b"),
		"a byte above ASCII in the path": asNPM("/a\xc3\xa9"),
		"an empty line first":            "\r\n" + asNPM("/"),
		"a continued line":               asNPM("/", "X-A: b\r\n c"),
		"a space before the colon":       asNPM("/", "X-A : b"),
		"no colon":                       asNPM("/", "X-A"),
		"an empty name":                  asNPM("/", ": b"),
		"a zero byte in a value":         asNPM("/", "X-A: b\x00c"),
		"a carriage return in a value":   asNPM("/", "X-A: b\rc"),
		"no Host":                        strings.Replace(asNPM("/"), "Host: browsarr.example.org\r\n", "", 1),
		"two Hosts":                      asNPM("/", "Host: other"),
		"a body":                         asNPM("/", "Content-Length: 5") + "hello",
		"a chunked body":                 asNPM("/", "Transfer-Encoding: chunked"),
		"too many lines":                 asNPM("/", many...),
		"a line too long":                asNPM("/", "X-A: "+strings.Repeat("a", MaxLine)),
		"a head too long":                asNPM("/", "X-A: "+strings.Repeat("a", 3000), "X-B: "+strings.Repeat("b", 3000), "X-C: "+strings.Repeat("c", 3000)),
		"a head that never ends":         "GET / HTTP/1.1\r\n" + strings.Repeat("X-A: b\r\n", 2000),
	} {
		if _, err := parse(text); err != ErrMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the limit on one line does not rest on the size of the reader's buffer alone
	long := asNPM("/", "X-A: "+strings.Repeat("a", MaxLine))
	if _, err := ReadRequest(bufio.NewReaderSize(strings.NewReader(long), 1<<16)); err != ErrMalformed {
		t.Errorf("a line too long, read through a large buffer: %v", err)
	}
	// the largest head that is accepted is still read from a bounded buffer
	big := asNPM("/", "X-A: "+strings.Repeat("a", MaxLine-8), "X-B: "+strings.Repeat("b", 3000))
	if len(big) > MaxHead {
		t.Fatal("test input too long")
	}
	if _, err := parse(big); err != nil {
		t.Errorf("a head within the limits: %v", err)
	}
}

// pipeConn gives a Conn whose peer the test plays.
func pipeConn(t *testing.T, ping time.Duration) (*Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	c := NewConn(a, NewReader(a), ping)
	t.Cleanup(func() { c.Close(); b.Close() })
	return c, b
}

func frame(first byte, mask bool, payload []byte) []byte {
	out := []byte{first}
	m := byte(0)
	if mask {
		m = 0x80
	}
	switch {
	case len(payload) < 126:
		out = append(out, m|byte(len(payload)))
	case len(payload) < 1<<16:
		out = append(out, m|126, byte(len(payload)>>8), byte(len(payload)))
	default:
		out = append(out, m|127, 0, 0, 0, 0, byte(len(payload)>>24), byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload)))
	}
	if mask {
		key := [4]byte{0x37, 0xfa, 0x21, 0x3d}
		out = append(out, key[:]...)
		for i, v := range payload {
			out = append(out, v^key[i&3])
		}
	} else {
		out = append(out, payload...)
	}
	return out
}

func readAll(c *Conn, peer net.Conn, input []byte) ([]byte, error) {
	go func() {
		_, _ = peer.Write(input)
		peer.Close()
	}()
	go io.Copy(io.Discard, peer)
	return io.ReadAll(c)
}

func TestFramesBecomeOneStream(t *testing.T) {
	c, peer := pipeConn(t, 0)
	var in []byte
	in = append(in, frame(0x82, true, []byte("Hello"))...)                  // one frame
	in = append(in, frame(0x02, true, []byte(", "))...)                     // a message in three pieces
	in = append(in, frame(0x89, true, []byte("ping in between"))...)        // control frames may come between pieces
	in = append(in, frame(0x00, true, nil)...)                              //
	in = append(in, frame(0x80, true, []byte("world"))...)                  //
	in = append(in, frame(0x8a, true, nil)...)                              // a pong nobody asked for
	in = append(in, frame(0x82, true, bytes.Repeat([]byte{'x'}, 70000))...) // the 64-bit length form
	in = append(in, frame(0x82, true, bytes.Repeat([]byte{'y'}, 300))...)   // the 16-bit length form
	in = append(in, frame(0x88, true, []byte{0x03, 0xe8})...)               // close
	in = append(in, frame(0x82, true, []byte("after the end"))...)
	got, err := readAll(c, peer, in)
	if err != nil {
		t.Fatal(err)
	}
	want := "Hello, world" + strings.Repeat("x", 70000) + strings.Repeat("y", 300)
	if string(got) != want {
		t.Fatalf("read %d bytes, want %d", len(got), len(want))
	}
}

func TestFramesThatBreakTheRulesEndTheConnection(t *testing.T) {
	huge := []byte{0x82, 0x80 | 127, 0, 0, 0, 0, 0, 0x10, 0, 1, 1, 2, 3, 4} // one byte more than MaxFrame
	for name, in := range map[string][]byte{
		"not masked":                        frame(0x82, false, []byte("x")),
		"a reserved bit (compression)":      frame(0xc2, true, []byte("x")),
		"a text frame":                      frame(0x81, true, []byte("x")),
		"a reserved opcode":                 frame(0x83, true, []byte("x")),
		"a reserved control opcode":         frame(0x8b, true, nil),
		"a continuation of nothing":         frame(0x80, true, []byte("x")),
		"a new message inside a message":    append(frame(0x02, true, []byte("x")), frame(0x82, true, []byte("y"))...),
		"a ping in pieces":                  frame(0x09, true, []byte("x")),
		"a ping longer than 125 bytes":      frame(0x89, true, bytes.Repeat([]byte{1}, 126)),
		"a close longer than 125 bytes":     frame(0x88, true, bytes.Repeat([]byte{1}, 126)),
		"a length that should be short":     {0x82, 0x80 | 126, 0, 5, 1, 2, 3, 4, 0, 0, 0, 0, 0},
		"a 64-bit length that should be 16": {0x82, 0x80 | 127, 0, 0, 0, 0, 0, 0, 1, 0, 1, 2, 3, 4},
		"a length with the top bit set":     {0x82, 0x80 | 127, 0x80, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4},
		"a frame above the size limit":      huge,
	} {
		c, peer := pipeConn(t, 0)
		got, err := readAll(c, peer, in)
		if !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: read %q, error %v", name, got, err)
		}
		if strings.Contains(name, "inside a message") && string(got) != "x" {
			t.Errorf("%s: read %q", name, got)
		}
	}
	// a frame cut short is an error, not an end
	c, peer := pipeConn(t, 0)
	if _, err := readAll(c, peer, frame(0x82, true, []byte("hello"))[:8]); err != io.ErrUnexpectedEOF {
		t.Errorf("a frame cut short: %v", err)
	}
}

func TestWhatBrowsarrSends(t *testing.T) {
	c, peer := pipeConn(t, 0)
	payload := bytes.Repeat([]byte{'z'}, MaxWriteFrame+100)
	go func() {
		if n, err := c.Write(payload); n != len(payload) || err != nil {
			t.Errorf("write: %d, %v", n, err)
		}
		_, _ = c.Write([]byte("hi"))
	}()
	br := bufio.NewReader(peer)
	expect := func(header []byte, n int) {
		t.Helper()
		got := make([]byte, len(header)+n)
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got[:len(header)], header) {
			t.Fatalf("frame header %x, want %x", got[:len(header)], header)
		}
	}
	// whole binary frames, not masked, never larger than MaxWriteFrame
	expect([]byte{0x82, 126, byte(MaxWriteFrame >> 8), byte(MaxWriteFrame & 0xff)}, MaxWriteFrame)
	expect([]byte{0x82, 100}, 100)
	expect([]byte{0x82, 2}, 2)
}

func TestPingsAreAnsweredAndSent(t *testing.T) {
	c, peer := pipeConn(t, 30*time.Millisecond)
	go io.Copy(io.Discard, c)
	go func() { _, _ = peer.Write(frame(0x89, true, []byte("are you there"))) }()
	br := bufio.NewReader(peer)
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	pong, pings := false, 0
	for !pong || pings < 3 {
		var head [2]byte
		if _, err := io.ReadFull(br, head[:]); err != nil {
			t.Fatalf("pong %v, %d pings: %v", pong, pings, err)
		}
		body := make([]byte, head[1])
		_, _ = io.ReadFull(br, body)
		switch head[0] {
		case 0x8a:
			pong = string(body) == "are you there"
		case 0x89:
			if len(body) != 0 {
				t.Fatal("a ping with a payload")
			}
			pings++
		default:
			t.Fatalf("frame %x", head[0])
		}
	}
}

func TestAPeerThatOnlyPingsCannotHoldAReaderForever(t *testing.T) {
	c, peer := pipeConn(t, 0)
	stop := make(chan struct{})
	defer close(stop)
	go io.Copy(io.Discard, peer)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				if _, err := peer.Write(frame(0x89, true, nil)); err != nil {
					return
				}
			}
		}
	}()
	_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	start := time.Now()
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || time.Since(start) > 2*time.Second {
		t.Fatalf("after %v: %v", time.Since(start), err)
	}
}

// The vectors are what the phone apps are written against (shared/transport-vectors.json in the app's source).
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/transport-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Handshake struct {
			Key, Accept, Request, Response string
		} `json:"handshake"`
		ClientFrames []struct {
			Name, Hex, Stream string
			Error             bool
		} `json:"clientFrames"`
		ServerFrames []struct {
			Name, Hex string
		} `json:"serverFrames"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if AcceptKey(v.Handshake.Key) != v.Handshake.Accept || Response(v.Handshake.Key) != v.Handshake.Response {
		t.Error("handshake answer differs from the vector")
	}
	if req, err := parse(v.Handshake.Request); err != nil || req.Key != v.Handshake.Key {
		t.Errorf("handshake request of the vector: %v", err)
	}
	if len(v.ClientFrames) == 0 {
		t.Fatal("no frame vectors")
	}
	for _, f := range v.ClientFrames {
		in, err := hex.DecodeString(f.Hex)
		if err != nil {
			t.Fatal(f.Name, err)
		}
		c, peer := pipeConn(t, 0)
		got, err := readAll(c, peer, in)
		if f.Error != (err != nil) || hex.EncodeToString(got) != f.Stream {
			t.Errorf("%s: stream %x, error %v", f.Name, got, err)
		}
	}
}

type fuzzConn struct {
	net.Conn
	r io.Reader
}

func (f fuzzConn) Read(p []byte) (int, error)       { return f.r.Read(p) }
func (f fuzzConn) Write(p []byte) (int, error)      { return len(p), nil }
func (f fuzzConn) Close() error                     { return nil }
func (f fuzzConn) SetDeadline(time.Time) error      { return nil }
func (f fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (f fuzzConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte(asNPM("/")))
	f.Add([]byte(asNPM("/x", "Origin: null")))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))
	f.Add([]byte("\x16\x03\x01"))
	f.Fuzz(func(t *testing.T, data []byte) {
		src := bytes.NewReader(data)
		br := NewReader(src)
		req, err := ReadRequest(br)
		// never more is taken from the peer than the limit and one buffer
		if consumed := len(data) - src.Len(); consumed > MaxHead+MaxLine {
			t.Fatalf("read %d bytes", consumed)
		}
		if err != nil {
			if err != ErrMalformed && err != ErrNotHandshake {
				t.Fatalf("unexpected error %v", err)
			}
			if req != (Request{}) {
				t.Fatal("a refused request left values behind")
			}
			return
		}
		if len(req.Key) != 24 || req.Path == "" || req.Path[0] != '/' || len(req.Path) > MaxLine {
			t.Fatalf("accepted %+v", req)
		}
		for _, s := range []string{req.Path, req.Key} {
			if strings.ContainsAny(s, "\r\n\x00") {
				t.Fatalf("a control byte got through: %q", s)
			}
		}
		// the answer is built from the key only
		if strings.Count(Response(req.Key), "\r\n") != 6 {
			t.Fatal("the answer has other lines")
		}
	})
}

func FuzzFrames(f *testing.F) {
	f.Add(frame(0x82, true, []byte("Hello")))
	f.Add(append(frame(0x02, true, []byte("a")), frame(0x80, true, []byte("b"))...))
	f.Add(frame(0x89, true, []byte("p")))
	f.Add([]byte{0x82, 0x80 | 127, 0, 0, 0, 0, 0, 1, 0, 0, 1, 2, 3, 4})
	f.Fuzz(func(t *testing.T, data []byte) {
		raw := fuzzConn{r: bytes.NewReader(data)}
		c := NewConn(raw, NewReader(raw), 0)
		defer c.Close()
		total := 0
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			total += n
			if err != nil {
				// the error stays
				if _, again := c.Read(buf); again != err {
					t.Fatalf("%v then %v", err, again)
				}
				break
			}
			if n == 0 {
				t.Fatal("no bytes and no error")
			}
		}
		// every payload byte cost the peer at least one byte: nothing is made up or repeated
		if total > len(data) {
			t.Fatalf("%d bytes out of %d", total, len(data))
		}
	})
}
