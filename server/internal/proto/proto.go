// Package proto is the only wire format Browsarr defines itself: one small request header sent inside an
// already mutually authenticated TLS 1.3 connection. Everything about secrecy, integrity, replay and
// downgrade protection is TLS's job, not this package's.
package proto

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// ALPN is the only protocol name Browsarr accepts in the TLS handshake.
	ALPN    = "browsarr/1"
	Version = 1

	TypeConnect = 1
	TypeEnroll  = 2
	TypeStatus  = 3
	// TypeSearch (0.1.6) asks the container to look for apps inside the home network: it tries the given ports on
	// the addresses this phone may reach and reports which ones are open. See Search below.
	TypeSearch = 4

	StatusOK          = 0
	StatusDenied      = 1
	StatusUnreachable = 2
	StatusBadRequest  = 3
	// StatusExpired answers ENROLL when nobody answered in time or the offer was cancelled (0.1.4). Apps from
	// before it treat every status but StatusOK as "not enrolled", which is right.
	StatusExpired = 4
	// StatusBusy answers SEARCH (0.1.6) when this phone's search is still running, it searched a moment ago, or the
	// container is already searching for other phones. Two bytes follow: the seconds to wait before asking again.
	StatusBusy = 5

	MaxPayload = 512
	CodeLen    = 16
	MaxNameLen = 64
	MaxHostLen = 253
	headerLen  = 8
	// SEARCH limits: the ports to try on each address, and the few that tell whether a machine is there at all.
	MaxSearchPorts = 128
	MaxAlivePorts  = 8
	// MaxEventLen bounds one event of a SEARCH answer.
	MaxEventLen = 1024
	magicString = "BRSR"
)

// Request is one decoded request. Only the fields of its Type are set.
type Request struct {
	Type uint8
	Host string // CONNECT: an IP literal or a host name, lower case
	Port uint16 // CONNECT
	Code []byte // ENROLL: the one-time pairing code
	Name string // ENROLL: the device name the phone suggests
	// SEARCH: the ports that tell whether a machine is there (tried first, a short time each) and the ports to look
	// for apps on. Both without duplicates, never port 0.
	Alive []uint16
	Ports []uint16
}

var ErrMalformed = errors.New("malformed request")

// ReadRequest reads exactly one request. Any deviation from the format is ErrMalformed; the caller closes the
// connection without answering.
func ReadRequest(r io.Reader) (Request, error) {
	var head [headerLen]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return Request{}, ErrMalformed
	}
	if string(head[:4]) != magicString || head[4] != Version {
		return Request{}, ErrMalformed
	}
	typ := head[5]
	n := int(binary.BigEndian.Uint16(head[6:8]))
	if n > MaxPayload {
		return Request{}, ErrMalformed
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return Request{}, ErrMalformed
	}
	switch typ {
	case TypeConnect:
		if n < 3 {
			return Request{}, ErrMalformed
		}
		port := binary.BigEndian.Uint16(payload[:2])
		hostLen := int(payload[2])
		if port == 0 || hostLen == 0 || hostLen > MaxHostLen || n != 3+hostLen {
			return Request{}, ErrMalformed
		}
		host, ok := cleanHost(string(payload[3:]))
		if !ok {
			return Request{}, ErrMalformed
		}
		return Request{Type: typ, Host: host, Port: port}, nil
	case TypeEnroll:
		if n < CodeLen+1 {
			return Request{}, ErrMalformed
		}
		nameLen := int(payload[CodeLen])
		if nameLen > MaxNameLen || n != CodeLen+1+nameLen {
			return Request{}, ErrMalformed
		}
		name := string(payload[CodeLen+1:])
		if !printable(name) {
			return Request{}, ErrMalformed
		}
		return Request{Type: typ, Code: append([]byte(nil), payload[:CodeLen]...), Name: name}, nil
	case TypeStatus:
		if n != 0 {
			return Request{}, ErrMalformed
		}
		return Request{Type: typ}, nil
	case TypeSearch:
		// alive_count(1) | alive ports(2 each) | count(1) | ports(2 each)
		alive, rest, ok := portList(payload, 0, MaxAlivePorts)
		if !ok {
			return Request{}, ErrMalformed
		}
		ports, rest, ok := portList(rest, 1, MaxSearchPorts)
		if !ok || len(rest) != 0 {
			return Request{}, ErrMalformed
		}
		return Request{Type: typ, Alive: alive, Ports: ports}, nil
	}
	return Request{}, ErrMalformed
}

// portList reads count(1) | ports(2 each): between min and max ports, none of them 0, no duplicates.
func portList(b []byte, min, max int) ([]uint16, []byte, bool) {
	if len(b) < 1 {
		return nil, nil, false
	}
	count := int(b[0])
	if count < min || count > max || len(b) < 1+2*count {
		return nil, nil, false
	}
	out := make([]uint16, 0, count)
	seen := map[uint16]bool{}
	for i := 0; i < count; i++ {
		p := binary.BigEndian.Uint16(b[1+2*i:])
		if p == 0 || seen[p] {
			return nil, nil, false
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, b[1+2*count:], true
}

// cleanHost accepts an IP literal or a plain host name and returns it in lower case.
func cleanHost(h string) (string, bool) {
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Zone() != "" {
			return "", false
		}
		return addr.Unmap().String(), true
	}
	h = strings.ToLower(h)
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return "", false
	}
	for _, c := range h {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return "", false
		}
	}
	return h, true
}

// printable accepts letters, digits, punctuation and plain spaces. Control characters, invisible format
// characters and direction overrides are refused: the name is shown to the owner at pairing.
func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c == unicode.ReplacementChar || !(unicode.IsPrint(c)) {
			return false
		}
	}
	return true
}

// EncodeConnect and EncodeEnroll build requests; Browsarr itself only needs them in tests, the phone apps
// implement the same layout.
func EncodeConnect(host string, port uint16) []byte {
	payload := make([]byte, 3+len(host))
	binary.BigEndian.PutUint16(payload[:2], port)
	payload[2] = byte(len(host))
	copy(payload[3:], host)
	return frame(TypeConnect, payload)
}

func EncodeEnroll(code []byte, name string) []byte {
	payload := make([]byte, 0, CodeLen+1+len(name))
	payload = append(payload, code...)
	payload = append(payload, byte(len(name)))
	payload = append(payload, name...)
	return frame(TypeEnroll, payload)
}

func EncodeStatus() []byte { return frame(TypeStatus, nil) }

func EncodeSearch(alive, ports []uint16) []byte {
	payload := []byte{byte(len(alive))}
	for _, p := range alive {
		payload = binary.BigEndian.AppendUint16(payload, p)
	}
	payload = append(payload, byte(len(ports)))
	for _, p := range ports {
		payload = binary.BigEndian.AppendUint16(payload, p)
	}
	return frame(TypeSearch, payload)
}

// The answer to SEARCH (0.1.6) is status(1); after StatusOK a stream of events follows until the container closes
// the connection, each kind(1) | length(2) | JSON (at most MaxEventLen bytes). The phone ends a search early by
// closing the connection (or by sending any byte).
const (
	EventStart    = 1 // {"networks":[...],"hosts":n,"ports":n,"wide":[...],"skipped":[...]}
	EventProgress = 2 // {"done":n,"total":n} hosts looked at
	EventFound    = 3 // {"host":"192.168.0.10","port":8989} an open port
	EventEnd      = 4 // {"reason":"done"|"time"|"limit"|"revoked","found":n}
)

var ErrEvent = errors.New("malformed search event")

// EncodeEvent builds one event. Bodies longer than MaxEventLen are a programming error and are refused.
func EncodeEvent(kind byte, body []byte) ([]byte, error) {
	if len(body) > MaxEventLen || kind < EventStart || kind > EventEnd {
		return nil, ErrEvent
	}
	out := []byte{kind, 0, 0}
	binary.BigEndian.PutUint16(out[1:], uint16(len(body)))
	return append(out, body...), nil
}

// ReadEvent reads one event of a SEARCH answer (the phones implement the same; Browsarr needs it in tests).
func ReadEvent(r io.Reader) (byte, []byte, error) {
	var head [3]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(head[1:]))
	if head[0] < EventStart || head[0] > EventEnd || n > MaxEventLen {
		return 0, nil, ErrEvent
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, ErrEvent
	}
	return head[0], body, nil
}

func frame(typ uint8, payload []byte) []byte {
	out := make([]byte, headerLen, headerLen+len(payload))
	copy(out, magicString)
	out[4] = Version
	out[5] = typ
	binary.BigEndian.PutUint16(out[6:8], uint16(len(payload)))
	return append(out, payload...)
}
