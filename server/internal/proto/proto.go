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

	StatusOK          = 0
	StatusDenied      = 1
	StatusUnreachable = 2
	StatusBadRequest  = 3
	// StatusExpired answers ENROLL when nobody answered in time or the offer was cancelled (0.1.4). Apps from
	// before it treat every status but StatusOK as "not enrolled", which is right.
	StatusExpired = 4

	MaxPayload  = 512
	CodeLen     = 16
	MaxNameLen  = 64
	MaxHostLen  = 253
	headerLen   = 8
	magicString = "BRSR"
)

// Request is one decoded request. Only the fields of its Type are set.
type Request struct {
	Type uint8
	Host string // CONNECT: an IP literal or a host name, lower case
	Port uint16 // CONNECT
	Code []byte // ENROLL: the one-time pairing code
	Name string // ENROLL: the device name the phone suggests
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
	}
	return Request{}, ErrMalformed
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

func frame(typ uint8, payload []byte) []byte {
	out := make([]byte, headerLen, headerLen+len(payload))
	copy(out, magicString)
	out[4] = Version
	out[5] = typ
	binary.BigEndian.PutUint16(out[6:8], uint16(len(payload)))
	return append(out, payload...)
}
