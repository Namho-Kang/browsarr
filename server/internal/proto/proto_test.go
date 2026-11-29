package proto

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	r, err := ReadRequest(bytes.NewReader(EncodeConnect("192.168.0.10", 8989)))
	if err != nil || r.Type != TypeConnect || r.Host != "192.168.0.10" || r.Port != 8989 {
		t.Fatalf("connect: %+v %v", r, err)
	}
	code := bytes.Repeat([]byte{7}, CodeLen)
	r, err = ReadRequest(bytes.NewReader(EncodeEnroll(code, "남호 폰")))
	if err != nil || r.Type != TypeEnroll || !bytes.Equal(r.Code, code) || r.Name != "남호 폰" {
		t.Fatalf("enroll: %+v %v", r, err)
	}
	if r, err = ReadRequest(bytes.NewReader(EncodeStatus())); err != nil || r.Type != TypeStatus {
		t.Fatalf("status: %+v %v", r, err)
	}
}

func TestMalformedIsRefused(t *testing.T) {
	good := EncodeConnect("nas", 80)
	cases := map[string][]byte{
		"empty":             {},
		"short header":      good[:5],
		"wrong magic":       append([]byte("HTTP"), good[4:]...),
		"wrong version":     append(append([]byte{}, good[:4]...), append([]byte{2}, good[5:]...)...),
		"unknown type":      frame(9, nil),
		"length too large":  {'B', 'R', 'L', 'Y', 1, 1, 0xff, 0xff},
		"truncated payload": good[:len(good)-1],
		"port zero":         EncodeConnect("nas", 0),
		"empty host":        frame(TypeConnect, []byte{0, 80, 0}),
		"host len mismatch": frame(TypeConnect, []byte{0, 80, 5, 'n', 'a', 's'}),
		"host with slash":   EncodeConnect("nas/../x", 80),
		"host with space":   EncodeConnect("na s", 80),
		"host with zone":    EncodeConnect("fe80::1%eth0", 80),
		"host double dot":   EncodeConnect("a..b", 80),
		"enroll short":      frame(TypeEnroll, make([]byte, CodeLen)),
		"enroll name ctrl":  EncodeEnroll(make([]byte, CodeLen), "a\nb"),
		"status with body":  frame(TypeStatus, []byte{1}),
		"name rtl override": EncodeEnroll(make([]byte, CodeLen), "phone\u202eenohp"),
		"name zero width":   EncodeEnroll(make([]byte, CodeLen), "my\u200bphone"),
		"name bad utf8":     EncodeEnroll(make([]byte, CodeLen), "a\xffb"),
	}
	for name, raw := range cases {
		if _, err := ReadRequest(bytes.NewReader(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHostIsNormalised(t *testing.T) {
	r, err := ReadRequest(bytes.NewReader(EncodeConnect("NAS.Local", 80)))
	if err != nil || r.Host != "nas.local" {
		t.Fatalf("%+v %v", r, err)
	}
	// an IPv4-mapped IPv6 literal is the IPv4 address: the policy must not be dodged by the other spelling
	r, err = ReadRequest(bytes.NewReader(EncodeConnect("::ffff:127.0.0.1", 80)))
	if err != nil || r.Host != "127.0.0.1" {
		t.Fatalf("%+v %v", r, err)
	}
}

// FuzzReadRequest: the parser never panics, never over-allocates, and whatever it accepts is within the limits.
func FuzzReadRequest(f *testing.F) {
	f.Add(EncodeConnect("192.168.0.10", 8989))
	f.Add(EncodeEnroll(make([]byte, CodeLen), "phone"))
	f.Add(EncodeStatus())
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := ReadRequest(bytes.NewReader(raw))
		if err != nil {
			return
		}
		if len(r.Host) > MaxHostLen || len(r.Name) > MaxNameLen || (r.Type == TypeConnect && r.Port == 0) {
			t.Fatalf("accepted out of limits: %+v", r)
		}
	})
}
