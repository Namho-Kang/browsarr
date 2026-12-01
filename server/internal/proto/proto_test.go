package proto

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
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
	r, err = ReadRequest(bytes.NewReader(EncodeSearch([]uint16{80, 22}, []uint16{8989, 32400})))
	if err != nil || r.Type != TypeSearch || len(r.Alive) != 2 || r.Alive[1] != 22 || len(r.Ports) != 2 || r.Ports[1] != 32400 {
		t.Fatalf("search: %+v %v", r, err)
	}
	ev, _ := EncodeEvent(EventFound, []byte(`{"host":"192.168.0.10","port":8989}`))
	kind, body, err := ReadEvent(bytes.NewReader(ev))
	if err != nil || kind != EventFound || string(body) != `{"host":"192.168.0.10","port":8989}` {
		t.Fatalf("event: %d %q %v", kind, body, err)
	}
}

func TestMalformedSearchIsRefused(t *testing.T) {
	cases := map[string][]byte{
		"empty":            frame(TypeSearch, nil),
		"no port list":     frame(TypeSearch, []byte{0}),
		"zero ports":       frame(TypeSearch, []byte{0, 0}),
		"short list":       frame(TypeSearch, []byte{0, 2, 0, 80}),
		"nine alive ports": EncodeSearch([]uint16{1, 2, 3, 4, 5, 6, 7, 8, 9}, []uint16{80}),
		"alive port zero":  EncodeSearch([]uint16{0}, []uint16{80}),
		"alive twice":      EncodeSearch([]uint16{22, 22}, []uint16{80}),
	}
	// a trailing byte must also be caught when the length says so
	tr := EncodeSearch(nil, []uint16{80})
	tr = append(tr, 9)
	tr[7]++
	cases["extra payload"] = tr
	for name, raw := range cases {
		if _, err := ReadRequest(bytes.NewReader(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, raw := range map[string][]byte{
		"unknown kind": {9, 0, 0},
		"too long":     {EventFound, 0x04, 0x01},
		"truncated":    {EventFound, 0, 5, '{'},
		"kind zero":    {0, 0, 0},
	} {
		if _, _, err := ReadEvent(bytes.NewReader(raw)); err == nil {
			t.Errorf("event %s: accepted", name)
		}
	}
	if _, err := EncodeEvent(EventFound, make([]byte, MaxEventLen+1)); err == nil {
		t.Error("an event longer than its limit was built")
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
	f.Add(EncodeSearch([]uint16{80, 443, 22, 445, 8080}, []uint16{80, 8989, 32400}))
	f.Add(EncodeSearch(nil, []uint16{1}))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := ReadRequest(bytes.NewReader(raw))
		if err != nil {
			return
		}
		if len(r.Host) > MaxHostLen || len(r.Name) > MaxNameLen || (r.Type == TypeConnect && r.Port == 0) {
			t.Fatalf("accepted out of limits: %+v", r)
		}
		if r.Type == TypeSearch {
			if len(r.Ports) == 0 || len(r.Ports) > MaxSearchPorts || len(r.Alive) > MaxAlivePorts {
				t.Fatalf("search out of limits: %+v", r)
			}
			for _, list := range [][]uint16{r.Ports, r.Alive} {
				seen := map[uint16]bool{}
				for _, p := range list {
					if p == 0 || seen[p] {
						t.Fatalf("search with port 0 or a port twice: %+v", r)
					}
					seen[p] = true
				}
			}
			// what is accepted is exactly what EncodeSearch makes of it
			if !bytes.Equal(EncodeSearch(r.Alive, r.Ports), raw[:8+int(raw[6])<<8+int(raw[7])]) {
				t.Fatalf("search does not round-trip: %x", raw)
			}
		}
	})
}

// FuzzReadEvent: the phones' side of a search answer, as the container would read it in tests.
func FuzzReadEvent(f *testing.F) {
	ev, _ := EncodeEvent(EventStart, []byte(`{"networks":["192.168.0.0/24"],"hosts":254,"ports":61}`))
	f.Add(ev)
	f.Add([]byte{EventEnd, 0, 2, '{', '}'})
	f.Fuzz(func(t *testing.T, raw []byte) {
		kind, body, err := ReadEvent(bytes.NewReader(raw))
		if err != nil {
			return
		}
		if kind < EventStart || kind > EventEnd || len(body) > MaxEventLen {
			t.Fatalf("accepted out of limits: %d %d", kind, len(body))
		}
	})
}

// TestSearchVectors: the same file the phone apps test against (shared/search-vectors.json in the app's repository).
func TestSearchVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/search-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Requests []struct {
			Alive []uint16 `json:"alive"`
			Ports []uint16 `json:"ports"`
			Hex   string   `json:"hex"`
		} `json:"requests"`
		Events []struct {
			Hex  string `json:"hex"`
			Kind string `json:"kind"`
		} `json:"events"`
		BadEvents []struct {
			Why string `json:"why"`
			Hex string `json:"hex"`
		} `json:"badEvents"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, r := range v.Requests {
		if got := hex.EncodeToString(EncodeSearch(r.Alive, r.Ports)); got != r.Hex {
			t.Errorf("request %v %v: %s, want %s", r.Alive, r.Ports, got, r.Hex)
		}
		b, _ := hex.DecodeString(r.Hex)
		if req, err := ReadRequest(bytes.NewReader(b)); err != nil || req.Type != TypeSearch {
			t.Errorf("request %s not read: %v", r.Hex, err)
		}
	}
	kinds := map[string]byte{"start": EventStart, "progress": EventProgress, "found": EventFound, "end": EventEnd}
	for _, e := range v.Events {
		b, _ := hex.DecodeString(e.Hex)
		kind, body, err := ReadEvent(bytes.NewReader(b))
		if err != nil || kind != kinds[e.Kind] {
			t.Errorf("event %s: %d %v", e.Hex, kind, err)
		}
		again, _ := EncodeEvent(kind, body)
		if !bytes.Equal(again, b) {
			t.Errorf("event %s does not round-trip", e.Hex)
		}
	}
	// the framing errors among the bad events are refused here too (the others are about the JSON, which the
	// phones check)
	for _, e := range v.BadEvents {
		b, _ := hex.DecodeString(e.Hex)
		_, _, err := ReadEvent(bytes.NewReader(b))
		framing := strings.Contains(e.Why, "kind") || strings.Contains(e.Why, "longer") || strings.Contains(e.Why, "truncated")
		if framing && err == nil {
			t.Errorf("%s: accepted", e.Why)
		}
	}
}
