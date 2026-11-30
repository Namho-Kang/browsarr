package testclient

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"testing"
)

// The same vectors the container's side is tested with: the two sides share no code, only these.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../ws/testdata/transport-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ClientFrames []struct {
			Name, Hex string
		} `json:"clientFrames"`
		ServerFrames []struct {
			Name, Hex, Stream string
		} `json:"serverFrames"`
		ClientPong struct{ Hex string } `json:"clientPong"`
		Endpoints  []struct {
			In   string
			Host *string
			Port int
			Path string
		} `json:"endpoints"`
		PairingTexts []struct {
			Name, Text string
			Endpoints  []string
			WS         []string `json:"ws"`
			Valid      bool
		} `json:"pairingTexts"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	mask := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	if got := hex.EncodeToString(EncodeFrame(true, 0x2, mask, []byte("Hello"))); got != v.ClientFrames[0].Hex {
		t.Errorf("client frame: %s", got)
	}
	if got := hex.EncodeToString(EncodeFrame(true, 0xA, mask, nil)); got != v.ClientPong.Hex {
		t.Errorf("pong: %s", got)
	}
	for _, f := range v.ServerFrames {
		in, _ := hex.DecodeString(f.Hex)
		a, b := net.Pipe()
		go func() { _, _ = b.Write(in); b.Close() }()
		go io.Copy(io.Discard, b)
		c := &WSConn{raw: a, br: newReader(a), Silent: true}
		got, _ := io.ReadAll(c)
		want, _ := hex.DecodeString(f.Stream)
		if !bytes.Equal(got, want) {
			t.Errorf("%s: %x", f.Name, got)
		}
		a.Close()
	}
	for _, e := range v.Endpoints {
		host, port, path, err := SplitWS(e.In)
		if e.Host == nil {
			if err == nil {
				t.Errorf("%s: accepted", e.In)
			}
			continue
		}
		if err != nil || host != *e.Host || port != e.Port || path != e.Path {
			t.Errorf("%s: %s %d %s %v", e.In, host, port, path, err)
		}
	}
	for _, p := range v.PairingTexts {
		o, code, err := ParseOffer(p.Text)
		if p.Valid != (err == nil) {
			t.Errorf("%s: %v", p.Name, err)
			continue
		}
		if err == nil && (len(code) != 16 || len(o.Endpoints) != len(p.Endpoints) || len(o.WS) != len(p.WS)) {
			t.Errorf("%s: %+v", p.Name, o.Endpoints)
		}
	}
}
