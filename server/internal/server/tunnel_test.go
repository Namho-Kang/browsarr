package server

import (
	"io"
	"testing"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/proto"
)

func TestATunnelStillCarriesDataAfterTheRequestTimeHasPassed(t *testing.T) {
	h, proxied := startWS(t, nil)
	h.srv.ping = 500 * time.Millisecond
	id := h.enroll("phone")
	// the plain port
	conn, status := h.talk(clientConfig(&id), proto.EncodeConnect("192.168.0.10", 8989))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	defer conn.Close()
	// through the proxy
	s, status := h.talkWS(proxied, h.phone(id), proto.EncodeConnect("192.168.0.10", 8989))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	defer s.Close()
	time.Sleep(requestTimeout + time.Second)
	back := make([]byte, 5)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte("later"))
	if _, err := io.ReadFull(conn, back); err != nil || string(back) != "later" {
		t.Errorf("plain port: the destination's answer did not come back after the request time: %q, %v", back, err)
	}
	_ = s.Transport.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = s.Write([]byte("later"))
	if _, err := io.ReadFull(s, back); err != nil || string(back) != "later" {
		t.Errorf("through the proxy: the destination's answer did not come back after the request time: %q, %v", back, err)
	}
	if n := s.Transport.(interface{ PingCount() int }).PingCount(); n < 10 {
		t.Errorf("pings stopped after the request time: %d in %v", n, requestTimeout+time.Second)
	}
}
