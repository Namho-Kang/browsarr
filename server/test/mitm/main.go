// mitm stands where a reverse proxy stands, between the phone and the container's proxy listener, and does
// what a proxy would have to do to read or change anything. It is a test tool; it is not part of the image.
//
//	mitm -listen :8080 -upstream 172.30.7.2:8080 -mode open     end the phone's session here, start an own one
//	mitm -listen :8080 -upstream 172.30.7.2:8080 -mode flip     pass everything on, change one byte late in the stream
//	mitm -listen :8080 -upstream 172.30.7.2:8080 -mode pass     pass everything on (the control)
//	mitm -listen :8080 -mode quiet                              answer the WebSocket handshake, then send nothing, no pings
//	mitm -listen :8080 -mode headers                            print the request head a proxy sends, answer 404
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/testclient"
	"github.com/Namho-Kang/browsarr/server/internal/ws"
)

func main() {
	listen := flag.String("listen", ":8080", "")
	upstream := flag.String("upstream", "", "the container's proxy listener")
	mode := flag.String("mode", "open", "open | flip | pass")
	path := flag.String("path", "/", "")
	after := flag.Int("after", 2500, "flip: the byte from the phone to change")
	flag.Parse()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	own := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Println("mitm listening, mode", *mode)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			switch *mode {
			case "open":
				open(conn, own, *upstream, *path)
				return
			case "quiet":
				br := ws.NewReader(conn)
				req, err := ws.ReadRequest(br)
				if err != nil {
					return
				}
				_, _ = conn.Write([]byte(ws.Response(req.Key)))
				start := time.Now()
				_, err = io.Copy(io.Discard, ws.NewConn(conn, br, 0))
				fmt.Printf("quiet connection ended after %v (%v)\n", time.Since(start).Round(time.Second), err)
				return
			case "headers":
				buf := make([]byte, 8192)
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				n, _ := conn.Read(buf)
				fmt.Printf("----- request head as received\n%s-----\n", buf[:n])
				_, _ = conn.Write([]byte(ws.NotFound))
				return
			}
			box, err := net.Dial("tcp", *upstream)
			if err != nil {
				fmt.Println("upstream:", err)
				return
			}
			defer box.Close()
			go func() {
				_, _ = io.Copy(conn, box)
				conn.Close()
			}()
			buf := make([]byte, 32*1024)
			seen := 0
			for {
				n, err := conn.Read(buf)
				if n > 0 {
					if *mode == "flip" && seen < *after && seen+n >= *after {
						buf[*after-seen-1] ^= 0x01
						fmt.Printf("changed byte %d of what the phone sent\n", *after)
					}
					seen += n
					if _, werr := box.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					fmt.Printf("connection ended after %d bytes from the phone\n", seen)
					return
				}
			}
		}()
	}
}

func open(conn net.Conn, own tls.Certificate, upstream, path string) {
	br := ws.NewReader(conn)
	req, err := ws.ReadRequest(br)
	if err != nil {
		fmt.Println("not a handshake:", err)
		return
	}
	_, _ = conn.Write([]byte(ws.Response(req.Key)))
	// towards the phone: some key has to be shown, and the container's is not to be had
	inner := tls.Server(ws.NewConn(conn, br, 0), &tls.Config{Certificates: []tls.Certificate{own}, MinVersion: tls.VersionTLS13,
		NextProtos: []string{proto.ALPN}, ClientAuth: tls.RequireAnyClientCert})
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := inner.Handshake(); err != nil {
		fmt.Println("phone side: the phone ended the handshake:", err)
	} else {
		buf := make([]byte, 64)
		n, err := inner.Read(buf)
		fmt.Printf("phone side: read %d bytes of the phone's request (%v)\n", n, err)
	}
	// towards the container: some key has to be shown, and the phone's is not to be had
	tcp, err := net.DialTimeout("tcp", upstream, 5*time.Second)
	if err != nil {
		fmt.Println("upstream:", err)
		return
	}
	defer tcp.Close()
	_ = tcp.SetDeadline(time.Now().Add(10 * time.Second))
	wsc, err := testclient.Upgrade(tcp, "browsarr.example.org", path)
	if err != nil {
		fmt.Println("container side: no WebSocket:", err)
		return
	}
	d := &testclient.Dialer{Identity: own, Pin: "", Timeout: 5 * time.Second, Inner: func(c *tls.Config) { c.VerifyConnection = nil }}
	s, err := d.Over(wsc)
	if err != nil {
		fmt.Println("container side: handshake refused:", err)
		return
	}
	status, err := s.Request(proto.EncodeStatus(), 5*time.Second)
	if err != nil {
		fmt.Println("container side: the container closed the connection without an answer:", err)
		return
	}
	fmt.Println("container side: GOT AN ANSWER, status", status)
}
