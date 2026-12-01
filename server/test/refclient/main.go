// refclient is a phone for the command line: it pairs with a Browsarr container and opens connections through
// it, over the plain port or through a reverse proxy. It exists to test the container and to be read next to
// the client specification; it is not part of the image.
//
//	refclient -dir ./phone pair -name "test phone" < pairing-text     (the container adds it at once)
//	refclient -dir ./phone status
//	refclient -dir ./phone get http://192.168.0.10:8989/
//	refclient -dir ./phone -via plain get http://192.168.0.10:8989/
//	refclient -dir ./phone idle -seconds 120 http://192.168.0.10:8989/
//	refclient -dir ./phone hold      open only the WebSocket, send nothing, say when and how it ends
//	refclient -dir ./phone search [-alive 80,443] [-ports 80,8989] [-stop-after 2s]   the search of the network (0.1.6)
//
// It never prints the pairing code or a key.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/testclient"
)

type state struct {
	Pin       string   `json:"pin"`
	Endpoints []string `json:"endpoints"`
	WS        []string `json:"ws"`
}

var (
	dir     = flag.String("dir", "", "where this phone keeps its key and what it paired with")
	via     = flag.String("via", "proxy", "proxy = the first wss:// address, plain = the first host:port, or one address written out")
	ca      = flag.String("ca", "", "PEM file with the authority of the reverse proxy's certificate (default: the system's)")
	resolve = flag.String("resolve", "", "name:port=address:port[,...]: where to really connect for a name, like curl --resolve")
)

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func main() {
	flag.Parse()
	if *dir == "" || flag.NArg() < 1 {
		die("usage: refclient -dir <dir> [-via proxy|plain|address] [-ca file] [-resolve a=b] pair|status|get|idle ...")
	}
	switch flag.Arg(0) {
	case "pair":
		pair(flag.Args()[1:])
	case "status":
		s, status := open(proto.EncodeStatus(), 10*time.Second)
		if status != proto.StatusOK {
			die("status %d", status)
		}
		var n [2]byte
		_, _ = io.ReadFull(s, n[:])
		body := make([]byte, int(n[0])<<8|int(n[1]))
		_, _ = io.ReadFull(s, body)
		fmt.Printf("%s\n", body)
	case "get":
		if flag.NArg() != 2 {
			die("get <http://host:port/path>")
		}
		get(flag.Arg(1), 0)
	case "idle":
		fs := flag.NewFlagSet("idle", flag.ExitOnError)
		seconds := fs.Int("seconds", 90, "how long nothing is sent before the request")
		_ = fs.Parse(flag.Args()[1:])
		if fs.NArg() != 1 {
			die("idle -seconds N <http://host:port/path>")
		}
		get(fs.Arg(0), time.Duration(*seconds)*time.Second)
	case "search":
		search(flag.Args()[1:])
	case "hold":
		hold()
	default:
		die("unknown command %q", flag.Arg(0))
	}
}

func dialer(id tls.Certificate, pin string) *testclient.Dialer {
	d := &testclient.Dialer{Identity: id, Pin: pin, Resolve: map[string]string{}}
	if *ca != "" {
		pemBytes, err := os.ReadFile(*ca)
		if err != nil {
			die("%v", err)
		}
		d.OuterRoots = x509.NewCertPool()
		if !d.OuterRoots.AppendCertsFromPEM(pemBytes) {
			die("%s holds no certificate", *ca)
		}
	}
	for _, pair := range strings.Split(*resolve, ",") {
		if from, to, ok := strings.Cut(pair, "="); ok {
			d.Resolve[from] = to
		}
	}
	return d
}

func pick(st state) string {
	switch *via {
	case "proxy":
		if len(st.WS) == 0 {
			die("this container gave no wss:// address")
		}
		return st.WS[0]
	case "plain":
		if len(st.Endpoints) == 0 {
			die("this container gave no host:port address")
		}
		return st.Endpoints[0]
	}
	return *via
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func short(fp string) string {
	var groups []string
	for i := 0; i < 24; i += 4 {
		groups = append(groups, fp[i:i+4])
	}
	return strings.Join(groups, " ")
}

func pair(args []string) {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	name := fs.String("name", "refclient", "the name this phone gives itself")
	_ = fs.Parse(args)
	text, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && text == "" {
		die("give the pairing text on standard input")
	}
	offer, code, err := testclient.ParseOffer(text)
	if err != nil {
		die("%v", err)
	}
	// every pairing gets a fresh key: P-256, in a self-signed certificate that names nobody
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		die("%v", err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		die("%v", err)
	}
	leaf, _ := x509.ParseCertificate(der)
	id := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	st := state{Pin: strings.ToLower(offer.Pin), Endpoints: offer.Endpoints, WS: offer.WS}
	endpoint := pick(st)
	fmt.Printf("pairing through %s\nthis phone's key fingerprint: %s\n", endpoint, short(fingerprint(leaf)))
	s, err := dialer(id, st.Pin).Open(endpoint)
	if err != nil {
		die("cannot reach the container: %v", err)
	}
	defer s.Close()
	fmt.Println("the container is the pinned one; waiting for the owner's answer...")
	status, err := s.Request(proto.EncodeEnroll(code, *name), 11*time.Minute)
	if err != nil || status != proto.StatusOK {
		die("not enrolled (status %d, %v)", status, err)
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		die("%v", err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	must(os.WriteFile(filepath.Join(*dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	must(os.WriteFile(filepath.Join(*dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	raw, _ := json.Marshal(st)
	must(os.WriteFile(filepath.Join(*dir, "container.json"), raw, 0o600))
	fmt.Println("enrolled")
}

// hold opens the transport and nothing inside it: what a stranger without a key can do at most.
func hold() {
	id, st := load()
	endpoint := pick(st)
	start := time.Now()
	conn, err := dialer(id, st.Pin).Transport(endpoint)
	if err != nil {
		die("through %s: %v", endpoint, err)
	}
	defer conn.Close()
	fmt.Printf("transport to %s open after %v; sending nothing\n", endpoint, time.Since(start).Round(time.Millisecond))
	start = time.Now()
	n, err := io.Copy(io.Discard, conn)
	pings := 0
	if c, ok := conn.(*testclient.WSConn); ok {
		pings = c.PingCount()
	}
	fmt.Printf("closed by the other side after %v (%d bytes, %d pings received, %v)\n", time.Since(start).Round(100*time.Millisecond), n, pings, err)
}

func must(err error) {
	if err != nil {
		die("%v", err)
	}
}

func load() (tls.Certificate, state) {
	id, err := tls.LoadX509KeyPair(filepath.Join(*dir, "cert.pem"), filepath.Join(*dir, "key.pem"))
	if err != nil {
		die("this phone is not paired: %v", err)
	}
	var st state
	raw, err := os.ReadFile(filepath.Join(*dir, "container.json"))
	if err != nil || json.Unmarshal(raw, &st) != nil {
		die("this phone is not paired")
	}
	return id, st
}

func open(request []byte, wait time.Duration) (*testclient.Session, int) {
	id, st := load()
	endpoint := pick(st)
	s, err := dialer(id, st.Pin).Open(endpoint)
	if err != nil {
		var hs *testclient.HandshakeError
		if errors.As(err, &hs) {
			die("through %s: %v", endpoint, err)
		}
		die("through %s: refused or unreachable: %v", endpoint, err)
	}
	status, err := s.Request(request, wait)
	if err != nil {
		die("through %s: the container closed the connection without an answer (%v)", endpoint, err)
	}
	fmt.Fprintf(os.Stderr, "through %s: status %d\n", endpoint, status)
	return s, status
}

func get(address string, idle time.Duration) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Port() == "" {
		die("give an address like http://192.168.0.10:8989/")
	}
	port, _ := strconv.Atoi(u.Port())
	s, status := open(proto.EncodeConnect(u.Hostname(), uint16(port)), 20*time.Second)
	if status != proto.StatusOK {
		die("the container refused the destination (status %d)", status)
	}
	defer s.Close()
	// the reader runs from the start: reading is also what answers the container's pings
	type result struct {
		body []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		body, err := io.ReadAll(s)
		done <- result{body, err}
	}()
	if idle > 0 {
		fmt.Fprintf(os.Stderr, "tunnel open; sending nothing for %v\n", idle)
		select {
		case r := <-done:
			die("the tunnel ended during the quiet time after %d bytes: %v", len(r.body), r.err)
		case <-time.After(idle):
		}
		if c, ok := s.Transport.(*testclient.WSConn); ok {
			fmt.Fprintf(os.Stderr, "still open; the container sent %d pings meanwhile\n", c.PingCount())
		} else {
			fmt.Fprintln(os.Stderr, "still open")
		}
	}
	if _, err := fmt.Fprintf(s, "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", u.RequestURI(), u.Host); err != nil {
		die("the tunnel is gone: %v", err)
	}
	var body []byte
	select {
	case r := <-done:
		body = r.body
	case <-time.After(30 * time.Second):
		die("no answer from the destination")
	}
	head, rest, _ := strings.Cut(string(body), "\r\n\r\n")
	fmt.Printf("%s\n%d bytes of body: %s\n", strings.SplitN(head, "\r\n", 2)[0], len(rest), strings.TrimSpace(rest))
}

// search asks the container to search the network and prints each event as it comes, with the time since the start.
func search(args []string) {
	fs := flag.NewFlagSet("search", flag.ExitOnError)
	alive := fs.String("alive", "80,443,22,445,8080", "ports that tell whether a machine is there")
	ports := fs.String("ports", "80,443,3000,8080,8096,8443,8989,9000", "ports to look for apps on")
	stop := fs.Duration("stop-after", 0, "close the connection after this time (cancels the search)")
	_ = fs.Parse(args)
	list := func(text string) []uint16 {
		var out []uint16
		for _, part := range strings.Split(text, ",") {
			if part = strings.TrimSpace(part); part == "" {
				continue
			}
			n, err := strconv.Atoi(part)
			if err != nil || n < 1 || n > 65535 {
				die("not a port: %q", part)
			}
			out = append(out, uint16(n))
		}
		return out
	}
	began := time.Now()
	s, status := open(proto.EncodeSearch(list(*alive), list(*ports)), 10*time.Second)
	if status == proto.StatusBusy {
		var b [2]byte
		_, _ = io.ReadFull(s, b[:])
		fmt.Printf("busy: ask again in %d s\n", int(b[0])<<8|int(b[1]))
		return
	}
	if status != proto.StatusOK {
		die("status %d", status)
	}
	if *stop > 0 {
		time.AfterFunc(*stop, func() {
			fmt.Printf("%6.2fs closing the connection\n", time.Since(began).Seconds())
			s.Close()
		})
	}
	_ = s.SetDeadline(time.Now().Add(5 * time.Minute))
	for {
		kind, body, err := proto.ReadEvent(s)
		if err != nil {
			fmt.Printf("%6.2fs connection ended (%v)\n", time.Since(began).Seconds(), err)
			return
		}
		fmt.Printf("%6.2fs %s %s\n", time.Since(began).Seconds(), map[byte]string{1: "start", 2: "progress", 3: "found", 4: "end"}[kind], body)
	}
}
