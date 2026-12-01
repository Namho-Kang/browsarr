package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/policy"
	"github.com/Namho-Kang/browsarr/server/internal/proto"
)

// fakeNet stands in for the home network: open ports, machines that refuse, and silence everywhere else. It
// remembers every address and port the search tried.
type fakeNet struct {
	mu      sync.Mutex
	open    map[netip.AddrPort]bool
	there   map[netip.Addr]bool // machines that answer (open or refused)
	tried   []netip.AddrPort
	hold    chan struct{} // when set, every attempt waits for it (or for the search to end)
	holding chan struct{} // closed at the first attempt that waits
	once    sync.Once
	ended   int // attempts that ended because the search ended
	allOpen bool
}

// startSearch runs a Server whose search goes to a fake network. The container's own interfaces are those of a
// container on a Docker bridge network, not those of the machine the test runs on.
func startSearch(t *testing.T) (*harness, *fakeNet) {
	h := start(t)
	fake := newFakeNet()
	h.srv.probe = fake.probe
	h.srv.policy.Local = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("172.17.0.2/16")} }
	return h, fake
}

func newFakeNet() *fakeNet {
	return &fakeNet{open: map[netip.AddrPort]bool{}, there: map[netip.Addr]bool{}, holding: make(chan struct{})}
}

func (f *fakeNet) probe(ctx context.Context, dest netip.AddrPort, timeout time.Duration) probeResult {
	f.mu.Lock()
	f.tried = append(f.tried, dest)
	hold := f.hold
	f.mu.Unlock()
	if hold != nil {
		f.once.Do(func() { close(f.holding) })
		select {
		case <-hold:
		case <-ctx.Done():
			f.mu.Lock()
			f.ended++
			f.mu.Unlock()
			return probeSilent
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.allOpen || f.open[dest]:
		return probeOpen
	case f.there[dest.Addr()]:
		return probeRefused
	}
	return probeSilent
}

func (f *fakeNet) triedList() []netip.AddrPort {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tried)
}

type searchEvent struct {
	kind byte
	body map[string]any
}

type searchStart struct {
	Networks []string `json:"networks"`
	Hosts    int      `json:"hosts"`
	Ports    int      `json:"ports"`
	Wide     []string `json:"wide"`
	Skipped  []string `json:"skipped"`
}

var (
	alivePorts  = []uint16{80, 443, 22, 445, 8080}
	searchPorts = []uint16{80, 443, 2375, 3000, 8080, 8443, 8989, 9000}
)

// searchOnce sends SEARCH and reads the answer to its end. busy is the wait a busy answer gave, in seconds.
func (h *harness) searchOnce(id *tls.Certificate, alive, ports []uint16) (status int, busy int, start searchStart, events []searchEvent) {
	h.t.Helper()
	conn, status := h.talk(clientConfig(id), proto.EncodeSearch(alive, ports))
	if conn == nil {
		return status, 0, start, nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if status == proto.StatusBusy {
		var b [2]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			h.t.Fatalf("busy without its wait: %v", err)
		}
		return status, int(binary.BigEndian.Uint16(b[:])), start, nil
	}
	if status != proto.StatusOK {
		return status, 0, start, nil
	}
	for {
		kind, body, err := proto.ReadEvent(conn)
		if err != nil {
			return status, 0, start, events
		}
		if kind == proto.EventStart {
			if err := json.Unmarshal(body, &start); err != nil {
				h.t.Fatal(err)
			}
		}
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			h.t.Fatalf("event %d is not JSON: %q", kind, body)
		}
		events = append(events, searchEvent{kind, m})
	}
}

func foundOf(events []searchEvent) []string {
	var out []string
	for _, e := range events {
		if e.kind == proto.EventFound {
			out = append(out, net.JoinHostPort(e.body["host"].(string), itoaF(e.body["port"])))
		}
	}
	slices.Sort(out)
	return out
}

func itoaF(v any) string { return itoa(uint16(v.(float64))) }

func endOf(events []searchEvent) map[string]any {
	if len(events) == 0 || events[len(events)-1].kind != proto.EventEnd {
		return nil
	}
	return events[len(events)-1].body
}

func TestSearchReportsTheOpenPortsAndNothingElse(t *testing.T) {
	h, fake := startSearch(t)
	fake.open[netip.MustParseAddrPort("192.168.0.10:8989")] = true
	fake.open[netip.MustParseAddrPort("192.168.0.10:80")] = true
	fake.there[netip.MustParseAddr("192.168.0.20")] = true // a machine with nothing open
	id := h.enroll("phone")
	status, _, st, events := h.searchOnce(&id, alivePorts, searchPorts)
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	if !slices.Equal(st.Networks, []string{"192.168.0.0/24"}) || st.Hosts != 254 || st.Ports != len(searchPorts) {
		t.Fatalf("start: %+v", st)
	}
	if got := foundOf(events); !slices.Equal(got, []string{"192.168.0.10:80", "192.168.0.10:8989"}) {
		t.Fatalf("found: %v", got)
	}
	end := endOf(events)
	if end == nil || end["reason"] != "done" || end["found"] != float64(2) {
		t.Fatalf("end: %v", end)
	}
	progress := false
	for _, e := range events {
		if e.kind == proto.EventProgress && e.body["done"] == float64(254) && e.body["total"] == float64(254) {
			progress = true
		}
	}
	if !progress {
		t.Fatal("no progress that reached the end")
	}
	// a machine that is not there is only asked on its alive ports; one that is there on every port asked for
	for _, d := range fake.triedList() {
		if d.Addr() != netip.MustParseAddr("192.168.0.10") && d.Addr() != netip.MustParseAddr("192.168.0.20") && !slices.Contains(alivePorts, d.Port()) {
			t.Fatalf("an absent machine was tried on %v", d)
		}
	}
}

func TestAnUnknownKeyCannotSearch(t *testing.T) {
	h, fake := startSearch(t)
	stranger := newIdentity(t)
	if conn, status := h.talk(clientConfig(&stranger), proto.EncodeSearch(alivePorts, searchPorts)); conn != nil || status != -1 {
		t.Fatalf("an unknown key got an answer: %d", status)
	}
	// while a pairing offer is open, an unknown key gets through the handshake, but only to enrol
	if _, _, _, err := h.srv.OpenPairing("next", nil); err != nil {
		t.Fatal(err)
	}
	if conn, status := h.talk(clientConfig(&stranger), proto.EncodeSearch(alivePorts, searchPorts)); status != -1 {
		t.Fatalf("an unknown key with an offer open got status %d", status)
	} else if conn != nil {
		conn.Close()
	}
	if len(fake.triedList()) != 0 {
		t.Fatal("something was tried for an unknown key")
	}
}

// Every address and port the search tries is one a CONNECT of the same phone would be allowed to: the container's
// own network, its published address, loopback and the rest stay untouched however wide the scope is.
func TestASearchTouchesNothingAConnectRefuses(t *testing.T) {
	h, fake := startSearch(t)
	id := h.enroll("phone")
	wide, _ := policy.ParseScope("172.16.0.0/12,192.168.0.0/24,192.168.0.5:8443")
	h.srv.cfg.Scope = wide
	if _, err := h.srv.SetScope("phone", []string{"172.16.0.0/12", "192.168.0.0/24", "172.17.0.0/16"}); err != nil {
		t.Fatal(err)
	}
	h.srv.policy.Local = func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("172.17.0.2/16")} }
	h.srv.policy.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.168.0.5:8443")}
	fake.there[netip.MustParseAddr("192.168.0.5")] = true
	fake.open[netip.MustParseAddrPort("192.168.0.5:8989")] = true
	status, _, st, events := h.searchOnce(&id, alivePorts, append(slices.Clone(searchPorts), 22))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	// 172.16.0.0/12 is too wide and the container has no address in it; 172.17.0.0/16 is too wide as well (and is
	// the container's own network, which the container's scope does not name)
	if !slices.Equal(st.Networks, []string{"192.168.0.0/24"}) || !slices.Equal(st.Wide, []string{"172.16.0.0/12", "172.17.0.0/16"}) {
		t.Fatalf("start: %+v", st)
	}
	tried := fake.triedList()
	if len(tried) == 0 {
		t.Fatal("nothing was tried")
	}
	rules := h.srv.rulesOf(h.srv.Devices()[0])
	for _, d := range tried {
		if _, err := h.srv.policy.Decide(context.Background(), rules, d.Addr().String(), d.Port()); err != nil {
			t.Fatalf("the search tried %v, which a CONNECT may not reach", d)
		}
		if d == netip.MustParseAddrPort("192.168.0.5:8443") || d.Addr() == netip.MustParseAddr("192.168.0.0") || d.Addr() == netip.MustParseAddr("192.168.0.255") {
			t.Fatalf("the search tried %v", d)
		}
	}
	if got := foundOf(events); !slices.Equal(got, []string{"192.168.0.5:8989"}) {
		t.Fatalf("found %v", got)
	}
}

// A phone that the owner limited to single addresses learns about those and nothing else.
func TestAPhoneWithANarrowScopeSearchesOnlyItsOwnAddresses(t *testing.T) {
	h, fake := startSearch(t)
	fake.allOpen = true
	id := h.enroll("phone")
	if _, err := h.srv.SetScope("phone", []string{"192.168.0.10:8989", "192.168.0.11:22"}); err != nil {
		t.Fatal(err)
	}
	status, _, st, events := h.searchOnce(&id, alivePorts, []uint16{80, 8989})
	if status != proto.StatusOK || st.Hosts != 1 || !slices.Equal(st.Networks, []string{"192.168.0.10:8989", "192.168.0.11:22"}) {
		t.Fatalf("status %d start %+v", status, st)
	}
	if tried := fake.triedList(); !slices.Equal(tried, []netip.AddrPort{netip.MustParseAddrPort("192.168.0.10:8989")}) {
		t.Fatalf("tried %v", tried)
	}
	if got := foundOf(events); !slices.Equal(got, []string{"192.168.0.10:8989"}) {
		t.Fatalf("found %v", got)
	}
	// a scope of the phone outside the container's own: nothing at all
	if _, err := h.srv.SetScope("phone", []string{"10.0.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	h.pastCoolDown()
	fake.tried = nil
	status, _, st, _ = h.searchOnce(&id, alivePorts, []uint16{80, 8989})
	if status != proto.StatusOK || st.Hosts != 0 || len(fake.triedList()) != 0 {
		t.Fatalf("status %d start %+v tried %v", status, st, fake.triedList())
	}
}

func ptr[T any](v T) *T { return &v }

// pastCoolDown waits for the last search to be over and forgets when it ended.
func (h *harness) pastCoolDown() {
	g := h.srv.searches
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		g.mu.Lock()
		idle := len(g.running) == 0
		if idle {
			clear(g.ended)
		}
		g.mu.Unlock()
		if idle {
			return
		}
	}
	h.t.Fatal("a search did not end")
}

// A wide scope such as 10.0.0.0/8 is not searched as a whole: only the /24 of the container's own address in it.
func TestAWideScopeIsSearchedOnlyAroundTheContainersOwnAddress(t *testing.T) {
	h, fake := startSearch(t)
	id := h.enroll("phone")
	h.srv.cfg.Scope, _ = policy.ParseScope("10.0.0.0/8")
	h.srv.policy.Endpoints = nil
	status, _, st, _ := h.searchOnce(&id, alivePorts, searchPorts)
	if status != proto.StatusOK || st.Hosts != 0 || !slices.Equal(st.Wide, []string{"10.0.0.0/8"}) || len(fake.triedList()) != 0 {
		t.Fatalf("without an address of its own: status %d start %+v", status, st)
	}
	h.srv.policy.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("10.1.2.3:8443")}
	h.pastCoolDown()
	status, _, st, _ = h.searchOnce(&id, alivePorts, searchPorts)
	if status != proto.StatusOK || st.Hosts != 254 || !slices.Equal(st.Networks, []string{"10.1.2.0/24"}) || len(st.Wide) != 0 {
		t.Fatalf("with 10.1.2.3: status %d start %+v", status, st)
	}
	for _, d := range fake.triedList() {
		if !netip.MustParsePrefix("10.1.2.0/24").Contains(d.Addr()) || d == netip.MustParseAddrPort("10.1.2.3:8443") {
			t.Fatalf("tried %v", d)
		}
	}
}

func TestASearchLooksAtNoMoreThan1024Addresses(t *testing.T) {
	h, fake := startSearch(t)
	id := h.enroll("phone")
	h.srv.cfg.Scope, _ = policy.ParseScope("192.168.0.0/16")
	if _, err := h.srv.SetScope("phone", []string{"192.168.0.0/22", "192.168.4.0/22", "192.168.8.0/24"}); err != nil {
		t.Fatal(err)
	}
	status, _, st, _ := h.searchOnce(&id, alivePorts, searchPorts)
	if status != proto.StatusOK || st.Hosts != searchMaxHosts || !slices.Equal(st.Skipped, []string{"192.168.4.0/22", "192.168.8.0/24"}) {
		t.Fatalf("status %d start %+v", status, st)
	}
	addrs := map[netip.Addr]bool{}
	for _, d := range fake.triedList() {
		addrs[d.Addr()] = true
		if !slices.Contains(alivePorts, d.Port()) {
			t.Fatalf("an absent machine was tried on %v", d)
		}
	}
	if len(addrs) > searchMaxHosts {
		t.Fatalf("%d addresses tried", len(addrs))
	}
}

func TestTheSearchRequestIsBounded(t *testing.T) {
	many := make([]uint16, proto.MaxSearchPorts+1)
	for i := range many {
		many[i] = uint16(i + 1)
	}
	for name, raw := range map[string][]byte{
		"too many ports":       proto.EncodeSearch(alivePorts, many),
		"too many alive ports": proto.EncodeSearch(many[:proto.MaxAlivePorts+1], searchPorts),
		"no ports":             proto.EncodeSearch(alivePorts, nil),
		"port zero":            proto.EncodeSearch(alivePorts, []uint16{80, 0}),
		"a port twice":         proto.EncodeSearch(alivePorts, []uint16{80, 80}),
	} {
		if _, err := proto.ReadRequest(strings.NewReader(string(raw))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if r, err := proto.ReadRequest(strings.NewReader(string(proto.EncodeSearch(nil, many[:proto.MaxSearchPorts])))); err != nil || len(r.Ports) != proto.MaxSearchPorts {
		t.Fatalf("128 ports: %v", err)
	}
	// and the server closes a malformed one without an answer
	h := start(t)
	id := h.enroll("phone")
	if conn, status := h.talk(clientConfig(&id), proto.EncodeSearch(alivePorts, many)); status != -1 {
		t.Fatalf("status %d", status)
	} else if conn != nil {
		conn.Close()
	}
}

func TestTheSearchStopsAt512OpenPorts(t *testing.T) {
	h, fake := startSearch(t)
	fake.allOpen = true
	id := h.enroll("phone")
	h.srv.cfg.Scope, _ = policy.ParseScope("192.168.0.0/22")
	if _, err := h.srv.SetScope("phone", []string{"192.168.0.0/22"}); err != nil {
		t.Fatal(err)
	}
	_, _, _, events := h.searchOnce(&id, nil, []uint16{80})
	end := endOf(events)
	if end == nil || end["reason"] != "limit" || end["found"] != float64(searchMaxFound) || len(foundOf(events)) != searchMaxFound {
		t.Fatalf("end %v, %d found", end, len(foundOf(events)))
	}
}

func TestOneSearchAtATimeAndACoolDown(t *testing.T) {
	h, fake := startSearch(t)
	fake.hold = make(chan struct{})
	now := time.Now()
	var mu sync.Mutex
	h.srv.clock.Store(ptr(func() time.Time { mu.Lock(); defer mu.Unlock(); return now }))
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	a, b, c := h.enroll("a"), h.enroll("b"), h.enroll("c")

	first := make(chan []searchEvent)
	go func() { _, _, _, ev := h.searchOnce(&a, alivePorts, searchPorts); first <- ev }()
	<-fake.holding
	if status, wait, _, _ := h.searchOnce(&a, alivePorts, searchPorts); status != proto.StatusBusy || wait < 1 {
		t.Fatalf("a second search of the same phone: status %d wait %d", status, wait)
	}
	second := make(chan []searchEvent)
	go func() { _, _, _, ev := h.searchOnce(&b, alivePorts, searchPorts); second <- ev }()
	// two at once in the container: the third phone waits
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.srv.searches.mu.Lock()
		n := len(h.srv.searches.running)
		h.srv.searches.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second search did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status, _, _, _ := h.searchOnce(&c, alivePorts, searchPorts); status != proto.StatusBusy {
		t.Fatalf("a third search at once: status %d", status)
	}
	close(fake.hold)
	<-first
	<-second
	if status, wait, _, _ := h.searchOnce(&a, alivePorts, searchPorts); status != proto.StatusBusy || wait != int(searchCoolDown/time.Second) {
		t.Fatalf("right after its search: status %d wait %d", status, wait)
	}
	advance(searchCoolDown)
	if status, _, _, ev := h.searchOnce(&a, alivePorts, searchPorts); status != proto.StatusOK || endOf(ev) == nil {
		t.Fatalf("after the cool-down: status %d", status)
	}
	log := strings.Join(h.srv.AuditTail(50), "\n")
	if !strings.Contains(log, `"event":"search_busy","device":"a"`) || !strings.Contains(log, `"event":"search_busy","device":"c"`) {
		t.Fatalf("audit: %s", log)
	}
}

func TestClosingTheConnectionEndsTheSearch(t *testing.T) {
	h, fake := startSearch(t)
	fake.hold = make(chan struct{})
	defer close(fake.hold)
	id := h.enroll("phone")
	conn, status := h.talk(clientConfig(&id), proto.EncodeSearch(alivePorts, searchPorts))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	<-fake.holding
	conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(strings.Join(h.srv.AuditTail(10), "\n"), "reason=cancelled") {
		if time.Now().After(deadline) {
			t.Fatalf("the search did not end: %s", strings.Join(h.srv.AuditTail(10), "\n"))
		}
		time.Sleep(20 * time.Millisecond)
	}
	fake.mu.Lock()
	ended := fake.ended
	fake.mu.Unlock()
	if ended == 0 {
		t.Fatal("the waiting attempts were not stopped")
	}
	h.srv.searches.mu.Lock()
	running := len(h.srv.searches.running)
	h.srv.searches.mu.Unlock()
	if running != 0 {
		t.Fatal("the search is still counted as running")
	}
}

func TestTheSearchEndsAtItsTimeBudget(t *testing.T) {
	saved := searchBudget
	searchBudget = 400 * time.Millisecond
	defer func() { searchBudget = saved }()
	h, fake := startSearch(t)
	fake.hold = make(chan struct{}) // nothing ever answers
	defer close(fake.hold)
	id := h.enroll("phone")
	began := time.Now()
	_, _, _, events := h.searchOnce(&id, alivePorts, searchPorts)
	if end := endOf(events); end == nil || end["reason"] != "time" {
		t.Fatalf("end %v", end)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("took %v", took)
	}
}

func TestARevokedPhonesSearchEndsAtOnce(t *testing.T) {
	h, fake := startSearch(t)
	fake.hold = make(chan struct{})
	defer close(fake.hold)
	id := h.enroll("phone")
	conn, status := h.talk(clientConfig(&id), proto.EncodeSearch(alivePorts, searchPorts))
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	defer conn.Close()
	<-fake.holding
	if _, err := h.srv.Revoke("phone"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		kind, _, err := proto.ReadEvent(conn)
		if err != nil {
			break
		}
		if kind == proto.EventEnd {
			t.Fatal("a revoked phone was told how its search ended")
		}
	}
}

func TestTheAuditLogSaysWhoSearchedWhereButNotWhatWasFound(t *testing.T) {
	h, fake := startSearch(t)
	fake.open[netip.MustParseAddrPort("192.168.0.77:8989")] = true
	fake.there[netip.MustParseAddr("192.168.0.77")] = true
	id := h.enroll("phone")
	if st, _, _, ev := h.searchOnce(&id, alivePorts, searchPorts); len(foundOf(ev)) != 1 {
		t.Fatalf("not found: status %d %v %s", st, ev, strings.Join(h.srv.AuditTail(10), "\n"))
	}
	log := strings.Join(h.srv.AuditTail(10), "\n")
	if !strings.Contains(log, `"event":"search","device":"phone"`) || !strings.Contains(log, "networks=192.168.0.0/24 hosts=254 ports=8") ||
		!strings.Contains(log, `"event":"search_end","device":"phone"`) || !strings.Contains(log, "reason=done found=1") {
		t.Fatalf("audit: %s", log)
	}
	if strings.Contains(log, "192.168.0.77") {
		t.Fatalf("a result reached the audit log: %s", log)
	}
}

func TestStatusSaysTheContainerCanSearch(t *testing.T) {
	h := start(t)
	id := h.enroll("phone")
	conn, status := h.talk(clientConfig(&id), proto.EncodeStatus())
	if status != proto.StatusOK {
		t.Fatalf("status %d", status)
	}
	defer conn.Close()
	var n [2]byte
	if _, err := io.ReadFull(conn, n[:]); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil || m["search"] != float64(1) || m["version"] != Version {
		t.Fatalf("%s %v", body, err)
	}
}

// The real connection attempt: an open port, a refused one, and a silent address that is given up on in time.
func TestProbeTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	open := netip.MustParseAddrPort(ln.Addr().String())
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := netip.MustParseAddrPort(ln2.Addr().String())
	ln2.Close()
	defer ln.Close()
	if r := probeTCP(context.Background(), open, time.Second); r != probeOpen {
		t.Fatalf("open: %d", r)
	}
	if r := probeTCP(context.Background(), closed, time.Second); r != probeRefused {
		t.Fatalf("closed: %d", r)
	}
}
