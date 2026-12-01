package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/proto"
	"github.com/Namho-Kang/browsarr/server/internal/store"
)

// The search of the home network (0.1.6): a paired phone asks, the container tries the ports the phone names on
// the addresses that phone may reach and reports which ones are open. It is a plain TCP connect scan: from a Docker
// bridge network nothing else (ARP, mDNS, broadcasts) gets out. The container opens a connection and closes it at
// once; it sends nothing, reads nothing and fetches no page. Which app answers is found out by the phone, through
// ordinary CONNECT tunnels, under the same policy.
//
// A search adds no reach: every address and port it tries passes the same check as a CONNECT from that phone, and
// the container's scope as well. A paired phone could find the same by opening CONNECT tunnels one by one; the
// search only makes that fast, so it is bounded so that it cannot load the home network or the container.
const (
	// The addresses one search may look at: as many as the phone's own search looks at on its Wi-Fi (a /22).
	searchMaxHosts = 1024
	// A scope wider than searchMaxHosts is not searched as a whole: only the /24 around each private address of the
	// container in BROWSARR_ENDPOINTS (the machine it runs on) inside it.
	searchWideBits = 24
	// The whole search, from the first probe to the last.
	searchBudgetDefault = 120 * time.Second
	// A machine is there when one of the phone's "alive" ports answers or refuses within this time. Inside a home a
	// connection is answered in a few milliseconds; a machine that is not there (or drops everything) stays silent.
	searchAliveTimeout = 400 * time.Millisecond
	// One port of a machine that is there.
	searchPortTimeout = 700 * time.Millisecond
	// Connection attempts at once in one search, and machines looked at at once.
	searchParallel    = 128
	searchHostWorkers = 64
	// Open ports reported at most; the search ends there.
	searchMaxFound = 512
	// After a search of a phone ends, the next one of that phone waits this long.
	searchCoolDown = 10 * time.Second
	// Searches at once in the container (each for another phone).
	searchMaxRunning = 2
	// Progress is sent at most this often.
	searchProgressEvery = 250 * time.Millisecond
	// A phone that stops reading ends its search.
	searchWriteTimeout = 10 * time.Second
	// The networks named in the start event (the rest is counted in "more").
	searchListMax = 16
)

// searchBudget is the time of the whole search; tests shorten it.
var searchBudget = searchBudgetDefault

type probeResult int

const (
	probeSilent probeResult = iota
	probeRefused
	probeOpen
)

// probeTCP opens a TCP connection and closes it at once.
func probeTCP(ctx context.Context, dest netip.AddrPort, timeout time.Duration) probeResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", dest.String())
	if err == nil {
		_ = c.Close()
		return probeOpen
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return probeRefused
	}
	return probeSilent
}

// searchGate lets one search run per phone, a few in the whole container, and none for a phone right after its last.
type searchGate struct {
	mu      sync.Mutex
	running map[string]time.Time // fingerprint -> when its search started
	ended   map[string]time.Time // fingerprint -> when its last search ended
}

func newSearchGate() *searchGate {
	return &searchGate{running: map[string]time.Time{}, ended: map[string]time.Time{}}
}

// begin reports whether fp may search now, and otherwise how long it should wait.
func (g *searchGate) begin(fp string, now time.Time) (time.Duration, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, t := range g.ended {
		if now.Sub(t) >= searchCoolDown {
			delete(g.ended, k)
		}
	}
	if started, ok := g.running[fp]; ok {
		return searchBudget - now.Sub(started) + searchCoolDown, false
	}
	if t, ok := g.ended[fp]; ok {
		return searchCoolDown - now.Sub(t), false
	}
	if len(g.running) >= searchMaxRunning {
		return searchCoolDown, false
	}
	g.running[fp] = now
	return 0, true
}

func (g *searchGate) end(fp string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.running, fp)
	g.ended[fp] = now
}

type searchHost struct {
	addr  netip.Addr
	alive []uint16
	ports []uint16
}

// searchPlan is what one search will look at. The exported fields are the start event.
type searchPlan struct {
	Networks []string `json:"networks"`
	Hosts    int      `json:"hosts"`
	Ports    int      `json:"ports"`
	// rules of the scope too wide to search, with no address of the container's own inside them
	Wide []string `json:"wide,omitempty"`
	// networks left out because the search had reached searchMaxHosts addresses
	Skipped []string `json:"skipped,omitempty"`
	// how many entries were left out of the lists above to keep the event small
	More int `json:"more,omitempty"`

	hosts []searchHost
}

// planSearch decides which addresses and ports a search tries: those of the phone's scope (its own, or the
// container's when it has none) that pass the policy for this phone and for the container's scope, never more than
// searchMaxHosts addresses, only the ports the phone asked for.
func (s *Server) planSearch(dev store.Device, req proto.Request) searchPlan {
	pol := s.policy
	if pol.Local != nil {
		// read once for the whole plan: the same answer for every address
		locals := pol.Local()
		pol.Local = func() []netip.Prefix { return locals }
	}
	device := s.rulesOf(dev)
	allowed := func(a netip.Addr, port uint16) bool {
		return pol.Allows(device, a, port) && pol.Allows(s.cfg.Scope, a, port)
	}
	plan := searchPlan{Ports: len(req.Ports), Networks: []string{}}

	type target struct {
		prefix netip.Prefix
		port   uint16 // 0 = the ports asked for
		label  string
		// a /24 taken out of a wider rule: its first and last address are left out as well (the network and broadcast
		// addresses of a home network of that size)
		portion bool
	}
	var targets []target
	have := map[netip.Prefix]bool{}
	for _, r := range device {
		if r.Port != 0 {
			targets = append(targets, target{r.Prefix, r.Port, r.String(), false})
			continue
		}
		if r.Prefix.Addr().BitLen()-r.Prefix.Bits() <= 10 { // at most 1024 addresses
			if !have[r.Prefix] {
				have[r.Prefix] = true
				targets = append(targets, target{r.Prefix, 0, r.String(), false})
			}
			continue
		}
		inside := false
		for _, e := range pol.Endpoints {
			a := e.Addr().Unmap()
			if !a.Is4() || !a.IsPrivate() || !r.Prefix.Contains(a) {
				continue
			}
			inside = true
			p, _ := a.Prefix(searchWideBits)
			if !have[p] {
				have[p] = true
				targets = append(targets, target{p, 0, p.String(), true})
			}
		}
		if !inside {
			plan.Wide = append(plan.Wide, r.String())
		}
	}

	index := map[netip.Addr]int{}
	for _, t := range targets {
		if len(plan.hosts) >= searchMaxHosts {
			plan.Skipped = append(plan.Skipped, t.label)
			continue
		}
		plan.Networks = append(plan.Networks, t.label)
		for a := t.prefix.Masked().Addr(); a.IsValid() && t.prefix.Contains(a); a = a.Next() {
			if t.portion && (a == t.prefix.Masked().Addr() || !t.prefix.Contains(a.Next())) {
				continue
			}
			var ports, alive []uint16
			for _, p := range req.Ports {
				if (t.port == 0 || p == t.port) && allowed(a, p) {
					ports = append(ports, p)
				}
			}
			if len(ports) == 0 {
				continue
			}
			for _, p := range req.Alive {
				if allowed(a, p) {
					alive = append(alive, p)
				}
			}
			if i, ok := index[a]; ok {
				h := &plan.hosts[i]
				for _, p := range ports {
					if !slices.Contains(h.ports, p) {
						h.ports = append(h.ports, p)
					}
				}
				continue
			}
			if len(plan.hosts) >= searchMaxHosts {
				plan.Skipped = append(plan.Skipped, t.label) // looked at in part
				break
			}
			index[a] = len(plan.hosts)
			plan.hosts = append(plan.hosts, searchHost{addr: a, alive: alive, ports: ports})
		}
	}
	plan.Hosts = len(plan.hosts)
	return plan
}

// startEvent is the start event of a plan, small enough for one event: lists are cut, and "more" says by how much.
func (p searchPlan) startEvent() []byte {
	out := p
	cut := func(list []string, max int) []string {
		if len(list) > max {
			out.More += len(list) - max
			return list[:max]
		}
		return list
	}
	out.Networks = cut(out.Networks, searchListMax)
	out.Wide = cut(out.Wide, 4)
	out.Skipped = cut(out.Skipped, 4)
	for {
		body, _ := json.Marshal(out)
		if len(body) <= proto.MaxEventLen {
			return body
		}
		// only with very long entries (IPv6): drop from the end
		switch {
		case len(out.Skipped) > 0:
			out.Skipped = out.Skipped[:len(out.Skipped)-1]
		case len(out.Wide) > 0:
			out.Wide = out.Wide[:len(out.Wide)-1]
		default:
			out.Networks = out.Networks[:len(out.Networks)-1]
		}
		out.More++
	}
}

// search answers SEARCH: busy, or OK followed by the events of the search until it ends.
func (s *Server) search(ctx context.Context, conn *tls.Conn, raw net.Conn, fp string, dev store.Device, req proto.Request, from session) {
	remote := from.remote
	wait, ok := s.searches.begin(fp, s.now())
	if !ok {
		secs := int((wait + time.Second - 1) / time.Second)
		secs = max(1, min(secs, 65535))
		out := []byte{proto.StatusBusy, 0, 0}
		binary.BigEndian.PutUint16(out[1:], uint16(secs))
		_, _ = conn.Write(out)
		s.audit.Write(store.Entry{Event: "search_busy", Device: dev.Name, Remote: remote.String(), Via: from.via, Note: fmt.Sprintf("wait %ds", secs)})
		return
	}
	defer func() { s.searches.end(fp, s.now()) }()
	// counted with the phone's tunnels, so that a revocation or a change of scope ends the search at once
	if !s.track(fp, raw) {
		_, _ = conn.Write([]byte{proto.StatusDenied})
		s.audit.Write(store.Entry{Event: "deny", Device: dev.Name, Note: "search: too many open connections", Via: from.via})
		return
	}
	defer s.untrack(fp, raw)

	plan := s.planSearch(dev, req)
	note := fmt.Sprintf("networks=%s hosts=%d ports=%d", strings.Join(plan.Networks, ","), plan.Hosts, plan.Ports)
	if len(plan.Wide) > 0 {
		note += " too_wide=" + strings.Join(plan.Wide, ",")
	}
	if len(plan.Skipped) > 0 {
		note += " skipped=" + strings.Join(plan.Skipped, ",")
	}
	s.audit.Write(store.Entry{Event: "search", Device: dev.Name, Remote: remote.String(), Via: from.via, Note: note})

	// the request's time limit ends here; from now on each write has its own
	_ = raw.SetDeadline(time.Time{})
	_ = raw.SetWriteDeadline(time.Now().Add(searchWriteTimeout))
	if _, err := conn.Write([]byte{proto.StatusOK}); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, searchBudget)
	defer cancel()
	// whatever the phone sends next, or its closing the connection, ends the search
	var left atomic.Bool
	go func() {
		var b [1]byte
		_, _ = conn.Read(b[:])
		left.Store(true)
		cancel()
	}()
	var wmu sync.Mutex
	broken := false
	emit := func(kind byte, body []byte) {
		ev, err := proto.EncodeEvent(kind, body)
		if err != nil {
			return
		}
		wmu.Lock()
		defer wmu.Unlock()
		if broken {
			return
		}
		_ = raw.SetWriteDeadline(time.Now().Add(searchWriteTimeout))
		if _, err := conn.Write(ev); err != nil {
			broken = true
			cancel()
		}
	}
	started := time.Now()
	emit(proto.EventStart, plan.startEvent())
	found, probes, limit := s.runSearch(ctx, plan, emit)

	reason := "done"
	switch {
	case limit:
		reason = "limit"
	case left.Load():
		reason = "cancelled"
	case !s.stillActive(fp):
		reason = "revoked"
	case ctx.Err() == context.DeadlineExceeded:
		reason = "time"
	case broken:
		reason = "lost"
	}
	if reason != "cancelled" && reason != "revoked" {
		body, _ := json.Marshal(map[string]any{"reason": reason, "found": found})
		emit(proto.EventEnd, body)
	}
	s.audit.Write(store.Entry{Event: "search_end", Device: dev.Name, Via: from.via,
		Note: fmt.Sprintf("reason=%s found=%d probes=%d seconds=%d", reason, found, probes, int(time.Since(started).Seconds()))})
}

func (s *Server) stillActive(fp string) bool {
	_, ok := s.devices.Active(fp)
	return ok
}

// runSearch tries the plan's addresses and reports each open port. It returns the open ports found, the
// connection attempts made, and whether it stopped at searchMaxFound.
func (s *Server) runSearch(ctx context.Context, plan searchPlan, emit func(byte, []byte)) (int, int64, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	slots := make(chan struct{}, searchParallel)
	var found, done, probes atomic.Int64
	var limit atomic.Bool
	try := func(addr netip.Addr, port uint16, timeout time.Duration) probeResult {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return probeSilent
		}
		defer func() { <-slots }()
		if ctx.Err() != nil {
			return probeSilent
		}
		probes.Add(1)
		return s.probe(ctx, netip.AddrPortFrom(addr, port), timeout)
	}
	report := func(addr netip.Addr, port uint16) {
		if ctx.Err() != nil {
			return
		}
		n := found.Add(1)
		if n > searchMaxFound {
			limit.Store(true)
			cancel()
			return
		}
		body, _ := json.Marshal(map[string]any{"host": addr.String(), "port": port})
		emit(proto.EventFound, body)
	}
	look := func(h searchHost) {
		open := map[uint16]bool{}
		alive := len(h.alive) == 0 // nothing to ask whether it is there: try its ports
		for _, p := range h.alive {
			r := try(h.addr, p, searchAliveTimeout)
			if r == probeOpen {
				open[p] = true
			}
			if r != probeSilent {
				alive = true
				break
			}
		}
		if !alive || ctx.Err() != nil {
			return
		}
		var rest []uint16
		for _, p := range h.ports {
			if !open[p] {
				rest = append(rest, p)
			}
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, p := range rest {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if try(h.addr, p, searchPortTimeout) == probeOpen {
					mu.Lock()
					open[p] = true
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		for _, p := range h.ports {
			if open[p] {
				report(h.addr, p)
			}
		}
	}

	hosts := make(chan searchHost)
	var workers sync.WaitGroup
	for range min(searchHostWorkers, max(1, len(plan.hosts))) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for h := range hosts {
				if ctx.Err() == nil {
					look(h)
				}
				done.Add(1)
			}
		}()
	}
	finished := make(chan struct{})
	go func() {
		tick := time.NewTicker(searchProgressEvery)
		defer tick.Stop()
		last := int64(-1)
		for {
			select {
			case <-finished:
				return
			case <-tick.C:
				if n := done.Load(); n != last {
					last = n
					body, _ := json.Marshal(map[string]any{"done": n, "total": len(plan.hosts)})
					emit(proto.EventProgress, body)
				}
			}
		}
	}()
feed:
	for _, h := range plan.hosts {
		select {
		case hosts <- h:
		case <-ctx.Done():
			break feed
		}
	}
	close(hosts)
	workers.Wait()
	close(finished)
	if ctx.Err() == nil {
		body, _ := json.Marshal(map[string]any{"done": len(plan.hosts), "total": len(plan.hosts)})
		emit(proto.EventProgress, body)
	}
	return int(min(found.Load(), searchMaxFound)), probes.Load(), limit.Load()
}
