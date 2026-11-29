package server

import (
	"net/netip"
	"sync"
	"time"
)

// limiter slows down addresses that keep failing the handshake. Only failures count, so a paired phone is never
// held back by its own traffic, and there is no account to lock: an attacker cannot lock the owner out by name.
type limiter struct {
	mu      sync.Mutex
	entries map[netip.Prefix]*limitEntry
	now     func() time.Time
}

type limitEntry struct {
	fails        int
	windowStart  time.Time
	blockedUntil time.Time
	level        int
}

const (
	failsPerMinute = 10
	maxBlock       = time.Hour
	maxEntries     = 50000
)

func newLimiter() *limiter {
	return &limiter{entries: map[netip.Prefix]*limitEntry{}, now: time.Now}
}

// key groups an IPv6 /64 together: one subscriber owns the whole /64.
func limitKey(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32)
	}
	p, _ := addr.Prefix(64)
	return p
}

func (l *limiter) Blocked(addr netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[limitKey(addr)]
	return ok && l.now().Before(e.blockedUntil)
}

// Fail records a failed handshake and reports whether the address just became blocked.
func (l *limiter) Fail(addr netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) >= maxEntries {
		// a flood from many addresses must not grow memory without bound: forget entries that are not blocking
		for k, e := range l.entries {
			if now.After(e.blockedUntil) {
				delete(l.entries, k)
			}
		}
	}
	key := limitKey(addr)
	e, ok := l.entries[key]
	if !ok {
		if len(l.entries) >= maxEntries {
			return false
		}
		e = &limitEntry{windowStart: now}
		l.entries[key] = e
	}
	if now.Sub(e.windowStart) > time.Minute {
		e.windowStart, e.fails = now, 0
	}
	e.fails++
	if e.fails <= failsPerMinute {
		return false
	}
	block := time.Minute << e.level
	if block > maxBlock || block <= 0 {
		block = maxBlock
	} else {
		e.level++
	}
	e.blockedUntil = now.Add(block)
	e.fails = 0
	return true
}

// Sweep forgets addresses that have been quiet for a day.
func (l *limiter) Sweep() {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := l.now().Add(-24 * time.Hour)
	for k, e := range l.entries {
		if e.blockedUntil.Before(cutoff) && e.windowStart.Before(cutoff) {
			delete(l.entries, k)
		}
	}
}
