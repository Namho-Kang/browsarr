// Package policy decides where a device may be connected to. The default answer is no.
package policy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Rule is one entry of a scope: every port of a network ("192.168.0.0/24") or one address and port
// ("192.168.0.10:8989").
type Rule struct {
	Prefix netip.Prefix
	Port   uint16 // 0 = every port
}

func (r Rule) String() string {
	if r.Port == 0 {
		return r.Prefix.String()
	}
	return r.Prefix.Addr().String() + ":" + strconv.Itoa(int(r.Port))
}

// ParseRule reads a scope entry. Only private address space can be put in a scope: the container is never a way
// out to the internet.
func ParseRule(s string) (Rule, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Rule{}, fmt.Errorf("scope %q: %v", s, err)
		}
		p = p.Masked()
		if !privatePrefix(p) {
			return Rule{}, fmt.Errorf("scope %q is not inside private address space", s)
		}
		return Rule{Prefix: p}, nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return Rule{}, fmt.Errorf("scope %q: want a network like 192.168.0.0/24 or an address like 192.168.0.10:8989", s)
	}
	addr := ap.Addr().Unmap()
	if ap.Port() == 0 || !addr.IsPrivate() {
		return Rule{}, fmt.Errorf("scope %q is not a private address with a port", s)
	}
	return Rule{Prefix: netip.PrefixFrom(addr, addr.BitLen()), Port: ap.Port()}, nil
}

func ParseScope(list string) ([]Rule, error) {
	var rules []Rule
	for _, part := range strings.Split(list, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		r, err := ParseRule(part)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		return nil, errors.New("the scope is empty")
	}
	return rules, nil
}

var privateSpace = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

func privatePrefix(p netip.Prefix) bool {
	for _, space := range privateSpace {
		if space.Bits() <= p.Bits() && space.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// Resolver turns a host name into addresses. The container resolves a name once per connection and connects to the
// address it checked, so an answer that changes between check and connect (DNS rebinding) cannot slip through.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Policy struct {
	Resolver Resolver
	// Local returns the networks the container's own interfaces are on (in Docker: its bridge network, whose
	// gateway is the Docker host). It is asked on every decision, so an address that changes is followed.
	Local func() []netip.Prefix
	// Endpoints are the container's own published addresses. Connecting to them would loop back into the container.
	Endpoints []netip.AddrPort
	// EndpointNames are host names of the container's own published addresses, with their ports.
	EndpointNames map[string][]uint16
}

var (
	ErrDenied     = errors.New("destination not allowed")
	ErrUnresolved = errors.New("host name did not resolve")
)

// Decide returns the one address to connect to, or ErrDenied. scope is the device's scope.
func (p Policy) Decide(ctx context.Context, scope []Rule, host string, port uint16) (netip.AddrPort, error) {
	for _, own := range p.EndpointNames[host] {
		if own == port {
			return netip.AddrPort{}, ErrDenied
		}
	}
	var addrs []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{literal}
	} else {
		if p.Resolver == nil {
			return netip.AddrPort{}, ErrUnresolved
		}
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		found, err := p.Resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(found) == 0 {
			return netip.AddrPort{}, ErrUnresolved
		}
		addrs = found
	}
	// every answer must be allowed: a name that also points somewhere forbidden is refused as a whole
	for i, addr := range addrs {
		addr = addr.Unmap().WithZone("")
		addrs[i] = addr
		if !p.allowed(scope, addr, port) {
			return netip.AddrPort{}, ErrDenied
		}
	}
	return netip.AddrPortFrom(addrs[0], port), nil
}

// Allows is the check Decide makes for an IP address: the search of the network (0.1.6) asks it for every address
// and port it would try, so a search touches nothing a CONNECT could not reach.
func (p Policy) Allows(scope []Rule, addr netip.Addr, port uint16) bool {
	return p.allowed(scope, addr.Unmap().WithZone(""), port)
}

func (p Policy) allowed(scope []Rule, addr netip.Addr, port uint16) bool {
	if port == 0 || !addr.IsValid() {
		return false
	}
	// never, whatever the scope says
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 0 || b == [4]byte{255, 255, 255, 255} {
			return false
		}
	}
	for _, e := range p.Endpoints {
		if e.Addr().Unmap() == addr && e.Port() == port {
			return false
		}
	}
	// the container is not a way out to the internet
	if !addr.IsPrivate() {
		return false
	}
	// The container's own network (in Docker: the bridge network and its gateway, which is the Docker host) is
	// only reachable through a rule written for it: a rule at least as narrow as that network. A wide scope such
	// as 172.16.0.0/12 does not open it by accident.
	minBits := 0
	if p.Local != nil {
		for _, local := range p.Local() {
			local = netip.PrefixFrom(local.Addr().Unmap(), local.Bits()).Masked()
			if local.Contains(addr) && local.Bits() > minBits {
				minBits = local.Bits()
			}
		}
		for _, own := range p.Local() {
			if own.Addr().Unmap() == addr {
				return false // the container itself is never a destination
			}
		}
	}
	for _, rule := range scope {
		if !rule.Prefix.Contains(addr) || (rule.Port != 0 && rule.Port != port) || rule.Prefix.Bits() < minBits {
			continue
		}
		// the network and broadcast addresses of an IPv4 network are not hosts
		if addr.Is4() && rule.Prefix.Bits() <= 30 && (addr == rule.Prefix.Addr() || addr == lastAddr(rule.Prefix)) {
			continue
		}
		return true
	}
	return false
}

// lastAddr is the highest address of an IPv4 prefix (its broadcast address).
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	for i := 3; i >= 0 && host > 0; i-- {
		n := host
		if n > 8 {
			n = 8
		}
		b[i] |= byte(1<<n - 1)
		host -= n
	}
	return netip.AddrFrom4(b)
}
