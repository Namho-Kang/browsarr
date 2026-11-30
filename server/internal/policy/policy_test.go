package policy

import (
	"context"
	"net/netip"
	"testing"
)

type fakeResolver map[string][]string

func (f fakeResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range f[host] {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

func scope(t *testing.T, s string) []Rule {
	t.Helper()
	r, err := ParseScope(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestDestinationOutsideScopeRefused(t *testing.T) {
	p := Policy{}
	lan := scope(t, "192.168.0.0/24")
	if _, err := p.Decide(context.Background(), lan, "192.168.0.10", 8989); err != nil {
		t.Fatalf("inside the scope: %v", err)
	}
	for _, host := range []string{"192.168.1.10", "10.0.0.5", "172.17.0.1"} {
		if _, err := p.Decide(context.Background(), lan, host, 80); err != ErrDenied {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestStrictRuleIsOneAddressAndPort(t *testing.T) {
	p := Policy{}
	strict := scope(t, "192.168.0.10:8989")
	if _, err := p.Decide(context.Background(), strict, "192.168.0.10", 8989); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host string
		port uint16
	}{{"192.168.0.10", 22}, {"192.168.0.11", 8989}} {
		if _, err := p.Decide(context.Background(), strict, c.host, c.port); err != ErrDenied {
			t.Errorf("%s:%d: %v", c.host, c.port, err)
		}
	}
}

func TestLoopbackLinkLocalAndOwnAddressAlwaysRefused(t *testing.T) {
	// even a scope that would contain them does not open them
	p := Policy{Local: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("172.17.0.2/16")} }}
	wide := scope(t, "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7")
	for _, host := range []string{
		"127.0.0.1", "127.8.8.8", "::1", "::ffff:127.0.0.1", "0.0.0.0", "0.1.2.3", "::",
		"169.254.169.254", "fe80::1", "224.0.0.1", "ff02::1", "255.255.255.255", "172.17.0.2",
	} {
		if _, err := p.Decide(context.Background(), wide, host, 80); err != ErrDenied {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestPublicInternetRefused(t *testing.T) {
	p := Policy{}
	wide := scope(t, "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
	for _, host := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "100.64.0.1", "172.32.0.1", "192.169.0.1"} {
		if _, err := p.Decide(context.Background(), wide, host, 443); err != ErrDenied {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestScopeMustBePrivate(t *testing.T) {
	for _, bad := range []string{"0.0.0.0/0", "8.8.8.0/24", "192.168.0.0/8", "::/0", "1.1.1.1:443", "192.168.0.10", "192.168.0.10:0", "", " , "} {
		if _, err := ParseScope(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHostnameIsResolvedOnceAndPinned(t *testing.T) {
	lan := scope(t, "192.168.0.0/24")
	p := Policy{Resolver: fakeResolver{
		"nas":      {"192.168.0.20"},
		"rebind":   {"192.168.0.20", "127.0.0.1"}, // one good answer does not excuse a forbidden one
		"outside":  {"93.184.216.34"},
		"metadata": {"169.254.169.254"},
	}}
	got, err := p.Decide(context.Background(), lan, "nas", 8080)
	if err != nil || got != netip.MustParseAddrPort("192.168.0.20:8080") {
		t.Fatalf("nas: %v %v", got, err)
	}
	for _, host := range []string{"rebind", "outside", "metadata"} {
		if _, err := p.Decide(context.Background(), lan, host, 80); err != ErrDenied {
			t.Errorf("%s: %v", host, err)
		}
	}
	if _, err := p.Decide(context.Background(), lan, "nowhere", 80); err != ErrUnresolved {
		t.Errorf("nowhere: %v", err)
	}
}

func TestTheContainersOwnNetworkNeedsARuleWrittenForIt(t *testing.T) {
	// in Docker the container sits on a bridge network whose gateway is the Docker host
	p := Policy{Local: func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("172.17.0.2/16")} }}
	wide := scope(t, "172.16.0.0/12,192.168.0.0/24")
	for _, c := range []struct {
		host string
		port uint16
	}{{"172.17.0.1", 2375}, {"172.17.0.1", 22}, {"172.17.0.9", 80}, {"172.17.0.2", 8443}} {
		if _, err := p.Decide(context.Background(), wide, c.host, c.port); err != ErrDenied {
			t.Errorf("%s:%d through a wide scope: %v", c.host, c.port, err)
		}
	}
	// other networks inside the same wide scope are unaffected
	if _, err := p.Decide(context.Background(), wide, "172.20.0.5", 80); err != nil {
		t.Errorf("172.20.0.5: %v", err)
	}
	// a rule written for the bridge network, or for one address on it, opens exactly that
	for _, text := range []string{"172.17.0.0/16", "172.17.0.1:2375"} {
		if _, err := p.Decide(context.Background(), scope(t, text), "172.17.0.1", 2375); err != nil {
			t.Errorf("explicit rule %s: %v", text, err)
		}
	}
	if _, err := p.Decide(context.Background(), scope(t, "172.17.0.0/16"), "172.17.0.2", 80); err != ErrDenied {
		t.Errorf("the container itself: %v", err)
	}
}

func TestTheContainersOwnPublishedAddressIsNeverADestination(t *testing.T) {
	p := Policy{
		Endpoints:     []netip.AddrPort{netip.MustParseAddrPort("192.168.0.5:8443")},
		EndpointNames: map[string][]uint16{"myhome.example.org": {8443}},
		Resolver:      fakeResolver{"myhome.example.org": {"192.168.0.5"}, "box.lan": {"192.168.0.5"}},
	}
	lan := scope(t, "192.168.0.0/24")
	for _, host := range []string{"192.168.0.5", "myhome.example.org", "box.lan", "::ffff:192.168.0.5"} {
		if _, err := p.Decide(context.Background(), lan, host, 8443); err != ErrDenied {
			t.Errorf("%s:8443: %v", host, err)
		}
	}
	// other services on that machine are ordinary destinations
	if _, err := p.Decide(context.Background(), lan, "192.168.0.5", 8989); err != nil {
		t.Errorf("192.168.0.5:8989: %v", err)
	}
}

func TestNetworkAndBroadcastAddressesAreNotHosts(t *testing.T) {
	p := Policy{}
	for _, host := range []string{"192.168.0.0", "192.168.0.255"} {
		if _, err := p.Decide(context.Background(), scope(t, "192.168.0.0/24"), host, 80); err != ErrDenied {
			t.Errorf("%s: %v", host, err)
		}
	}
	if _, err := p.Decide(context.Background(), scope(t, "10.0.0.0/8"), "10.255.255.255", 80); err != ErrDenied {
		t.Errorf("10.255.255.255: %v", err)
	}
	if _, err := p.Decide(context.Background(), scope(t, "10.0.0.0/8"), "10.0.0.255", 80); err != nil {
		t.Errorf("10.0.0.255 inside a /8 is a host: %v", err)
	}
}
