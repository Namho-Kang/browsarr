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
	p := Policy{Own: []netip.Addr{netip.MustParseAddr("172.17.0.2")}}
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
