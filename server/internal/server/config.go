// Package server is Browsarr itself: the TLS listener, pairing, rate limits and the local control socket.
package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/Namho-Kang/browsarr/server/internal/policy"
)

type Config struct {
	Listen    string        // TCP address of the one public port
	DataDir   string        // keys, device list, audit log
	Control   string        // unix socket the CLI talks to (inside the container only)
	Scope     []policy.Rule // what a newly paired device may reach
	ScopeText []string
	Endpoints []string // host:port pairs put into the pairing QR, public first
	LogDays   int

	// The second way in, through a reverse proxy. All of it is off unless WSListen is set.
	WSListen    string         // TCP address of the plain-HTTP listener the reverse proxy forwards to
	WSEndpoints []WSEndpoint   // wss:// addresses put into the pairing QR
	WSProxies   []netip.Prefix // when set, only these addresses may connect to WSListen

	// The web page where the owner logs in and adds phones.
	Web string // "on" (default): on the https port and through the reverse proxy; "lan": on the https port, from
	// addresses inside the home network only; "off": no page at all (the terminal is the only way, as before 0.1.4)
	AdminUser         string // optional: the account made at the first start, instead of on the page
	AdminPasswordFile string // the file holding that account's password (a Docker secret)
}

// WSEndpoint is one address that leads to the container through a reverse proxy.
type WSEndpoint struct {
	Host string // lower case name or IP address
	Port uint16
	Path string // starts with "/"
}

func (e WSEndpoint) String() string {
	out := "wss://"
	if strings.Contains(e.Host, ":") {
		out += "[" + e.Host + "]"
	} else {
		out += e.Host
	}
	if e.Port != 443 {
		out += ":" + strconv.Itoa(int(e.Port))
	}
	if e.Path != "/" {
		out += e.Path
	}
	return out
}

// ParseWSEndpoint reads "wss://name[:port][/path]". Nothing else a URL can hold is accepted: no user name, no
// query, no fragment, and the path is plain letters so that it means the same to every proxy and every app.
func ParseWSEndpoint(text string) (WSEndpoint, error) {
	bad := fmt.Errorf("%q is not wss://name, wss://name:port or wss://name/path", text)
	rest, ok := strings.CutPrefix(text, "wss://")
	if !ok {
		return WSEndpoint{}, bad
	}
	hostport, path := rest, "/"
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		hostport, path = rest[:i], rest[i:]
	}
	if len(path) > 128 {
		return WSEndpoint{}, bad
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '/' || c == '-' || c == '_' || c == '.' || c == '~') {
			return WSEndpoint{}, bad
		}
	}
	host, port := hostport, uint16(443)
	if strings.HasPrefix(hostport, "[") || strings.Count(hostport, ":") == 1 {
		h, p, err := net.SplitHostPort(hostport)
		if err != nil {
			if !strings.HasSuffix(hostport, "]") {
				return WSEndpoint{}, bad
			}
			h, p = hostport[1:len(hostport)-1], "443"
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return WSEndpoint{}, bad
		}
		host, port = h, uint16(n)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || (addr.Is6() && !strings.HasPrefix(hostport, "[")) {
			return WSEndpoint{}, bad
		}
		return WSEndpoint{Host: addr.Unmap().String(), Port: port, Path: path}, nil
	}
	host = strings.ToLower(host)
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") ||
		strings.HasPrefix(host, "-") {
		return WSEndpoint{}, bad
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return WSEndpoint{}, bad
		}
	}
	return WSEndpoint{Host: host, Port: port, Path: path}, nil
}

// ConfigFromEnv reads the settings. Anything missing or wrong is an error: Browsarr does not start half
// configured.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	c := Config{
		Listen:  orDefault(getenv("BROWSARR_LISTEN"), ":8443"),
		DataDir: orDefault(getenv("BROWSARR_DATA"), "/data"),
		Control: orDefault(getenv("BROWSARR_CONTROL"), "/run/browsarr/control.sock"),
		LogDays: 30,
	}
	scope := getenv("BROWSARR_SCOPE")
	if strings.TrimSpace(scope) == "" {
		return c, errors.New("BROWSARR_SCOPE is not set. Say which private network paired phones may reach, e.g. BROWSARR_SCOPE=192.168.0.0/24")
	}
	rules, err := policy.ParseScope(scope)
	if err != nil {
		return c, fmt.Errorf("BROWSARR_SCOPE: %v", err)
	}
	c.Scope = rules
	for _, r := range rules {
		c.ScopeText = append(c.ScopeText, r.String())
	}
	for _, e := range strings.Split(getenv("BROWSARR_ENDPOINTS"), ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if strings.Contains(e, "://") {
			w, err := ParseWSEndpoint(e)
			if err != nil {
				return c, fmt.Errorf("BROWSARR_ENDPOINTS: %v", err)
			}
			c.WSEndpoints = append(c.WSEndpoints, w)
			continue
		}
		host, port, err := net.SplitHostPort(e)
		if err != nil || host == "" {
			return c, fmt.Errorf("BROWSARR_ENDPOINTS: %q is not host:port", e)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return c, fmt.Errorf("BROWSARR_ENDPOINTS: %q has no valid port", e)
		}
		c.Endpoints = append(c.Endpoints, e)
	}
	if len(c.Endpoints) == 0 && len(c.WSEndpoints) == 0 {
		return c, errors.New("BROWSARR_ENDPOINTS is not set. Give the address phones use to reach this container, e.g. BROWSARR_ENDPOINTS=myhome.example.org:8443,192.168.0.5:8443")
	}
	// The reverse proxy listener exists only when it is asked for, and only completely: a listener nobody is
	// told about, or an address nothing listens behind, is a half configuration.
	c.WSListen = strings.TrimSpace(getenv("BROWSARR_WS_LISTEN"))
	proxies := strings.TrimSpace(getenv("BROWSARR_WS_PROXY"))
	if c.WSListen == "" {
		if len(c.WSEndpoints) > 0 {
			return c, errors.New("BROWSARR_ENDPOINTS has a wss:// address but BROWSARR_WS_LISTEN is not set. Set BROWSARR_WS_LISTEN=:8080 and point your reverse proxy at that port")
		}
		if proxies != "" {
			return c, errors.New("BROWSARR_WS_PROXY is set but BROWSARR_WS_LISTEN is not")
		}
	} else {
		_, port, err := net.SplitHostPort(c.WSListen)
		if n, perr := strconv.Atoi(port); err != nil || perr != nil || n < 1 || n > 65535 {
			return c, fmt.Errorf("BROWSARR_WS_LISTEN: %q is not an address like :8080", c.WSListen)
		}
		if c.WSListen == c.Listen {
			return c, errors.New("BROWSARR_WS_LISTEN must be another port than BROWSARR_LISTEN")
		}
		// Without a wss:// address the listener is on but nothing is served there yet: the compose file can turn
		// it on for everyone, and it starts to matter when the owner adds the name his reverse proxy serves.
		// The proxy's own address: when it is given, nobody else may connect to the listener.
		for _, part := range strings.Split(proxies, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(part)
			if err != nil {
				addr, aerr := netip.ParseAddr(part)
				if aerr != nil || addr.Zone() != "" {
					return c, fmt.Errorf("BROWSARR_WS_PROXY: %q is not an address (172.18.0.3) or a network (172.18.0.0/16)", part)
				}
				addr = addr.Unmap()
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			if prefix.Bits() == 0 {
				return c, fmt.Errorf("BROWSARR_WS_PROXY: %q is every address. Give the address of your reverse proxy", part)
			}
			c.WSProxies = append(c.WSProxies, netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked())
		}
	}
	switch c.Web = strings.ToLower(strings.TrimSpace(getenv("BROWSARR_WEB"))); c.Web {
	case "":
		c.Web = "on"
	case "on", "lan", "off":
	default:
		return c, fmt.Errorf("BROWSARR_WEB: %q is not on, lan or off", c.Web)
	}
	c.AdminUser = getenv("BROWSARR_ADMIN_USER")
	c.AdminPasswordFile = strings.TrimSpace(getenv("BROWSARR_ADMIN_PASSWORD_FILE"))
	if (c.AdminUser == "") != (c.AdminPasswordFile == "") {
		return c, errors.New("set BROWSARR_ADMIN_USER and BROWSARR_ADMIN_PASSWORD_FILE together, or neither")
	}
	if strings.TrimSpace(getenv("BROWSARR_ADMIN_PASSWORD")) != "" {
		return c, errors.New("BROWSARR_ADMIN_PASSWORD is not read: a password in the environment shows in `docker inspect`. Put it in a file and set BROWSARR_ADMIN_PASSWORD_FILE to its path (a Docker secret)")
	}
	if v := getenv("BROWSARR_LOG_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 3650 {
			return c, fmt.Errorf("BROWSARR_LOG_DAYS: %q is not a number of days", v)
		}
		c.LogDays = n
	}
	return c, nil
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

// EnvOf adapts os.Getenv for ConfigFromEnv.
func EnvOf() func(string) string { return os.Getenv }
