// Package server is Browsarr itself: the TLS listener, pairing, rate limits and the local control socket.
package server

import (
	"errors"
	"fmt"
	"net"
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
		host, port, err := net.SplitHostPort(e)
		if err != nil || host == "" {
			return c, fmt.Errorf("BROWSARR_ENDPOINTS: %q is not host:port", e)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return c, fmt.Errorf("BROWSARR_ENDPOINTS: %q has no valid port", e)
		}
		c.Endpoints = append(c.Endpoints, e)
	}
	if len(c.Endpoints) == 0 {
		return c, errors.New("BROWSARR_ENDPOINTS is not set. Give the address phones use to reach this container, e.g. BROWSARR_ENDPOINTS=myhome.example.org:8443,192.168.0.5:8443")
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
