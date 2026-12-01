package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/store"
)

// The control socket is how the CLI inside the container talks to the running program. It is a unix socket in a
// directory only the container's user can enter; it is not reachable from the network.

type ControlRequest struct {
	Cmd   string   `json:"cmd"` // pair | devices | revoke | scope | log | health | admin-reset
	Name  string   `json:"name,omitempty"`
	Scope []string `json:"scope,omitempty"`
	Lines int      `json:"lines,omitempty"`
}

type ControlReply struct {
	OK        bool           `json:"ok"`
	Error     string         `json:"error,omitempty"`
	Pairing   string         `json:"pairing,omitempty"` // text behind the QR code
	Expires   string         `json:"expires,omitempty"`
	Devices   []store.Device `json:"devices,omitempty"`
	Device    *store.Device  `json:"device,omitempty"`
	Log       []string       `json:"log,omitempty"`
	Pin       string         `json:"pin,omitempty"`
	Version   string         `json:"version,omitempty"`
	Scope     []string       `json:"scope,omitempty"`
}

// ListenControl creates the control socket.
func ListenControl(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func (s *Server) ServeControl(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go s.control(ctx, conn)
	}
}

func (s *Server) control(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	in := bufio.NewReader(conn)
	out := json.NewEncoder(conn)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := in.ReadBytes('\n')
	if err != nil {
		return
	}
	var req ControlRequest
	if json.Unmarshal(line, &req) != nil {
		_ = out.Encode(ControlReply{Error: "bad request"})
		return
	}
	fail := func(err error) { _ = out.Encode(ControlReply{Error: err.Error()}) }
	switch req.Cmd {
	case "health":
		_ = out.Encode(ControlReply{OK: true, Version: Version, Pin: s.pin, Scope: s.cfg.ScopeText})
	case "devices":
		_ = out.Encode(ControlReply{OK: true, Devices: s.Devices(), Scope: s.cfg.ScopeText})
	case "log":
		n := req.Lines
		if n <= 0 || n > 10000 {
			n = 50
		}
		_ = out.Encode(ControlReply{OK: true, Log: s.AuditTail(n)})
	case "revoke":
		dev, err := s.Revoke(req.Name)
		if err != nil {
			fail(err)
			return
		}
		_ = out.Encode(ControlReply{OK: true, Device: &dev})
	case "scope":
		dev, err := s.SetScope(req.Name, req.Scope)
		if err != nil {
			fail(err)
			return
		}
		_ = out.Encode(ControlReply{OK: true, Device: &dev})
	case "pair":
		s.controlPair(ctx, conn, in, out, req)
	case "admin-reset":
		if err := s.ResetAccount(); err != nil {
			fail(err)
			return
		}
		_ = out.Encode(ControlReply{OK: true, Devices: s.Devices(), Scope: s.cfg.ScopeText})
	default:
		fail(errors.New("unknown command"))
	}
}

func (s *Server) controlPair(ctx context.Context, conn net.Conn, in *bufio.Reader, out *json.Encoder, req ControlRequest) {
	if req.Name == "" || len(req.Name) > 64 {
		_ = out.Encode(ControlReply{Error: "give the device a shorter name: at most 64 bytes, which is 64 English letters or 21 Korean ones"})
		return
	}
	for _, d := range s.Devices() {
		if !d.Revoked && d.Name == req.Name {
			_ = out.Encode(ControlReply{Error: "a device with this name exists already"})
			return
		}
	}
	payload, o, expires, err := s.OpenPairing(req.Name, req.Scope)
	if err != nil {
		_ = out.Encode(ControlReply{Error: err.Error()})
		return
	}
	defer s.ClosePairing()
	_ = out.Encode(ControlReply{OK: true, Pairing: payload, Expires: expires.Format(time.RFC3339), Pin: s.pin})

	// if the terminal goes away the offer ends with it
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		_ = conn.SetReadDeadline(expires.Add(time.Minute))
		_, _ = in.ReadBytes('\n')
	}()
	timer := time.NewTimer(time.Until(expires))
	defer timer.Stop()
	select {
	case <-o.done:
	case <-gone:
		return
	case <-timer.C:
		_ = out.Encode(ControlReply{Error: "nobody used the code in time"})
		return
	case <-ctx.Done():
		return
	}
	// the first phone that presented the code was enrolled at once: no question at the terminal (0.1.5)
	state, name := s.result(o)
	if state != offerEnrolled {
		_ = out.Encode(ControlReply{Error: "the phone could not be added: its key is known already"})
		return
	}
	for _, d := range s.Devices() {
		if d.Name == name && !d.Revoked {
			dev := d
			_ = out.Encode(ControlReply{OK: true, Device: &dev})
			return
		}
	}
	_ = out.Encode(ControlReply{Error: "the phone was added but is not in the list any more"})
}
