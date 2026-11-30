// browsarr is the Browsarr container's one program: `browsarr serve` runs it, the other commands talk to the running one from inside
// the container (docker exec -it browsarr /browsarr pair --name "my phone").
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Namho-Kang/browsarr/server/internal/server"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "serve":
		serve()
	case "pair":
		pair(os.Args[2:])
	case "devices":
		devices()
	case "revoke":
		oneDevice("revoke", os.Args[2:])
	case "scope":
		scope(os.Args[2:])
	case "log":
		logTail(os.Args[2:])
	case "health":
		health()
	case "admin":
		admin(os.Args[2:])
	case "version":
		fmt.Println(server.Version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `Browsarr

  browsarr serve                              run Browsarr (the container's command)
  browsarr pair --name <name> [--scope a,b]   show a pairing code for one new phone, then ask to confirm it
  browsarr devices                            list enrolled phones
  browsarr revoke <name|fingerprint>          end a phone's access at once
  browsarr scope <name> --set <a,b>           change what a phone may reach (192.168.0.0/24 or 192.168.0.10:8989)
  browsarr log [-n 50]                        last lines of the audit log
  browsarr health                             exit 0 when Browsarr is running
  browsarr admin reset                        remove the web page's account (forgotten password); the page then
                                              offers to create a new one. Phones stay connected.
`)
	os.Exit(2)
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func serve() {
	cfg, err := server.ConfigFromEnv(server.EnvOf())
	if err != nil {
		die("not starting: %v", err)
	}
	srv, err := server.New(cfg)
	if err != nil {
		die("not starting: %v", err)
	}
	control, err := server.ListenControl(cfg.Control)
	if err != nil {
		die("not starting: control socket: %v", err)
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		die("not starting: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// the second way in, through a reverse proxy, exists only when it is configured
	var proxied net.Listener
	if cfg.WSListen != "" {
		if proxied, err = net.Listen("tcp", cfg.WSListen); err != nil {
			die("not starting: %v", err)
		}
	}
	go func() {
		<-ctx.Done()
		ln.Close()
		control.Close()
		if proxied != nil {
			proxied.Close()
		}
	}()
	go srv.ServeControl(ctx, control)
	if err := srv.StartWeb(ctx); err != nil {
		die("not starting: %v", err)
	}
	fmt.Printf("Browsarr %s listening on %s\nkey fingerprint %s\nscope %s\n",
		server.Version, cfg.Listen, srv.Pin(), strings.Join(cfg.ScopeText, ", "))
	switch cfg.Web {
	case "off":
		fmt.Println("web page: off (BROWSARR_WEB=off); add phones with: browsarr pair --name \"my phone\"")
	default:
		fmt.Printf("web page: %s\n", strings.Join(srv.WebAddresses(), "  "))
		if cfg.Web == "lan" {
			fmt.Println("  only from addresses inside the home network (BROWSARR_WEB=lan)")
		}
		fmt.Printf("  its certificate is the container's own, so the browser warns. Its SHA-256, as browsers show it:\n  %s\n", srv.CertificateSum())
	}
	if proxied != nil {
		var names []string
		for _, e := range cfg.WSEndpoints {
			names = append(names, e.String())
		}
		trust := "any address may connect to it (set BROWSARR_WS_PROXY to your reverse proxy's address to change that)"
		if len(cfg.WSProxies) > 0 {
			var list []string
			for _, p := range cfg.WSProxies {
				list = append(list, p.String())
			}
			trust = "only " + strings.Join(list, ", ") + " may connect to it"
		}
		serving := strings.Join(names, ", ")
		if serving == "" {
			serving = "no name yet (add wss://your-name to BROWSARR_ENDPOINTS)"
		}
		fmt.Printf("also listening on %s for a reverse proxy serving %s\n%s\n", cfg.WSListen, serving, trust)
		go func() {
			if err := srv.ServeWS(ctx, proxied); err != nil {
				die("stopped: %v", err)
			}
		}()
	}
	if err := srv.Serve(ctx, ln); err != nil {
		die("stopped: %v", err)
	}
}

func controlPath() string {
	if p := os.Getenv("BROWSARR_CONTROL"); p != "" {
		return p
	}
	return "/run/browsarr/control.sock"
}

func dial() (net.Conn, *json.Encoder, *bufio.Reader) {
	conn, err := net.DialTimeout("unix", controlPath(), 3*time.Second)
	if err != nil {
		die("Browsarr is not running here (%v)", err)
	}
	return conn, json.NewEncoder(conn), bufio.NewReader(conn)
}

func read(in *bufio.Reader) server.ControlReply {
	line, err := in.ReadBytes('\n')
	if err != nil {
		die("Browsarr closed the connection")
	}
	var reply server.ControlReply
	if err := json.Unmarshal(line, &reply); err != nil {
		die("unexpected answer from Browsarr")
	}
	if reply.Error != "" {
		die("%s", reply.Error)
	}
	return reply
}

func ask(req server.ControlRequest) server.ControlReply {
	conn, out, in := dial()
	defer conn.Close()
	_ = out.Encode(req)
	return read(in)
}

func splitScope(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// short shows the first 96 bits of a fingerprint in groups of four, enough that a look-alike cannot be made
// by trying keys, and short enough to compare by eye.
func short(fp string) string {
	if len(fp) < 24 {
		return fp
	}
	var groups []string
	for i := 0; i < 24; i += 4 {
		groups = append(groups, fp[i:i+4])
	}
	return strings.Join(groups, " ")
}

func pair(args []string) {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	name := fs.String("name", "", "a name for the phone, e.g. \"my phone\"")
	scopeFlag := fs.String("scope", "", "what this phone may reach; empty = the container's BROWSARR_SCOPE")
	_ = fs.Parse(args)
	if *name == "" {
		die("give the phone a name: browsarr pair --name \"my phone\"")
	}
	conn, out, in := dial()
	defer conn.Close()
	_ = out.Encode(server.ControlRequest{Cmd: "pair", Name: *name, Scope: splitScope(*scopeFlag)})
	offer := read(in)
	fmt.Println()
	printQR(offer.Pairing)
	fmt.Printf("\nScan this in the Browsarr app (Settings > Browsarr), or paste this text there:\n\n%s\n\n", offer.Pairing)
	fmt.Printf("This Browsarr container's key fingerprint: %s\nThe code works once and only until %s.\nWaiting for the phone...\n", short(offer.Pin), offer.Expires)
	cand := read(in)
	fmt.Printf("\nA phone presented the code. It calls itself %q (any phone can claim any name: go by the fingerprint).\nIts key fingerprint is:  %s\n", cand.Phone, short(cand.Candidate))
	fmt.Printf("Check that the phone shows the same fingerprint. Enrol it as %q? [y/N] ", *name)
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	accept := strings.EqualFold(strings.TrimSpace(answer), "y") || strings.EqualFold(strings.TrimSpace(answer), "yes")
	_ = out.Encode(server.ControlConfirm{Accept: accept})
	done := read(in)
	fmt.Printf("Enrolled %q. It may reach: %s\n", done.Device.Name, strings.Join(orDefault(done.Device.Scope, "the container's scope"), ", "))
}

func orDefault(list []string, fallback string) []string {
	if len(list) == 0 {
		return []string{fallback}
	}
	return list
}

func devices() {
	reply := ask(server.ControlRequest{Cmd: "devices"})
	if len(reply.Devices) == 0 {
		fmt.Println("No phone is enrolled. Run: browsarr pair --name \"my phone\"")
		return
	}
	for _, d := range reply.Devices {
		state := "active"
		if d.Revoked {
			state = "revoked"
		}
		fmt.Printf("%-24s %s  %-8s enrolled %s  last seen %s  scope %s\n", d.Name, short(d.Fingerprint), state,
			d.Created.Local().Format("2006-01-02"), d.LastSeen.Local().Format("2006-01-02 15:04"),
			strings.Join(orDefault(d.Scope, strings.Join(reply.Scope, ",")), ","))
	}
}

func oneDevice(cmd string, args []string) {
	if len(args) != 1 {
		usage()
	}
	reply := ask(server.ControlRequest{Cmd: cmd, Name: args[0]})
	fmt.Printf("%q is revoked. Its open connections were closed.\n", reply.Device.Name)
}

func scope(args []string) {
	if len(args) < 1 {
		usage()
	}
	fs := flag.NewFlagSet("scope", flag.ExitOnError)
	set := fs.String("set", "", "comma separated: networks (192.168.0.0/24) or addresses with a port (192.168.0.10:8989)")
	_ = fs.Parse(args[1:])
	if *set == "" {
		usage()
	}
	reply := ask(server.ControlRequest{Cmd: "scope", Name: args[0], Scope: splitScope(*set)})
	fmt.Printf("%q may now reach: %s\n", reply.Device.Name, strings.Join(reply.Device.Scope, ", "))
}

func logTail(args []string) {
	fs := flag.NewFlagSet("log", flag.ExitOnError)
	n := fs.Int("n", 50, "lines")
	_ = fs.Parse(args)
	for _, line := range ask(server.ControlRequest{Cmd: "log", Lines: *n}).Log {
		fmt.Println(line)
	}
}

func health() {
	ask(server.ControlRequest{Cmd: "health"})
}

func admin(args []string) {
	if len(args) != 1 || args[0] != "reset" {
		usage()
	}
	reply := ask(server.ControlRequest{Cmd: "admin-reset"})
	fmt.Println("The web page's account is removed and every login on it has ended.")
	fmt.Println("Open the page now and create the account again.")
	var active []string
	for _, d := range reply.Devices {
		if !d.Revoked {
			via := "at the terminal"
			if d.Via == "page" {
				via = "on the web page"
			}
			active = append(active, fmt.Sprintf("  %-24s %s  added %s %s", d.Name, short(d.Fingerprint), d.Created.Local().Format("2006-01-02"), via))
		}
	}
	if len(active) > 0 {
		fmt.Println("\nThese phones stay connected. Remove any you do not know: browsarr revoke <name>")
		fmt.Println(strings.Join(active, "\n"))
	}
}
