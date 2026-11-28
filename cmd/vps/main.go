// wgf-vps: runs on the VPS. Holds the port-forward rules, opens the public
// listeners, pushes routes to the home agent over WireGuard, and serves the
// management portal.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"wgforward/internal/forward"
	"wgforward/internal/shared"
)

//go:embed web
var webFS embed.FS

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	listen := flag.String("listen", envOr("WGF_LISTEN", "10.8.0.1:8080"), "portal listen address (binding to the WireGuard IP keeps it VPN-only)")
	password := flag.String("password", os.Getenv("WGF_PASSWORD"), "portal password (env WGF_PASSWORD)")
	agentURL := flag.String("agent", envOr("WGF_AGENT", "http://10.8.0.2:7070"), "home agent API URL (its WireGuard address)")
	token := flag.String("token", os.Getenv("WGF_TOKEN"), "shared secret with the home agent (env WGF_TOKEN)")
	dataPath := flag.String("data", envOr("WGF_DATA", "/var/lib/wgforward/vps.json"), "state file")
	bind := flag.String("bind", envOr("WGF_BIND", ""), "IP to bind public listeners on (default: all interfaces)")
	publicHost := flag.String("public-host", envOr("WGF_PUBLIC_HOST", ""), "hostname/IP shown in the portal for public addresses")
	reservedFlag := flag.String("reserved", envOr("WGF_RESERVED", "22,51820"), "comma-separated public ports that may never be forwarded (portal port is added automatically)")
	tunnelRange := flag.String("tunnel-ports", envOr("WGF_TUNNEL_PORTS", "40000-40999"), "port range used on the home agent's WireGuard IP for tunnels")
	syncEvery := flag.Duration("sync-interval", 15*time.Second, "how often to re-push routes to the home agent")
	flag.Parse()

	if *password == "" {
		log.Fatal("-password (or WGF_PASSWORD) is required")
	}
	if len(*token) < 16 {
		log.Fatal("a -token (or WGF_TOKEN) of at least 16 characters is required")
	}
	u, err := url.Parse(*agentURL)
	if err != nil || u.Hostname() == "" {
		log.Fatalf("invalid -agent URL %q", *agentURL)
	}
	reserved := map[int]bool{}
	for _, p := range strings.Split(*reservedFlag, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			log.Fatalf("invalid reserved port %q", p)
		}
		reserved[n] = true
	}
	if _, p, err := net.SplitHostPort(*listen); err == nil {
		n, _ := strconv.Atoi(p)
		reserved[n] = true
	}
	var tunLo, tunHi int
	if _, err := fmt.Sscanf(*tunnelRange, "%d-%d", &tunLo, &tunHi); err != nil || tunLo < 1 || tunHi > 65535 || tunLo > tunHi {
		log.Fatalf("invalid -tunnel-ports %q", *tunnelRange)
	}

	store, err := LoadStore(*dataPath, reserved, tunLo, tunHi)
	if err != nil {
		log.Fatal(err)
	}

	hostname, _ := os.Hostname()
	s := &Server{
		listen:     *listen,
		agentURL:   *agentURL,
		hostname:   hostname,
		started:    time.Now(),
		password:   *password,
		bind:       *bind,
		publicHost: *publicHost,
		agentHost:  u.Hostname(),
		reserved:   reserved,
		tunLo:      tunLo,
		tunHi:      tunHi,
		store:      store,
		agent:      NewAgentClient(*agentURL, *token),
		fwd:        forward.NewManager(),
		sessions:   map[string]time.Time{},
		syncCh:     make(chan struct{}, 1),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go s.syncLoop(ctx, *syncEvery)

	static, _ := fs.Sub(webFS, "web")
	srv := &http.Server{Addr: *listen, Handler: s.routes(static), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Printf("wgf-vps %s: portal on http://%s, agent %s", shared.Version, *listen, *agentURL)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	s.fwd.Close()
}
