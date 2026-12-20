// wgf-home: the home agent. Runs on the home server (behind CGNAT), reachable
// by the gateway server over WireGuard. It receives routes from the gateway server, listens on the
// tunnel ports and forwards traffic to devices on the LAN. It also discovers
// LAN devices so the gateway server portal can list them.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"wgforward/internal/discovery"
	"wgforward/internal/dnsmasq"
	"wgforward/internal/forward"
	"wgforward/internal/shared"
)

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type agent struct {
	token      string
	gatewayIP  net.IP
	tunnelBind string
	statePath  string
	name       string
	subnets    []discovery.Subnet
	allowAny   bool
	started    time.Time
	fwd        *forward.Manager
	dns        *dnsmasq.Dir

	mu       sync.Mutex
	routes   []shared.Route
	invalid  map[string]string // route id -> validation error
	devices  map[string]*shared.Device
	lastScan time.Time
	scanMu   sync.Mutex

	portScanMu sync.Mutex // one on-demand port scan at a time

	lanMu      sync.Mutex // held while nft runs, so applies never interleave
	lanIPs     []string   // as received, persisted
	lanApplied []string   // in the live table
	lanErr     string
}

func main() {
	listen := flag.String("listen", envOr("WGF_LISTEN", "10.8.0.2:7070"), "API listen address; use this machine's WireGuard IP")
	token := flag.String("token", os.Getenv("WGF_TOKEN"), "shared secret with the gateway server (env WGF_TOKEN)")
	gatewayIP := flag.String("gateway-ip", envOr("WGF_GATEWAY_IP", ""), "only accept API and tunnel traffic from this IP (the gateway server WireGuard IP). Strongly recommended")
	tunnelBind := flag.String("tunnel-bind", envOr("WGF_TUNNEL_BIND", ""), "IP to bind tunnel listeners on (default: host part of -listen)")
	statePath := flag.String("state", envOr("WGF_STATE", "/var/lib/wgforward/home.json"), "file where the last received routes are persisted")
	nameFlag := flag.String("name", envOr("WGF_NAME", ""), "display name shown in the portal (default: hostname up to the first dot)")
	subnetsFlag := flag.String("subnets", envOr("WGF_SUBNETS", ""), "comma-separated LAN CIDRs to scan/allow (default: auto-detect)")
	allowAny := flag.Bool("allow-any-target", false, "allow forwarding to any IP, not only the LAN subnets and this host")
	dnsDir := flag.String("dnsmasq-dir", envOr("WGF_DNSMASQ_DIR", "/etc/dnsmasq.d"), "dnsmasq conf-dir managed on the Local DNS tab")
	scanEvery := flag.Duration("scan-interval", 5*time.Minute, "how often to sweep the LAN for devices (0 disables periodic sweeps)")
	flag.Parse()

	if len(*token) < 16 {
		log.Fatal("a -token (or WGF_TOKEN) of at least 16 characters is required")
	}
	a := &agent{
		token:     *token,
		statePath: *statePath,
		name:      displayName(*nameFlag),
		allowAny:  *allowAny,
		started:   time.Now(),
		fwd:       forward.NewManager(),
		dns:       dnsmasq.NewDir(*dnsDir),
		invalid:   map[string]string{},
		devices:   map[string]*shared.Device{},
	}
	if *gatewayIP != "" {
		if a.gatewayIP = net.ParseIP(*gatewayIP); a.gatewayIP == nil {
			log.Fatalf("invalid -gateway-ip %q", *gatewayIP)
		}
		a.fwd.Allow = a.fromGateway
	} else {
		log.Print("WARNING: -gateway-ip not set; tunnel ports accept connections from any source that can reach them")
	}
	a.tunnelBind = *tunnelBind
	if a.tunnelBind == "" {
		host, _, err := net.SplitHostPort(*listen)
		if err != nil {
			log.Fatalf("invalid -listen: %v", err)
		}
		a.tunnelBind = host
	}
	if *subnetsFlag != "" {
		s, err := discovery.ParseSubnets(*subnetsFlag)
		if err != nil {
			log.Fatalf("invalid -subnets: %v", err)
		}
		a.subnets = s
	} else {
		a.subnets = discovery.LocalSubnets()
	}
	for _, s := range a.subnets {
		log.Printf("LAN subnet: %s (iface %s)", s.Net, s.Iface)
	}
	if len(a.subnets) == 0 {
		log.Print("WARNING: no LAN subnets detected; use -subnets")
	}

	st := a.loadState()
	a.applyRoutes(st.Routes)
	// Always, even with nothing saved: ip_forward is on, so the VPN → LAN drop
	// must be in place before the gateway server's first push.
	a.applyLANAccess(st.LANAccess)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		a.refreshDevices(ctx, true)
		if *scanEvery <= 0 {
			return
		}
		t := time.NewTicker(*scanEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.refreshDevices(ctx, true)
			}
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/status", a.handleStatus)
	mux.HandleFunc("PUT /api/routes", a.handleRoutes)
	mux.HandleFunc("GET /api/devices", a.handleDevices)
	mux.HandleFunc("POST /api/probe", a.handleProbe)
	mux.HandleFunc("POST /api/portscan", a.handlePortScan)
	mux.HandleFunc("PUT /api/lan-access", a.handleLANAccess)
	mux.HandleFunc("GET /api/dns", a.handleDNS)
	mux.HandleFunc("PUT /api/dns/{file}", a.handleDNSPut)
	mux.HandleFunc("DELETE /api/dns/{file}", a.handleDNSDelete)

	srv := &http.Server{Addr: *listen, Handler: a.auth(mux), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	log.Printf("wgf-home %s listening on %s (tunnels bind %q)", shared.Version, *listen, a.tunnelBind)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	a.fwd.Close()
}

// displayName returns name if set, else the hostname without its domain
// ("myserver.lan.example.com" -> "myserver").
func displayName(name string) string {
	if name = strings.TrimSpace(name); name != "" {
		return name
	}
	host, _ := os.Hostname()
	if short, _, ok := strings.Cut(host, "."); ok && short != "" {
		return short
	}
	return host
}

func (a *agent) fromGateway(addr net.Addr) bool {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.Equal(a.gatewayIP)
}

func (a *agent) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.gatewayIP != nil {
			if ra, err := net.ResolveTCPAddr("tcp", r.RemoteAddr); err != nil || !a.fromGateway(ra) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		if !shared.CheckBearer(r, a.token) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// ---- routes ----

func (a *agent) targetAllowed(ip net.IP) bool {
	if a.allowAny || ip.IsLoopback() {
		return true
	}
	for _, s := range a.subnets {
		if s.Net.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *agent) validate(r shared.Route) error {
	if r.ID == "" {
		return errors.New("missing id")
	}
	if !shared.ValidProto(r.Proto) {
		return fmt.Errorf("invalid protocol %q", r.Proto)
	}
	if r.TunnelPort < 1 || r.TunnelPort > 65535 || r.TargetPort < 1 || r.TargetPort > 65535 {
		return errors.New("port out of range")
	}
	ip := net.ParseIP(r.TargetIP)
	if ip == nil {
		return fmt.Errorf("invalid target ip %q", r.TargetIP)
	}
	if !a.targetAllowed(ip) {
		return fmt.Errorf("target %s is outside the allowed LAN subnets", r.TargetIP)
	}
	return nil
}

func (a *agent) applyRoutes(routes []shared.Route) {
	invalid := map[string]string{}
	var specs []forward.Spec
	for _, r := range routes {
		if err := a.validate(r); err != nil {
			invalid[r.ID] = err.Error()
			continue
		}
		specs = append(specs, forward.Spec{
			ID:     r.ID,
			Proto:  r.Proto,
			Listen: net.JoinHostPort(a.tunnelBind, fmt.Sprint(r.TunnelPort)),
			Target: net.JoinHostPort(r.TargetIP, fmt.Sprint(r.TargetPort)),
		})
	}
	a.fwd.Apply(specs)
	a.mu.Lock()
	a.routes, a.invalid = routes, invalid
	a.mu.Unlock()
}

func (a *agent) handleRoutes(w http.ResponseWriter, r *http.Request) {
	var routes []shared.Route
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&routes); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.applyRoutes(routes)
	a.saveState()
	a.handleStatus(w, r)
}

func (a *agent) handleStatus(w http.ResponseWriter, _ *http.Request) {
	host, _ := os.Hostname()
	st := shared.AgentStatus{Name: a.name, Hostname: host, Version: shared.Version, Started: a.started}
	for _, s := range a.subnets {
		st.Subnets = append(st.Subnets, s.Net.String())
	}
	st.LANAccess = a.lanStatus()
	live := a.fwd.Status()
	a.mu.Lock()
	st.LastScan = a.lastScan
	for _, rt := range a.routes {
		rs, ok := live[rt.ID]
		if !ok {
			rs = shared.RouteStatus{ID: rt.ID}
		}
		if e, bad := a.invalid[rt.ID]; bad {
			rs.Error = e
		}
		st.Routes = append(st.Routes, rs)
	}
	a.mu.Unlock()
	writeJSON(w, st)
}

// savedState is home.json. Agents before LAN access saved only the routes
// array, which loadState still reads.
type savedState struct {
	Routes    []shared.Route `json:"routes"`
	LANAccess []string       `json:"lan_access"`
}

func (a *agent) loadState() savedState {
	var st savedState
	data, err := os.ReadFile(a.statePath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("load state: %v", err)
		}
		return st
	}
	if strings.HasPrefix(strings.TrimSpace(string(data)), "[") {
		err = json.Unmarshal(data, &st.Routes)
	} else {
		err = json.Unmarshal(data, &st)
	}
	if err != nil {
		log.Printf("load state: %v", err)
		return savedState{}
	}
	log.Printf("restoring %d routes and %d LAN access devices from %s", len(st.Routes), len(st.LANAccess), a.statePath)
	return st
}

func (a *agent) saveState() {
	a.mu.Lock()
	st := savedState{Routes: a.routes}
	a.mu.Unlock()
	a.lanMu.Lock()
	st.LANAccess = a.lanIPs
	a.lanMu.Unlock()
	data, _ := json.MarshalIndent(st, "", "  ")
	if err := writeFileAtomic(a.statePath, data); err != nil {
		log.Printf("save state: %v", err)
	}
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---- devices ----

func (a *agent) refreshDevices(ctx context.Context, sweep bool) {
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	if sweep {
		sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		discovery.Sweep(sctx, a.subnets)
		cancel()
	}
	neigh, err := discovery.Neighbors()
	if err != nil {
		log.Printf("read neighbors: %v", err)
	}
	now := time.Now()

	a.mu.Lock()
	for _, d := range a.devices {
		d.Online = false
	}
	upsert := func(ip, mac, iface string, self bool) *shared.Device {
		d := a.devices[ip]
		if d == nil {
			d = &shared.Device{IP: ip}
			a.devices[ip] = d
		}
		if mac != "" {
			d.MAC = mac
		}
		if iface != "" {
			d.Iface = iface
		}
		d.Online, d.Self, d.LastSeen = true, self || d.Self, now
		return d
	}
	for _, s := range a.subnets {
		if s.IP != nil {
			upsert(s.IP.String(), "", s.Iface, true)
		}
	}
	for _, n := range neigh {
		ip := net.ParseIP(n.IP)
		if ip == nil || !a.inSubnets(ip) {
			continue
		}
		upsert(n.IP, n.MAC, n.Iface, false)
	}
	var lookup []string
	for ip, d := range a.devices {
		if d.Hostname == "" {
			lookup = append(lookup, ip)
		}
	}
	if sweep {
		a.lastScan = now
	}
	a.mu.Unlock()

	// Reverse DNS outside the lock.
	if len(lookup) > 0 {
		var wg sync.WaitGroup
		sem := make(chan struct{}, 32)
		for _, ip := range lookup {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				name := discovery.ReverseLookup(ctx, ip)
				if name == "" {
					return
				}
				a.mu.Lock()
				if d := a.devices[ip]; d != nil {
					d.Hostname = name
				}
				a.mu.Unlock()
			}()
		}
		wg.Wait()
	}

	if sweep {
		a.quickPortScan(ctx)
	}
}

// routePorts returns, per target IP, the ports used by current routes, so
// they are always included in quick scans.
func (a *agent) routePorts() map[string][]int {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string][]int{}
	for _, r := range a.routes {
		out[r.TargetIP] = append(out[r.TargetIP], r.TargetPort)
	}
	return out
}

func withPorts(base, extra []int) []int {
	if len(extra) == 0 {
		return base
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(base)+len(extra))
	for _, p := range append(append([]int(nil), base...), extra...) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// quickPortScan probes the common ports on every online device.
func (a *agent) quickPortScan(ctx context.Context) {
	extra := a.routePorts()
	a.mu.Lock()
	var targets []string
	for ip, d := range a.devices {
		if d.Online {
			targets = append(targets, ip)
		}
	}
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8) // devices in parallel; 32 dials each
	for _, ip := range targets {
		probe := withPorts(discovery.CommonPorts, extra[ip])
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			open := discovery.ScanPorts(ctx, ip, probe, 32, 600*time.Millisecond)
			if ctx.Err() != nil {
				return // partial result; keep what we knew
			}
			a.setPorts(ip, probe, open, false)
		}()
	}
	wg.Wait()
}

// setPorts records a scan result. A full scan replaces the port list; a quick
// scan only updates the ports it probed, keeping ones found by full scans.
func (a *agent) setPorts(ip string, probed, open []int, full bool) shared.Device {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := a.devices[ip]
	if d == nil {
		d = &shared.Device{IP: ip}
		a.devices[ip] = d
	}
	now := time.Now()
	if full {
		d.Ports = open
		d.FullScan = now
	} else {
		probedSet := make(map[int]bool, len(probed))
		for _, p := range probed {
			probedSet[p] = true
		}
		ports := append([]int(nil), open...)
		for _, p := range d.Ports {
			if !probedSet[p] {
				ports = append(ports, p)
			}
		}
		sort.Ints(ports)
		d.Ports = ports
	}
	d.PortsScanned = now
	if len(open) > 0 {
		d.Online, d.LastSeen = true, now
	}
	return *d // slices are replaced, never mutated, so sharing is safe
}

func (a *agent) handlePortScan(w http.ResponseWriter, r *http.Request) {
	var req shared.PortScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ip := net.ParseIP(req.IP).To4()
	if ip == nil {
		http.Error(w, "invalid ip", http.StatusBadRequest)
		return
	}
	if !a.targetAllowed(ip) {
		http.Error(w, "target outside allowed LAN subnets", http.StatusBadRequest)
		return
	}
	if !a.portScanMu.TryLock() {
		http.Error(w, "a port scan is already running", http.StatusConflict)
		return
	}
	defer a.portScanMu.Unlock()

	ports := withPorts(discovery.CommonPorts, a.routePorts()[ip.String()])
	workers, timeout := 64, 600*time.Millisecond
	if req.Full {
		ports, workers, timeout = discovery.AllPorts(), 1024, 500*time.Millisecond
	}
	ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
	defer cancel()
	start := time.Now()
	open := discovery.ScanPorts(ctx, ip.String(), ports, workers, timeout)
	if ctx.Err() != nil {
		http.Error(w, "port scan timed out", http.StatusGatewayTimeout)
		return
	}
	log.Printf("port scan %s (full=%v): %d open in %s", ip, req.Full, len(open), time.Since(start).Round(time.Millisecond))
	writeJSON(w, a.setPorts(ip.String(), ports, open, req.Full))
}

func (a *agent) inSubnets(ip net.IP) bool {
	for _, s := range a.subnets {
		if s.Net.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *agent) handleDevices(w http.ResponseWriter, r *http.Request) {
	a.refreshDevices(r.Context(), r.URL.Query().Get("scan") == "1")
	a.mu.Lock()
	list := make([]shared.Device, 0, len(a.devices))
	for _, d := range a.devices {
		list = append(list, *d)
	}
	a.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return ipLess(list[i].IP, list[j].IP) })
	writeJSON(w, list)
}

func ipLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return a < b
	}
	return strings.Compare(string(x), string(y)) < 0
}

func (a *agent) handleProbe(w http.ResponseWriter, r *http.Request) {
	var req shared.ProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ip := net.ParseIP(req.IP)
	if ip == nil || req.Port < 1 || req.Port > 65535 {
		http.Error(w, "invalid ip or port", http.StatusBadRequest)
		return
	}
	if !a.targetAllowed(ip) {
		writeJSON(w, shared.ProbeResult{Error: "target outside allowed LAN subnets"})
		return
	}
	start := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(req.IP, fmt.Sprint(req.Port)), 3*time.Second)
	res := shared.ProbeResult{LatencyMs: float64(time.Since(start).Microseconds()) / 1000}
	if err != nil {
		res.Error = err.Error()
	} else {
		c.Close()
		res.OK = true
	}
	writeJSON(w, res)
}
