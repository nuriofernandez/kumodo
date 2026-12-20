package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"wgforward/internal/forward"
	"wgforward/internal/shared"
)

const sessionCookie = "wgf_session"
const sessionTTL = 7 * 24 * time.Hour

type Server struct {
	password  string
	bind      string
	agentHost string
	reserved  map[int]bool
	tunLo     int
	tunHi     int
	listen    string
	agentURL  string
	hostname  string
	started   time.Time

	store *Store
	agent *AgentClient
	fwd   *forward.Manager

	smu      sync.Mutex
	sessions map[string]time.Time

	syncCh chan struct{}
	syncMu sync.Mutex

	amu         sync.Mutex
	agentOnline bool
	agentStatus *shared.AgentStatus
	lastSync    time.Time
	lastErr     string
	detectedIP  string
	devCache    []shared.Device
	lanStatus   *shared.LANAccessStatus
	lanErr      string
}

// ---- sync with agent ----

func (s *Server) syncLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.syncOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.syncCh:
		}
	}
}

func (s *Server) triggerSync() {
	select {
	case s.syncCh <- struct{}{}:
	default:
	}
}

func (s *Server) syncOnce(ctx context.Context) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	routes := []shared.Route{}
	var specs []forward.Spec
	for _, r := range s.store.Rules() {
		if !r.Enabled {
			continue
		}
		routes = append(routes, shared.Route{ID: r.ID, Proto: r.Proto, TunnelPort: r.TunnelPort, TargetIP: r.TargetIP, TargetPort: r.TargetPort})
		if r.PublicPort == 0 {
			continue // tunnel only
		}
		specs = append(specs, forward.Spec{
			ID:     r.ID,
			Proto:  r.Proto,
			Listen: net.JoinHostPort(s.bind, fmt.Sprint(r.PublicPort)),
			Target: net.JoinHostPort(s.agentHost, fmt.Sprint(r.TunnelPort)),
		})
	}
	s.fwd.Apply(specs)

	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	st, err := s.agent.PutRoutes(cctx, routes)

	s.amu.Lock()
	if err != nil {
		if s.agentOnline || s.lastErr == "" {
			log.Printf("agent sync failed: %v", err)
		}
		s.agentOnline = false
		s.lastErr = err.Error()
		s.amu.Unlock()
		return
	}
	if !s.agentOnline {
		log.Printf("agent %s (%s, %s) online", st.Name, st.Hostname, st.Version)
	}
	s.agentOnline, s.agentStatus, s.lastSync, s.lastErr = true, st, time.Now(), ""
	s.amu.Unlock()

	s.syncLANAccess(cctx)
}

// ---- HTTP plumbing ----

func (s *Server) routes(static fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)

	api := http.NewServeMux()
	api.HandleFunc("GET /api/state", s.handleState)
	api.HandleFunc("GET /api/devices", s.handleDevices)
	api.HandleFunc("PUT /api/devices/{ip}", s.handleSaveDevice)
	api.HandleFunc("DELETE /api/devices/{ip}", s.handleDeleteDevice)
	api.HandleFunc("POST /api/devices/{ip}/scan", s.handleScanPorts)
	api.HandleFunc("POST /api/rules", s.handleSaveRule)
	api.HandleFunc("PUT /api/rules/{id}", s.handleSaveRule)
	api.HandleFunc("DELETE /api/rules/{id}", s.handleDeleteRule)
	api.HandleFunc("POST /api/probe", s.handleProbe)
	api.HandleFunc("PUT /api/lan-access/{ip}", s.handleLANAccess)
	api.HandleFunc("GET /api/dns", s.handleDNS)
	api.HandleFunc("PUT /api/dns/{file}", s.handleDNSPut)
	api.HandleFunc("DELETE /api/dns/{file}", s.handleDNSDelete)
	mux.Handle("/api/", s.requireSession(api))

	mux.Handle("/", http.FileServer(http.FS(static)))
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Header.Get("Content-Type") != "application/json" {
		writeErr(w, http.StatusUnsupportedMediaType, "expected application/json")
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func storeErr(w http.ResponseWriter, err error) {
	var ve validationError
	switch {
	case errors.As(err, &ve):
		writeErr(w, http.StatusBadRequest, ve.msg)
	case errors.Is(err, errNotFound):
		writeErr(w, http.StatusNotFound, "not found")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// ---- auth ----

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.password)) != 1 {
		time.Sleep(time.Second) // slow down guessing
		log.Printf("failed portal login from %s", r.RemoteAddr)
		writeErr(w, http.StatusUnauthorized, "wrong password")
		return
	}
	b := make([]byte, 32)
	rand.Read(b)
	tok := hex.EncodeToString(b)
	s.smu.Lock()
	now := time.Now()
	for k, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
	s.sessions[tok] = now.Add(sessionTTL)
	s.smu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
		MaxAge: int(sessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.smu.Lock()
		delete(s.sessions, c.Value)
		s.smu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err == nil {
			s.smu.Lock()
			exp, ok := s.sessions[c.Value]
			s.smu.Unlock()
			if ok && time.Now().Before(exp) {
				next.ServeHTTP(w, r)
				return
			}
		}
		writeErr(w, http.StatusUnauthorized, "login required")
	})
}

// ---- state ----

type ruleView struct {
	Rule
	Gateway *shared.RouteStatus `json:"gateway,omitempty"`
	Home    *shared.RouteStatus `json:"home,omitempty"`
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	local := s.fwd.Status()
	s.amu.Lock()
	home := map[string]shared.RouteStatus{}
	if s.agentStatus != nil {
		for _, rs := range s.agentStatus.Routes {
			home[rs.ID] = rs
		}
	}
	agent := map[string]any{
		"online":    s.agentOnline,
		"last_sync": s.lastSync,
		"error":     s.lastErr,
		"status":    s.agentStatus,
	}
	s.amu.Unlock()

	views := []ruleView{}
	for _, rule := range s.store.Rules() {
		v := ruleView{Rule: rule}
		if rule.Enabled {
			if st, ok := local[rule.ID]; ok {
				v.Gateway = &st
			}
			if st, ok := home[rule.ID]; ok {
				v.Home = &st
			}
		}
		views = append(views, v)
	}
	s.amu.Lock()
	pubAddr := s.detectedIP
	lan := map[string]any{"enabled": s.store.LANAccess(), "error": s.lanErr, "status": s.lanStatus}
	s.amu.Unlock()
	reserved := []int{}
	for p := range s.reserved {
		reserved = append(reserved, p)
	}
	sort.Ints(reserved)
	writeJSON(w, http.StatusOK, map[string]any{
		"agent":        agent,
		"lan_access":   lan,
		"rules":        views,
		"public_host":  pubAddr,
		"reserved":     reserved,
		"tunnel_range": []int{s.tunLo, s.tunHi},
		"version":      shared.Version,
		"gateway": map[string]any{
			"hostname": s.hostname,
			"started":  s.started,
			"listen":   s.listen,
			"agent":    s.agentURL,
		},
	})
}

// ---- devices ----

type deviceView struct {
	shared.Device
	Name  string `json:"name,omitempty"`
	Notes string `json:"notes,omitempty"`
	Saved bool   `json:"saved"`
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	scan := r.URL.Query().Get("scan") == "1"
	timeout := 10 * time.Second
	if scan {
		timeout = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	found, err := s.agent.Devices(ctx, scan)
	s.amu.Lock()
	if err == nil {
		s.devCache = found
	} else {
		found = s.devCache // fall back to last known list
	}
	s.amu.Unlock()

	saved := s.store.Devices()
	seen := map[string]bool{}
	out := []deviceView{}
	for _, d := range found {
		v := deviceView{Device: d}
		if sd, ok := saved[d.IP]; ok {
			v.Name, v.Notes, v.Saved = sd.Name, sd.Notes, true
		}
		seen[d.IP] = true
		out = append(out, v)
	}
	for ip, sd := range saved {
		if !seen[ip] {
			out = append(out, deviceView{Device: shared.Device{IP: ip}, Name: sd.Name, Notes: sd.Notes, Saved: true})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := net.ParseIP(out[i].IP).To4(), net.ParseIP(out[j].IP).To4()
		if a == nil || b == nil {
			return out[i].IP < out[j].IP
		}
		return string(a) < string(b)
	})
	resp := map[string]any{"devices": out}
	if err != nil {
		resp["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleScanPorts(w http.ResponseWriter, r *http.Request) {
	var req shared.PortScanRequest
	if !decode(w, r, &req) {
		return
	}
	req.IP = r.PathValue("ip")
	timeout := 30 * time.Second
	if req.Full {
		timeout = 110 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	d, err := s.agent.ScanPorts(ctx, req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleSaveDevice(w http.ResponseWriter, r *http.Request) {
	var d SavedDevice
	if !decode(w, r, &d) {
		return
	}
	d.IP = r.PathValue("ip")
	if err := s.store.SaveDevice(d); err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteDevice(r.PathValue("ip")); err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- rules ----

func (s *Server) handleSaveRule(w http.ResponseWriter, r *http.Request) {
	var rule Rule
	if !decode(w, r, &rule) {
		return
	}
	rule.ID = r.PathValue("id") // "" for POST
	saved, err := s.store.SaveRule(rule)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.triggerSync()
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteRule(r.PathValue("id")); err != nil {
		storeErr(w, err)
		return
	}
	s.triggerSync()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	var req shared.ProbeRequest
	if !decode(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	res, err := s.agent.Probe(ctx, req)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
