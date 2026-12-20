package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"wgforward/internal/lanaccess"
	"wgforward/internal/shared"
)

// applyLANAccess makes the nftables table match ips. Invalid IPs are left out
// and reported; the rest is still applied.
func (a *agent) applyLANAccess(ips []string) {
	a.lanMu.Lock()
	defer a.lanMu.Unlock()
	a.lanIPs = ips

	// Same rule as forwards, minus loopback: that traffic never goes through the forward hook.
	var valid, errs []string
	for _, s := range ips {
		ip := net.ParseIP(s).To4()
		if ip == nil || ip.IsLoopback() || !a.targetAllowed(ip) {
			errs = append(errs, s+" is outside the allowed LAN subnets")
			continue
		}
		valid = append(valid, ip.String())
	}
	c := lanaccess.Config{IPs: valid}
	for _, s := range a.subnets {
		c.LANs = append(c.LANs, s.Net.String())
	}
	if len(valid) > 0 {
		iface, err := lanaccess.IfaceOf(net.ParseIP(a.tunnelBind))
		if err != nil {
			a.setLANResult(append(errs, "WireGuard interface: "+err.Error()))
			return
		}
		c.WGIface = iface
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := lanaccess.Apply(ctx, c); err != nil {
		a.setLANResult(append(errs, err.Error()))
		return
	}
	switch {
	case slices.Equal(valid, a.lanApplied):
	case len(valid) == 0:
		log.Print("lan access: off, table removed")
	default:
		log.Printf("lan access: VPN clients can reach %s", strings.Join(valid, ", "))
	}
	a.lanApplied = valid
	a.setLANResult(errs)
}

// setLANResult records the errors, logging them only when they change so the
// 15s re-push doesn't flood the journal. Caller holds lanMu.
func (a *agent) setLANResult(errs []string) {
	msg := strings.Join(errs, "; ")
	if msg != "" && msg != a.lanErr {
		log.Printf("lan access: %s", msg)
	}
	a.lanErr = msg
}

func (a *agent) lanStatus() *shared.LANAccessStatus {
	a.lanMu.Lock()
	defer a.lanMu.Unlock()
	return &shared.LANAccessStatus{IPs: append([]string{}, a.lanApplied...), Error: a.lanErr, Problems: lanaccess.Problems()}
}

// removeLANAccess drops the table on a clean shutdown: no agent, no LAN access.
// The saved list brings it back at the next start.
func (a *agent) removeLANAccess() {
	a.lanMu.Lock()
	defer a.lanMu.Unlock()
	if len(a.lanApplied) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := lanaccess.Apply(ctx, lanaccess.Config{}); err != nil {
		log.Printf("lan access: remove: %v", err)
	}
}

func (a *agent) handleLANAccess(w http.ResponseWriter, r *http.Request) {
	var ips []string
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&ips); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	a.applyLANAccess(ips)
	a.saveState()
	writeJSON(w, a.lanStatus())
}
