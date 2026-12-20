// Package shared holds the types exchanged between the gateway server and the
// home agent.
package shared

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"time"
)

const Version = "0.1.0"

const (
	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"
	ProtoBoth = "both"
)

func ValidProto(p string) bool { return p == ProtoTCP || p == ProtoUDP || p == ProtoBoth }

// ProtosOverlap reports whether two proto values share a transport, i.e.
// whether they would collide on the same port number.
func ProtosOverlap(a, b string) bool { return a == b || a == ProtoBoth || b == ProtoBoth }

// Route is what the home agent needs to know about a rule: listen on
// TunnelPort (on its WireGuard address) and forward to TargetIP:TargetPort.
type Route struct {
	ID         string `json:"id"`
	Proto      string `json:"proto"`
	TunnelPort int    `json:"tunnel_port"`
	TargetIP   string `json:"target_ip"`
	TargetPort int    `json:"target_port"`
}

type Stats struct {
	Active   int64 `json:"active"`
	Total    int64 `json:"total"`
	BytesIn  int64 `json:"bytes_in"`
	BytesOut int64 `json:"bytes_out"`
}

type RouteStatus struct {
	ID    string `json:"id"`
	Error string `json:"error,omitempty"`
	Stats Stats  `json:"stats"`
}

type Device struct {
	IP       string    `json:"ip"`
	MAC      string    `json:"mac,omitempty"`
	Hostname string    `json:"hostname,omitempty"`
	Iface    string    `json:"iface,omitempty"`
	Online   bool      `json:"online"`
	Self     bool      `json:"self,omitempty"`
	LastSeen time.Time `json:"last_seen"`

	// Open TCP ports found by the agent's port scans.
	Ports        []int     `json:"ports,omitempty"`
	PortsScanned time.Time `json:"ports_scanned"` // last scan of any kind
	FullScan     time.Time `json:"full_scan"`     // last full 1-65535 scan
}

// PortScanRequest asks the agent to scan one device. Full scans all 65535
// ports; otherwise only the common ports are probed.
type PortScanRequest struct {
	IP   string `json:"ip"`
	Full bool   `json:"full"`
}

type AgentStatus struct {
	Name     string        `json:"name"`     // display name (WGF_NAME or short hostname)
	Hostname string        `json:"hostname"` // full OS hostname
	Version  string        `json:"version"`
	Started  time.Time     `json:"started"`
	Subnets  []string      `json:"subnets"`
	LastScan time.Time     `json:"last_scan"`
	Routes   []RouteStatus `json:"routes"`

	// Nil from agents that predate LAN access.
	LANAccess *LANAccessStatus `json:"lan_access,omitempty"`
}

// LANAccessStatus is the agent's kernel routing from VPN clients to LAN
// devices (PUT /api/lan-access with the full list of device IPs).
type LANAccessStatus struct {
	IPs      []string `json:"ips"`                // in the live nftables table
	Error    string   `json:"error,omitempty"`    // last apply failure or rejected IPs
	Problems []string `json:"problems,omitempty"` // unmet host requirements
}

type ProbeRequest struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type ProbeResult struct {
	OK        bool    `json:"ok"`
	Error     string  `json:"error,omitempty"`
	LatencyMs float64 `json:"latency_ms"`
}

// CheckBearer validates an "Authorization: Bearer <token>" header in constant time.
func CheckBearer(r *http.Request, token string) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}
