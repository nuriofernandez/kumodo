package main

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"wgforward/internal/shared"
)

type Rule struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Proto      string    `json:"proto"`
	PublicPort int       `json:"public_port"`
	TargetIP   string    `json:"target_ip"`
	TargetPort int       `json:"target_port"`
	TunnelPort int       `json:"tunnel_port"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
}

type SavedDevice struct {
	IP    string `json:"ip"`
	Name  string `json:"name"`
	Notes string `json:"notes,omitempty"`
}

type state struct {
	Rules     []Rule                 `json:"rules"`
	Devices   map[string]SavedDevice `json:"devices"`
	LANAccess []string               `json:"lan_access"` // device IPs VPN clients may reach
}

type Store struct {
	path         string
	reserved     map[int]bool
	tunLo, tunHi int

	mu sync.Mutex
	st state
}

func LoadStore(path string, reserved map[int]bool, tunLo, tunHi int) (*Store, error) {
	s := &Store{path: path, reserved: reserved, tunLo: tunLo, tunHi: tunHi}
	s.st.Devices = map[string]SavedDevice{}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(data, &s.st); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if s.st.Devices == nil {
			s.st.Devices = map[string]SavedDevice{}
		}
	}
	return s, nil
}

func (s *Store) save() error {
	data, _ := json.MarshalIndent(s.st, "", "  ")
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) Rules() []Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Rule(nil), s.st.Rules...)
	sort.Slice(out, func(i, j int) bool { return out[i].PublicPort < out[j].PublicPort })
	return out
}

func (s *Store) Devices() map[string]SavedDevice {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]SavedDevice, len(s.st.Devices))
	for k, v := range s.st.Devices {
		out[k] = v
	}
	return out
}

type validationError struct{ msg string }

func (e validationError) Error() string { return e.msg }

func invalid(format string, a ...any) error { return validationError{fmt.Sprintf(format, a...)} }

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// SaveRule creates (r.ID == "") or updates a rule after validating it.
func (s *Store) SaveRule(r Rule) (Rule, error) {
	r.Name = strings.TrimSpace(r.Name)
	r.TargetIP = strings.TrimSpace(r.TargetIP)
	if !shared.ValidProto(r.Proto) {
		return r, invalid("protocol must be tcp, udp or both")
	}
	// Public port 0 means no public listener: the forward is then only reachable
	// from the gateway server itself at agentWGIP:tunnel_port (e.g. for Caddy).
	if r.PublicPort < 0 || r.PublicPort > 65535 {
		return r, invalid("public port must be 1-65535, or empty for none")
	}
	if r.TargetPort < 1 || r.TargetPort > 65535 {
		return r, invalid("target port must be 1-65535")
	}
	if ip := net.ParseIP(r.TargetIP); ip == nil || ip.To4() == nil {
		return r, invalid("target must be an IPv4 address")
	}
	if r.PublicPort != 0 && s.reserved[r.PublicPort] {
		return r, invalid("public port %d is reserved", r.PublicPort)
	}
	if r.PublicPort != 0 && r.PublicPort >= s.tunLo && r.PublicPort <= s.tunHi {
		return r, invalid("public port %d is inside the tunnel port range %d-%d", r.PublicPort, s.tunLo, s.tunHi)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	usedTun := map[int]bool{}
	for i, o := range s.st.Rules {
		if o.ID == r.ID {
			idx = i
			continue
		}
		usedTun[o.TunnelPort] = true
		if r.PublicPort != 0 && o.PublicPort == r.PublicPort && shared.ProtosOverlap(o.Proto, r.Proto) {
			return r, invalid("public port %d/%s is already used by %q", r.PublicPort, r.Proto, o.Name)
		}
	}
	if r.ID != "" && idx < 0 {
		return r, errNotFound
	}
	if idx >= 0 {
		r.TunnelPort = s.st.Rules[idx].TunnelPort
		r.CreatedAt = s.st.Rules[idx].CreatedAt
	} else {
		r.ID = newID()
		r.CreatedAt = time.Now()
		r.TunnelPort = 0
		for p := s.tunLo; p <= s.tunHi; p++ {
			if !usedTun[p] {
				r.TunnelPort = p
				break
			}
		}
		if r.TunnelPort == 0 {
			return r, invalid("tunnel port range exhausted")
		}
	}
	if r.Name == "" {
		r.Name = fmt.Sprintf("%s %d", r.Proto, cmp.Or(r.PublicPort, r.TargetPort))
	}
	if idx >= 0 {
		s.st.Rules[idx] = r
	} else {
		s.st.Rules = append(s.st.Rules, r)
	}
	return r, s.save()
}

var errNotFound = errors.New("not found")

func (s *Store) DeleteRule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.st.Rules {
		if r.ID == id {
			s.st.Rules = append(s.st.Rules[:i], s.st.Rules[i+1:]...)
			return s.save()
		}
	}
	return errNotFound
}

func (s *Store) SaveDevice(d SavedDevice) error {
	if net.ParseIP(d.IP) == nil {
		return invalid("invalid ip")
	}
	d.Name, d.Notes = strings.TrimSpace(d.Name), strings.TrimSpace(d.Notes)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Devices[d.IP] = d
	return s.save()
}

func (s *Store) DeleteDevice(ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.st.Devices[ip]; !ok {
		return errNotFound
	}
	delete(s.st.Devices, ip)
	return s.save()
}

func (s *Store) LANAccess() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.st.LANAccess...)
}

// SetLANAccess enables or disables VPN access to one LAN device.
func (s *Store) SetLANAccess(ip string, enabled bool) error {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return invalid("invalid IPv4 address")
	}
	ip = parsed.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	list := slices.DeleteFunc(s.st.LANAccess, func(v string) bool { return v == ip })
	if enabled {
		list = append(list, ip)
	}
	s.st.LANAccess = list
	return s.save()
}
