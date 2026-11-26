// Package discovery finds devices on the local LAN using the kernel ARP
// table, optionally populated by a quick connect sweep of each subnet.
package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Subnet struct {
	Iface string
	IP    net.IP     // our address on this subnet
	Net   *net.IPNet // network
}

type Neighbor struct {
	IP, MAC, Iface string
}

var skipPrefixes = []string{"wg", "docker", "br-", "veth", "virbr", "tailscale", "tun", "utun", "tap", "lxc", "cni", "flannel", "kube", "zt", "podman"}

// LocalSubnets returns private IPv4 subnets on physical-looking interfaces.
func LocalSubnets() []Subnet {
	var out []Subnet
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		if hasAnyPrefix(ifc.Name, skipPrefixes) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipn.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() {
				continue
			}
			ones, bits := ipn.Mask.Size()
			if bits != 32 || ones < 16 || ones > 30 {
				continue
			}
			out = append(out, Subnet{Iface: ifc.Name, IP: ip4, Net: &net.IPNet{IP: ip4.Mask(ipn.Mask), Mask: ipn.Mask}})
		}
	}
	return out
}

// ParseSubnets parses a comma-separated CIDR list, attaching our own address
// on each subnet when one of the local interfaces is inside it.
func ParseSubnets(list string) ([]Subnet, error) {
	local := LocalSubnets()
	var out []Subnet
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, err
		}
		sub := Subnet{Net: n}
		for _, l := range local {
			if n.Contains(l.IP) {
				sub.IP, sub.Iface = l.IP, l.Iface
			}
		}
		out = append(out, sub)
	}
	return out, nil
}

func hasAnyPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// Neighbors returns resolved entries from the ARP table.
func Neighbors() ([]Neighbor, error) {
	if data, err := os.ReadFile("/proc/net/arp"); err == nil {
		return parseProcARP(string(data)), nil
	}
	out, err := exec.Command("arp", "-an").Output() // macOS / BSD fallback
	if err != nil {
		return nil, err
	}
	return parseArpAn(string(out)), nil
}

func parseProcARP(s string) []Neighbor {
	var out []Neighbor
	for i, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 6 {
			continue
		}
		flags, _ := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if flags&0x2 == 0 || f[3] == "00:00:00:00:00:00" {
			continue // incomplete
		}
		out = append(out, Neighbor{IP: f[0], MAC: strings.ToLower(f[3]), Iface: f[5]})
	}
	return out
}

var arpAnRe = regexp.MustCompile(`\(([0-9.]+)\) at ([0-9a-fA-F:]+) on (\S+)`)

func parseArpAn(s string) []Neighbor {
	var out []Neighbor
	for _, m := range arpAnRe.FindAllStringSubmatch(s, -1) {
		if m[2] == "ff:ff:ff:ff:ff:ff" {
			continue
		}
		out = append(out, Neighbor{IP: m[1], MAC: strings.ToLower(m[2]), Iface: m[3]})
	}
	return out
}

// Sweep sends a TCP SYN to every host in the subnets so that the kernel
// performs ARP resolution for each of them. Results land in the ARP table.
func Sweep(ctx context.Context, subnets []Subnet) {
	const maxHosts = 4096
	sem := make(chan struct{}, 256)
	var wg sync.WaitGroup
	d := net.Dialer{Timeout: 700 * time.Millisecond}
	for _, sn := range subnets {
		ones, _ := sn.Net.Mask.Size()
		size := uint32(1) << (32 - ones)
		if size > maxHosts {
			continue
		}
		base := binary.BigEndian.Uint32(sn.Net.IP.To4())
		for i := uint32(1); i < size-1; i++ {
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, base+i)
			if ip.Equal(sn.IP) {
				continue
			}
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				if c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), "9")); err == nil {
					c.Close()
				}
			}()
		}
	}
	wg.Wait()
}

// ReverseLookup returns the PTR name for ip, or "".
func ReverseLookup(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}
