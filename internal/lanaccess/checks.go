package lanaccess

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

const capNetAdmin = 12

// Problems lists the unmet host requirements, in words an operator can act on.
func Problems() []string {
	if runtime.GOOS != "linux" {
		return []string{"needs Linux with nftables (this is " + runtime.GOOS + ")"}
	}
	var out []string
	if _, err := exec.LookPath("nft"); err != nil {
		out = append(out, "nft not found: install nftables")
	}
	if v, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(v)) != "1" {
		out = append(out, "net.ipv4.ip_forward is off: run make home-install, or sysctl -w net.ipv4.ip_forward=1")
	}
	if !hasCap(capNetAdmin) {
		out = append(out, "missing CAP_NET_ADMIN: reinstall the wgf-home unit (make home-install)")
	}
	return out
}

func hasCap(bit uint) bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		hex, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(hex), 16, 64)
		return err == nil && v&(1<<bit) != 0
	}
	return false
}

// IfaceOf returns the name of the interface that holds ip: the WireGuard
// interface when given the agent's WireGuard address.
func IfaceOf(ip net.IP) (string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return ifc.Name, nil
			}
		}
	}
	return "", errors.New("no interface has " + ip.String())
}
