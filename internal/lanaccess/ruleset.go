// Package lanaccess lets VPN clients reach chosen LAN devices through this
// machine with kernel routing. It owns exactly one nftables table and rewrites
// it whole on every change; it never reads or touches any other table, so the
// host firewall stays the operator's business.
package lanaccess

import (
	"fmt"
	"strings"
)

// Table is the only nftables table this package manages.
const Table = "inet wgforward"

// Config is the desired state. IPs and LANs must already be validated: they
// are written into the ruleset as is.
type Config struct {
	WGIface string   // interface VPN traffic arrives on, e.g. "wg0"
	LANs    []string // LAN subnets (CIDR); VPN traffic to anything else in them is dropped
	IPs     []string // LAN devices VPN clients may reach
}

// Ruleset returns an nft script that atomically replaces the table, or only
// removes it when no device is enabled. Declaring the table before deleting
// it makes the delete succeed whether or not the table already exists.
func Ruleset(c Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table %s\ndelete table %s\n", Table, Table)
	if len(c.IPs) == 0 {
		return b.String()
	}
	ips := strings.Join(c.IPs, ", ")
	fmt.Fprintf(&b, "table %s {\n", Table)
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname %q ip daddr { %s } accept\n", c.WGIface, ips)
	if len(c.LANs) > 0 {
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr { %s } drop\n", c.WGIface, strings.Join(c.LANs, ", "))
	}
	b.WriteString("\t}\n")
	// Masquerade so LAN devices answer the home server, which has the route
	// back to the VPN, instead of their default gateway.
	b.WriteString("\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname %q ip daddr { %s } masquerade\n", c.WGIface, ips)
	b.WriteString("\t}\n}\n")
	return b.String()
}
