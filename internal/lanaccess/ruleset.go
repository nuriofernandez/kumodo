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

// Config is the desired state. IPs must already be validated: they are
// written into the ruleset as is.
type Config struct {
	WGIface string   // interface VPN traffic arrives on, e.g. "wg0"
	IPs     []string // LAN devices VPN clients may reach
}

// Ruleset returns an nft script that atomically replaces the table.
// Declaring the table before deleting it makes the delete succeed whether or
// not the table already exists.
//
// The table stays loaded even with no device enabled: ip_forward is on for
// good, so without the drop every VPN client could reach the whole LAN.
// Nothing legitimate is forwarded in from the WireGuard interface: traffic
// from the gateway server to the agent is input, and masqueraded replies
// arrive on the LAN side.
func Ruleset(c Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table %s\ndelete table %s\n", Table, Table)
	ips := strings.Join(c.IPs, ", ")
	fmt.Fprintf(&b, "table %s {\n", Table)
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	if len(c.IPs) > 0 {
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr { %s } accept\n", c.WGIface, ips)
	}
	fmt.Fprintf(&b, "\t\tiifname %q drop\n", c.WGIface)
	b.WriteString("\t}\n")
	if len(c.IPs) > 0 {
		// Masquerade so LAN devices answer the home server, which has the route
		// back to the VPN, instead of their default gateway.
		b.WriteString("\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr { %s } masquerade\n", c.WGIface, ips)
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}
