package lanaccess

import "testing"

func TestRuleset(t *testing.T) {
	tests := []struct {
		name string
		c    Config
		want string
	}{
		{
			name: "empty drops everything from the VPN",
			c:    Config{WGIface: "wg0"},
			want: `table inet wgforward
delete table inet wgforward
table inet wgforward {
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "wg0" drop
	}
}
`,
		},
		{
			name: "enabled devices",
			c:    Config{WGIface: "wg1", IPs: []string{"192.168.1.10", "192.168.1.20"}},
			want: `table inet wgforward
delete table inet wgforward
table inet wgforward {
	chain forward {
		type filter hook forward priority filter; policy accept;
		iifname "wg1" ip daddr { 192.168.1.10, 192.168.1.20 } accept
		iifname "wg1" drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		iifname "wg1" ip daddr { 192.168.1.10, 192.168.1.20 } masquerade
	}
}
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Ruleset(tt.c); got != tt.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tt.want)
			}
		})
	}
}
