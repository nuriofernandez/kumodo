package discovery

import "testing"

func TestParseProcARP(t *testing.T) {
	in := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         AA:bb:cc:dd:ee:01     *        eth0
192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.60     0x1         0x6         aa:bb:cc:dd:ee:02     *        eth0
`
	got := parseProcARP(in)
	if len(got) != 2 || got[0].IP != "192.168.1.1" || got[0].MAC != "aa:bb:cc:dd:ee:01" || got[1].IP != "192.168.1.60" {
		t.Fatalf("unexpected: %+v", got)
	}
}

func TestParseArpAn(t *testing.T) {
	in := `? (192.168.1.1) at aa:bb:cc:dd:ee:1 on en0 ifscope [ethernet]
? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
`
	got := parseArpAn(in)
	if len(got) != 1 || got[0].IP != "192.168.1.1" || got[0].Iface != "en0" {
		t.Fatalf("unexpected: %+v", got)
	}
}
