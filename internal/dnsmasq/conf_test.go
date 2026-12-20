package dnsmasq

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const mixed = `# managed by the access point tool
interface=wlan0
dhcp-range=192.168.1.50,192.168.1.150,12h

# NAS
address=/nas.home/192.168.1.10
address=/a.home/b.home/192.168.1.11
address=/printer.home/192.168.1.20
`

func TestParseKeepsOtherLines(t *testing.T) {
	lines := splitLines(mixed)
	if got := joinLines(lines); got != mixed {
		t.Fatalf("round trip changed the file:\n%s", got)
	}
	want := []Entry{{"nas.home", "192.168.1.10"}, {"printer.home", "192.168.1.20"}}
	if got := entriesOf(lines); !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	// comment, interface, dhcp-range, comment, the two-domain address line
	if n := otherLines(lines); n != 5 {
		t.Fatalf("other lines = %d, want 5", n)
	}
}

func TestParseEntry(t *testing.T) {
	cases := []struct {
		line string
		ok   bool
	}{
		{"address=/nas.home/192.168.1.10", true},
		{"address=/nas/fd00::1", true},
		{"address=/NAS.home/192.168.1.10", false},  // not canonical
		{"address=/nas.home/fd00::0001", false},    // not canonical
		{"address=/nas.home/", false},              // NXDOMAIN
		{"address=/#/0.0.0.0", false},              // wildcard
		{" address=/nas.home/192.168.1.10", false}, // leading space
		{"address=/-bad.home/192.168.1.10", false},
		{"server=/nas.home/192.168.1.1", false},
	}
	for _, c := range cases {
		if _, ok := parseEntry(c.line); ok != c.ok {
			t.Errorf("parseEntry(%q) ok = %v, want %v", c.line, ok, c.ok)
		}
	}
}

func TestIgnored(t *testing.T) {
	for content, want := range map[string]bool{
		"#Kumodo@ignore\naddress=/a.home/192.168.1.1\n":    true,
		"address=/a.home/192.168.1.1\n  #Kumodo@ignore \n": true,
		"# #Kumodo@ignore\n":                               false,
		"#Kumodo@ignored\n":                                false,
		"#kumodo@ignore\n":                                 false,
		mixed:                                              false,
	} {
		if got := ignored(splitLines(content)); got != want {
			t.Errorf("ignored(%q) = %v, want %v", content, got, want)
		}
	}
}

func TestSetEntries(t *testing.T) {
	cases := []struct {
		name, in string
		want     []Entry
		out      string
	}{
		{"new file", "", []Entry{{"a.home", "192.168.1.1"}}, "address=/a.home/192.168.1.1\n"},
		{"edit in place keeps comments", mixed,
			[]Entry{{"nas.home", "192.168.1.99"}, {"printer.home", "192.168.1.20"}},
			`# managed by the access point tool
interface=wlan0
dhcp-range=192.168.1.50,192.168.1.150,12h

# NAS
address=/nas.home/192.168.1.99
address=/a.home/b.home/192.168.1.11
address=/printer.home/192.168.1.20
`},
		{"remove one, other lines stay", mixed,
			[]Entry{{"printer.home", "192.168.1.20"}},
			`# managed by the access point tool
interface=wlan0
dhcp-range=192.168.1.50,192.168.1.150,12h

# NAS
address=/a.home/b.home/192.168.1.11
address=/printer.home/192.168.1.20
`},
		{"remove and add in one go reuses the line", "# a\naddress=/a.home/192.168.1.1\n# b\naddress=/b.home/192.168.1.2\n",
			[]Entry{{"c.home", "192.168.1.3"}, {"b.home", "192.168.1.2"}},
			"# a\naddress=/c.home/192.168.1.3\n# b\naddress=/b.home/192.168.1.2\n"},
		{"duplicate line is dropped", "address=/a.home/192.168.1.1\naddress=/a.home/192.168.1.1\n",
			[]Entry{{"a.home", "192.168.1.1"}}, "address=/a.home/192.168.1.1\n"},
		{"add goes after the last entry", "address=/a.home/192.168.1.1\n# end\n",
			[]Entry{{"a.home", "192.168.1.1"}, {"b.home", "192.168.1.2"}},
			"address=/a.home/192.168.1.1\naddress=/b.home/192.168.1.2\n# end\n"},
		{"add to a file without entries", "# only a comment",
			[]Entry{{"b.home", "192.168.1.2"}},
			"# only a comment\naddress=/b.home/192.168.1.2\n"},
		{"remove all", "address=/a.home/192.168.1.1\n# keep\n", nil, "# keep\n"},
	}
	for _, c := range cases {
		if got := joinLines(setEntries(splitLines(c.in), c.want)); got != c.out {
			t.Errorf("%s:\ngot:\n%s\nwant:\n%s", c.name, got, c.out)
		}
	}
}

func TestNormalize(t *testing.T) {
	got, err := normalize([]Entry{{" NAS.Home ", " 192.168.1.10 "}, {"nas.home", "FD00::1"}})
	want := []Entry{{"nas.home", "192.168.1.10"}, {"nas.home", "fd00::1"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("normalize = %v, %v", got, err)
	}
	for _, bad := range [][]Entry{
		{{"nas..home", "192.168.1.10"}},
		{{"nas_home", "192.168.1.10"}},
		{{"nas.home", "192.168.1.300"}},
		{{"nas.home", "fe80::1%eth0"}},
		{{"nas.home", "192.168.1.10"}, {"nas.home", "192.168.1.10"}},
	} {
		if _, err := normalize(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("normalize(%v) err = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestValidName(t *testing.T) {
	for name, ok := range map[string]bool{
		"local.conf": true, "home-lan_2.conf": true,
		".hidden.conf": false, "../x.conf": false, "x.conf.bak": false, "Local.conf": false, "x": false,
	} {
		if ValidName(name) != ok {
			t.Errorf("ValidName(%q) = %v", name, !ok)
		}
	}
}

func TestDir(t *testing.T) {
	dir := t.TempDir()
	d := NewDir(dir)

	// Create, then a second create of the same name conflicts
	f, err := d.Put("local.conf", "", []Entry{{"nas.home", "192.168.1.10"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Put("local.conf", "", nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("second create: %v", err)
	}

	// A stale hash conflicts; the current one writes
	os.WriteFile(filepath.Join(dir, "local.conf"), []byte("# hand edit\naddress=/nas.home/192.168.1.10\n"), 0o644)
	if _, err := d.Put("local.conf", f.Hash, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale hash: %v", err)
	}
	st := d.Status()
	if len(st.Files) != 1 || st.Files[0].OtherLines != 1 {
		t.Fatalf("status = %+v", st)
	}

	// A replaced file keeps its mode: it may be another tool's
	os.Chmod(filepath.Join(dir, "local.conf"), 0o640)
	if _, err := d.Put("local.conf", st.Files[0].Hash, []Entry{{"nas.home", "192.168.1.11"}}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "local.conf")); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640", fi.Mode().Perm())
	}

	// Other lines block delete; once they're gone it works, with the current hash only
	if err := d.Delete("local.conf", d.Status().Files[0].Hash); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete with other lines: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "local.conf"), []byte("address=/nas.home/192.168.1.10\n\n"), 0o644)
	if err := d.Delete("local.conf", f.Hash); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete with stale hash: %v", err)
	}
	if err := d.Delete("local.conf", d.Status().Files[0].Hash); err != nil {
		t.Fatal(err)
	}
	if err := d.Delete("local.conf", "gone"); err != nil {
		t.Fatalf("delete of a missing file: %v", err)
	}

	// A file marked #Kumodo@ignore is not listed, and never written or deleted
	ign := filepath.Join(dir, "ignored.conf")
	os.WriteFile(ign, []byte("#Kumodo@ignore\n"), 0o644)
	if st := d.Status(); len(st.Files) != 0 {
		t.Fatalf("ignored file listed: %+v", st)
	}
	if _, err := d.Put("ignored.conf", "", nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("put on ignored file: %v", err)
	}
	if err := d.Delete("ignored.conf", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete of ignored file: %v", err)
	}
	if b, _ := os.ReadFile(ign); string(b) != "#Kumodo@ignore\n" {
		t.Fatalf("ignored file changed: %q", b)
	}
	os.Remove(ign)

	// Symlinks are listed read-only and never written through
	target := filepath.Join(t.TempDir(), "target.conf")
	os.WriteFile(target, []byte("address=/x.home/192.168.1.1\n"), 0o644)
	os.Symlink(target, filepath.Join(dir, "link.conf"))
	if st := d.Status(); len(st.Files) != 1 || st.Files[0].ReadOnly == "" {
		t.Fatalf("symlink status = %+v", st)
	}
	if _, err := d.Put("link.conf", "x", nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("put through symlink: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "address=/x.home/192.168.1.1\n" {
		t.Fatalf("symlink target changed: %q", b)
	}
}
