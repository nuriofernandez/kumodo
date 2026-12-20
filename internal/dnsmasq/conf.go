// Package dnsmasq manages "domain → IP" entries in the files of a dnsmasq
// conf-dir. It owns only address=/<domain>/<ip> lines: every other line
// (comments, other directives, files dropped by other tools) is kept verbatim
// and in place. It does not restart dnsmasq: a root-side systemd path unit does.
package dnsmasq

import (
	"net/netip"
	"slices"
	"strings"
)

type Entry struct {
	Domain string `json:"domain"`
	IP     string `json:"ip"`
}

func (e Entry) line() string { return "address=/" + e.Domain + "/" + e.IP }

// parseEntry reads one line as an entry. Only the canonical form we write
// counts (lowercase domain, canonical IP, no spaces), so re-writing an entry
// never changes a line the user didn't edit. Anything else, such as several
// domains or an NXDOMAIN address=/x/, is an other line.
func parseEntry(l string) (Entry, bool) {
	rest, ok := strings.CutPrefix(l, "address=/")
	if !ok {
		return Entry{}, false
	}
	domain, ip, ok := strings.Cut(rest, "/")
	if !ok || !validDomain(domain) {
		return Entry{}, false
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Zone() != "" || addr.String() != ip {
		return Entry{}, false
	}
	return Entry{Domain: domain, IP: ip}, true
}

// ignoreMarker on a line of its own (also as "# Kumodo@ignore") hides a file
// from Kumodo: it is not listed, written or deleted.
const ignoreMarker = "#Kumodo@ignore"

func ignored(lines []string) bool {
	return slices.ContainsFunc(lines, func(l string) bool {
		l = strings.TrimSpace(l)
		return l == ignoreMarker || l == "# Kumodo@ignore"
	})
}

func splitLines(content string) []string {
	if content == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(content, "\n"), "\n")
}

func joinLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func entriesOf(lines []string) []Entry {
	out := []Entry{}
	for _, l := range lines {
		if e, ok := parseEntry(l); ok {
			out = append(out, e)
		}
	}
	return out
}

// otherLines counts the lines we don't own. Blank lines don't count, so a
// file of entries and blanks can still be deleted.
func otherLines(lines []string) int {
	n := 0
	for _, l := range lines {
		if _, ok := parseEntry(l); !ok && strings.TrimSpace(l) != "" {
			n++
		}
	}
	return n
}

// setEntries makes the file's entries want. Lines of entries that stay are
// kept, so a comment above an entry stays with it. Removed entries' lines are
// reused, in order, for the new ones (an edit lands where the old value was);
// the rest are dropped. Remaining new entries go right after the last entry
// line, or at the end of a file that has none.
func setEntries(lines []string, want []Entry) []string {
	old := map[Entry]bool{}
	for _, l := range lines {
		if e, ok := parseEntry(l); ok {
			old[e] = true
		}
	}
	wanted := map[Entry]bool{}
	var added []string
	for _, e := range want {
		wanted[e] = true
		if !old[e] {
			added = append(added, e.line())
		}
	}

	out := make([]string, 0, len(lines)+len(added))
	at := -1
	for _, l := range lines {
		e, ok := parseEntry(l)
		switch {
		case !ok:
			out = append(out, l)
			continue
		case wanted[e]:
			out = append(out, l)
			delete(wanted, e) // a duplicate line of it is dropped
		case len(added) > 0:
			out = append(out, added[0])
			added = added[1:]
		default:
			continue
		}
		at = len(out)
	}
	if at < 0 {
		at = len(out)
	}
	return slices.Insert(out, at, added...)
}
