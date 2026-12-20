package dnsmasq

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Leading dots are refused: dnsmasq skips dotfiles, and our temp files are dotfiles.
var nameRe = regexp.MustCompile(`^[a-z0-9_-][a-z0-9._-]*\.conf$`)

// ValidName reports whether name is a file this package may create or edit.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// validDomain checks hostname syntax: dot-separated labels of letters, digits
// and inner hyphens, lowercase. A single label ("nas") is fine.
func validDomain(d string) bool {
	if d == "" || len(d) > 253 {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// normalize trims, lowercases and validates the wanted entries, returning
// them in the canonical form parseEntry reads back.
func normalize(in []Entry) ([]Entry, error) {
	out := make([]Entry, 0, len(in))
	seen := map[Entry]bool{}
	for _, e := range in {
		d := strings.ToLower(strings.TrimSpace(e.Domain))
		if !validDomain(d) {
			return nil, fmt.Errorf("%w: invalid domain %q", ErrInvalid, e.Domain)
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(e.IP))
		if err != nil || addr.Zone() != "" {
			return nil, fmt.Errorf("%w: invalid IP %q", ErrInvalid, e.IP)
		}
		n := Entry{Domain: d, IP: addr.String()}
		if seen[n] {
			return nil, fmt.Errorf("%w: %s → %s is listed twice", ErrInvalid, n.Domain, n.IP)
		}
		seen[n] = true
		out = append(out, n)
	}
	return out, nil
}
