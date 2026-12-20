package lanaccess

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Apply loads the ruleset for c with `nft -f -`, in one transaction: on error
// the previous table stays in place untouched.
func Apply(ctx context.Context, c Config) error {
	if _, err := exec.LookPath("nft"); err != nil {
		if len(c.IPs) == 0 {
			return nil // nothing to load; Problems reports the missing nft
		}
		return errors.New("nft not found: install nftables")
	}
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(Ruleset(c))
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %v: %s", err, strings.TrimSpace(out.String()))
	}
	return nil
}
