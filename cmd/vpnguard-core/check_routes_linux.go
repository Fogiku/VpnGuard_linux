//go:build corepilot

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"

	"vpnguard/internal/core/routing"
)

type routeCase struct {
	Index  int
	Flow   routing.Flow
	Action routing.Action
	RuleID string
}
type routeTrial struct {
	Profiles []routing.Candidate
	Cases    []routeCase
}

// Compile the whole set before comparing any decisions. No executor,
// persistence, or network access. Errors deliberately omit caller input.
func checkRoutes(ctx context.Context, in io.Reader, out io.Writer) error {
	const limit = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	var v routeTrial
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &v) != nil || len(v.Cases) == 0 || len(v.Cases) > 8192 {
		return errProfileCopy
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) {
		return errProfileCopy
	}
	set, err := routing.CompileProfiles(v.Profiles)
	if err != nil {
		return errProfileCopy
	}
	seen := make([]bool, len(v.Profiles))
	for _, c := range v.Cases {
		if ctx.Err() != nil || c.Index < 0 || c.Index >= len(seen) || (c.Action != routing.Block && c.Action != routing.Direct) {
			return errProfileCopy
		}
		d, err := set.Preview(v.Profiles[c.Index].Fence, c.Flow, nil)
		if err != nil || d.Action != c.Action || d.RuleID != c.RuleID || d.Exit != "" ||
			(c.RuleID == "" && d.Reason != routing.DefaultMatch) || (c.RuleID != "" && d.Reason != routing.RuleMatch) {
			return errProfileCopy
		}
		seen[c.Index] = true
	}
	for _, ok := range seen {
		if !ok {
			return errProfileCopy
		}
	}
	_, err = fmt.Fprintf(out, "vpnguard.route-copy.v1 %d %d %x\n", len(seen), len(v.Cases), sha256.Sum256(raw))
	return err
}
