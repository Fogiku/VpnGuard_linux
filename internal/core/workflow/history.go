package workflow

import (
	"bytes"
	"context"
	"math"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/store"
)

type HistoryPage struct {
	Watermark uint64
	Entries   []config.Entry
}

// History is always scoped to this coordinator. The caller must authorize
// access on every page. Pass the last returned revision to advance from zero.
// Change.Plan.Diff reconstructs each field change with the normal preview rules.
func (c *Coordinator) History(ctx context.Context, after uint64, limit int) (HistoryPage, error) {
	if after > math.MaxInt64 {
		return HistoryPage{}, config.ErrInvalid
	}
	page, err := c.db.History(ctx, c.scope, int64(after), limit)
	if err != nil {
		return HistoryPage{}, err
	}
	out := HistoryPage{Watermark: uint64(page.Watermark)}
	for _, entry := range page.Entries {
		if !bytes.Equal(entry.Target, entry.Candidate) {
			return HistoryPage{}, store.ErrIntegrity
		}
		before, err := parseSettings(c.scope, entry.Previous)
		if err != nil {
			return HistoryPage{}, err
		}
		next, err := parseSettings(c.scope, entry.Target)
		if err != nil {
			return HistoryPage{}, err
		}
		base := uint64(entry.Revision - 1)
		manager, err := config.New(c.scope, config.Revision{Number: base, Settings: before})
		if err != nil {
			return HistoryPage{}, store.ErrIntegrity
		}
		plan, err := manager.Preview(config.Request{ExpectedRevision: base, Settings: next, Reason: entry.Reason})
		if err != nil {
			return HistoryPage{}, store.ErrIntegrity
		}
		out.Entries = append(out.Entries, config.Entry{
			Change:   config.Change{Plan: plan, Actor: entry.Actor, Reason: entry.Reason},
			Revision: uint64(entry.Revision), CommittedUTC: entry.CommittedUTC,
		})
	}
	return out, nil
}

// PreviewRestore uses only the settings from an earlier revision. A fresh
// command, authenticated actor, Start and successful Check are still required.
func (c *Coordinator) PreviewRestore(ctx context.Context, source, expected uint64, reason string) (config.Request, config.Plan, error) {
	if source >= expected {
		return config.Request{}, config.Plan{}, config.ErrConflict
	}
	// The first committed checkpoint contains the verified baseline.
	page, err := c.History(ctx, max(source, 1)-1, 1)
	if err != nil {
		return config.Request{}, config.Plan{}, err
	}
	if page.Watermark != expected || len(page.Entries) != 1 {
		return config.Request{}, config.Plan{}, config.ErrConflict
	}
	old := page.Entries[0].Change.Plan
	settings := old.Next
	if source == 0 {
		settings = old.Base.Settings
	}
	req := config.Request{ExpectedRevision: expected, Settings: settings, Reason: reason}
	plan, err := c.Preview(req)
	if err != nil {
		return config.Request{}, config.Plan{}, err
	}
	return req, plan, nil
}
