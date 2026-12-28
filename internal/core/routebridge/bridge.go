// Package routebridge projects a trusted, single-profile tracker feed onto
// the isolated dual-stack Linux backend. It has no OS or wire entry point.
package routebridge

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"time"

	"vpnguard/internal/core/routing"
	"vpnguard/internal/executor/linux"
	"vpnguard/internal/netapi"
)

// Binding is the host's authoritative address assignment for this watch.
// Restart the watch on reassignment, owner or classifier change.
type Binding struct {
	Member routing.Member
	Source netip.Addr
}

// Evidence is supplied by the host after authenticating the classifier.
// Connection carries the class plus the complete original-direction tuple.
// A producer name alone is not authentication.
type Evidence struct {
	Producer    string
	Fence       routing.Fence
	Serial      uint64
	Connection  routing.Connection
	Seen, Until int64
}

// Input transfers a full frame and its optional classification evidence.
// Tracker-provided class labels are ignored.
type Input struct {
	Frame   routing.Frame
	Classes []Evidence
}

// Update is a complete replacement. DenyAll requires retaining a deny guard
// and revoking all old permits, including on reset. Never install a zero
// program, merge with wildcard rules, or use compensation as a deny guard.
type Update struct {
	Review   routing.ReviewBatch
	Program  linux.Program
	DenyAll  bool
	Findings map[string]Finding // classifier result at frame receipt, never authority
}

type source struct {
	ingress string
	addr    netip.Addr
}

type snapshot struct {
	frame    routing.Frame
	observed map[string]routing.Sample
	findings map[string]Finding
}

func bind(input Input, producer string, owners map[source]routing.Member, now int64) (snapshot, error) {
	f := input.Frame
	if len(f.Samples) > 4096 || len(input.Classes) > len(f.Samples) {
		return snapshot{}, routing.ErrInvalid
	}
	classes := make(map[uint64]Evidence, len(input.Classes))
	for _, e := range input.Classes {
		if e.Producer != producer || e.Fence != f.Active.Fence {
			return snapshot{}, routing.ErrScope
		}
		if e.Seen <= 0 || e.Seen > now || e.Until <= now {
			return snapshot{}, routing.ErrStale
		}
		if e.Connection.Flow.Class == "" || len(e.Connection.Flow.Class) > 64 || e.Serial == 0 {
			return snapshot{}, routing.ErrInvalid
		}
		if _, exists := classes[e.Serial]; exists {
			return snapshot{}, routing.ErrConflict
		}
		classes[e.Serial] = e
	}
	observed := make(map[string]routing.Sample, len(f.Samples))
	tuples := make(map[routing.Connection]bool, len(f.Samples))
	for i := range f.Samples {
		s := &f.Samples[i]
		o := &s.Observation
		c := o.Connection
		c.Flow.Class = ""
		m, ok := owners[source{c.Flow.Member.Ingress, c.Flow.Src}]
		if !ok || c.Flow.Member != m || c.Flow.Direction != "out" {
			return snapshot{}, routing.ErrScope
		}
		// Check even the observations that will later be denied. Otherwise
		// a Keep and a Stop for the same wire selector might permit both.
		key := c
		key.ID = ""
		if tuples[key] {
			return snapshot{}, routing.ErrConflict
		}
		tuples[key] = true
		if e, found := classes[s.Serial]; found {
			c.Flow.Class = e.Connection.Flow.Class
			if c != e.Connection {
				return snapshot{}, routing.ErrConflict
			}
			o.Until = min(o.Until, e.Until)
			delete(classes, s.Serial)
		}
		o.Connection = c
		observed[c.ID] = *s
	}
	if len(classes) != 0 {
		return snapshot{}, routing.ErrConflict
	}
	return snapshot{frame: f, observed: observed}, nil
}

func (s snapshot) project(b routing.ReviewBatch, now int64) (Update, error) {
	u := Update{Review: b, DenyAll: true}
	if b.Reset {
		return u, nil
	}
	u.Findings = s.findings
	a := s.frame.Active
	if b.Fence != a.Fence || b.Sequence != s.frame.Sequence || b.Digest == [32]byte{} {
		return Update{}, routing.ErrStale
	}
	var entries []linux.Entry
	var kept []routing.Sample
	for _, t := range b.Changes {
		if t.Change != routing.Keep {
			continue
		}
		v, ok := s.observed[t.ID]
		o := v.Observation
		c := o.Connection
		f := c.Flow
		if !ok || c.SrcPort == 0 || b.Next <= now || b.Next > min(o.Until, a.Until) {
			return Update{}, routing.ErrStale
		}
		// Confirm that the monitor result and the exact tuple projected
		// below still agree with the policy and the independently seen path.
		d, err := s.frame.Policies.PreviewAt(a.Fence, f, a.Up, now)
		if err != nil || d != t.Target || d.Action != o.Actual || d.Exit != o.Exit || t.Cause != nil {
			return Update{}, routing.ErrConflict
		}
		var path linux.Path
		switch {
		case d.Action == routing.Route && d.Exit == "a":
			path = linux.ExitA
		case d.Action == routing.Route && d.Exit == "b":
			path = linux.ExitB
		default:
			return Update{}, routing.ErrInvalid
		}
		kept = append(kept, v)
		entries = append(entries, linux.Entry{Ingress: "vg" + f.Member.Ingress, Source: f.Src, Destination: f.Dst, Protocol: f.Protocol, SourcePort: c.SrcPort, Port: f.DstPort, Path: path, Until: b.Next})
	}
	if len(entries) == 0 {
		return u, nil
	}
	// Review changes are sorted by ID. Include instance serials so reuse
	// of the very same five-tuple does not reuse an old program digest.
	body, err := json.Marshal([]any{"observed/v1", b.Digest, b.Fence, b.Sequence, kept})
	if err != nil {
		return Update{}, err
	}
	p, err := linux.Compile(sha256.Sum256(body), b.Fence.Epoch, b.Fence.Generation, netapi.Window{From: a.From, Until: a.Until}, entries)
	if err != nil {
		return Update{}, err
	}
	u.Program, u.DenyAll = p, false
	return u, nil
}

// Run serializes input validation, policy and deadline changes, and
// publication. The trusted consumer must enforce DenyAll, replace the
// complete set synchronously, and supply independent executor authority.
// Close or cancel to revoke the last set. Errors must leave the host closed.
func Run(ctx context.Context, owner routing.Fence, producer string, bindings []Binding, input <-chan Input, publish func(context.Context, Update) error) error {
	return run(ctx, owner, producer, bindings, input, func(raw Input, owners map[source]routing.Member, now int64) (snapshot, error) {
		return bind(raw, producer, owners, now)
	}, publish)
}

func run[T any](ctx context.Context, owner routing.Fence, producer string, bindings []Binding, input <-chan T, prepare func(T, map[source]routing.Member, int64) (snapshot, error), publish func(context.Context, Update) error) error {
	if publish == nil {
		return routing.ErrInvalid
	}
	owners, err := validateBindings(producer, bindings)
	if err != nil {
		return err
	}
	var current snapshot
	return routing.WatchPrepared(ctx, owner, input, func(raw T, now int64) (routing.Frame, error) {
		next, err := prepare(raw, owners, now)
		if err != nil {
			return routing.Frame{}, err
		}
		current = next
		return next.frame, nil
	}, func(ctx context.Context, b routing.ReviewBatch) error {
		u, err := current.project(b, time.Now().Unix())
		if err != nil {
			return err
		}
		return publish(ctx, u)
	})
}

func validateBindings(producer string, bindings []Binding) (map[source]routing.Member, error) {
	if producer == "" || len(producer) > 64 || len(bindings) == 0 || len(bindings) > 8192 {
		return nil, routing.ErrInvalid
	}
	owners := make(map[source]routing.Member, len(bindings))
	for _, b := range bindings {
		if (b.Member.Ingress != "lan" && b.Member.Ingress != "wg") || b.Member.Client == "" || !b.Source.IsGlobalUnicast() || b.Source.Zone() != "" || b.Source.Is4In6() {
			return nil, routing.ErrInvalid
		}
		key := source{b.Member.Ingress, b.Source}
		if _, exists := owners[key]; exists {
			return nil, routing.ErrConflict
		}
		owners[key] = b.Member
	}
	return owners, nil
}
