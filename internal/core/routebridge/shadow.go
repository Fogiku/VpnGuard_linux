package routebridge

import (
	"context"
	"slices"
	"time"

	"vpnguard/internal/core/routing"
)

const healthTTL = 10

// ShadowFrame binds an independent snapshot of exit liveness (Active.Up)
// to the same trusted observation as the tracker. HealthSeen is in Unix
// seconds. Missing exits remain down. The tracker, not CSV, identifies
// Actual and Exit as observations of a 1.9 host when Observed19 is set.
type ShadowFrame struct {
	Classified
	HealthSeen  int64
	Observed19  bool
	TunnelExits []string
	Probes      map[string]TunnelProbe
}

type ShadowDecision struct {
	ID             string
	Classification Finding
	Change         routing.Change
	Target         routing.Decision
	Cause          string         `json:",omitempty"`
	Against19      string         `json:",omitempty"`
	ObservedAction routing.Action `json:",omitempty"`
	ObservedExit   string         `json:",omitempty"`
}

type ShadowReport struct {
	Shadow, DenyAll, Reset bool
	Sequence               uint64
	Next                   int64
	Decisions              []ShadowDecision
	Tunnels                map[string]string `json:",omitempty"`
	HealthUntil            int64             `json:",omitempty"`
	TunnelChanges          map[string]string `json:",omitempty"`
}

// RunShadow retains the tracker's serial watermark and pin lifetimes across
// exports. Unlike the executor bridge this path has no program or write
// capability, and can compare direct and arbitrary named routes as well.
func RunShadow(ctx context.Context, owner routing.Fence, producer, ingress string, bindings []Binding, table []Mapping, in <-chan ShadowFrame, publish func(context.Context, ShadowReport) error) error {
	if publish == nil {
		return routing.ErrInvalid
	}
	c, err := newClassifier(producer, ingress, table)
	if err != nil {
		return err
	}
	owners, err := validateBindings(producer, bindings)
	if err != nil {
		return err
	}
	var current snapshot
	var compare bool
	var lastHealth int64
	var exits []string
	var health, changes map[string]string
	return routing.WatchPrepared(ctx, owner, in, func(raw ShadowFrame, now int64) (routing.Frame, error) {
		if raw.HealthSeen <= 0 || raw.HealthSeen > now || raw.HealthSeen < lastHealth || now-raw.HealthSeen >= healthTTL {
			return routing.Frame{}, routing.ErrStale
		}
		if len(raw.Frame.Samples) > 4096 || len(raw.TunnelExits) > 1024 {
			return routing.Frame{}, routing.ErrInvalid
		}
		if lastHealth == 0 {
			exits = slices.Clone(raw.TunnelExits)
		} else if !slices.Equal(raw.TunnelExits, exits) {
			return routing.Frame{}, routing.ErrScope
		}
		states, err := restrictTunnels(exits, raw.Probes, raw.Frame.Active.Up, raw.HealthSeen)
		if err != nil {
			return routing.Frame{}, err
		}
		for i := range raw.Frame.Samples {
			o := &raw.Frame.Samples[i].Observation
			o.Until = min(o.Until, raw.HealthSeen+healthTTL)
			if raw.Observed19 && !(routing.Target{Action: o.Actual, Exit: o.Exit}).ValidObservation() {
				return routing.Frame{}, routing.ErrInvalid
			}
		}
		next, err := c.prepare(raw.Classified, owners, now)
		if err != nil {
			return routing.Frame{}, err
		}
		changes = make(map[string]string)
		if now < lastHealth+healthTTL {
			for exit, nextState := range states {
				if health[exit] == "ready" && nextState != "ready" {
					changes[exit] = "lost"
				} else if health[exit] != "ready" && nextState == "ready" {
					changes[exit] = "recovered"
				}
			}
		}
		current, compare, lastHealth, health = next, raw.Observed19, raw.HealthSeen, states
		return current.frame, nil
	}, func(ctx context.Context, b routing.ReviewBatch) error {
		r := ShadowReport{Shadow: true, DenyAll: true, Reset: b.Reset, Sequence: b.Sequence, Next: b.Next}
		now := time.Now().Unix()
		if !b.Reset && len(health) > 0 && now < lastHealth+healthTTL {
			r.Tunnels = health
			r.TunnelChanges, changes = changes, nil
			r.HealthUntil = lastHealth + healthTTL
		}
		for _, t := range b.Changes {
			d := ShadowDecision{ID: t.ID, Classification: current.findings[t.ID], Change: t.Change, Target: t.Target}
			if v, ok := current.observed[t.ID]; ok {
				o := v.Observation
				if now >= o.Seen && now < o.Until && (routing.Target{Action: o.Actual, Exit: o.Exit}).ValidObservation() {
					d.ObservedAction, d.ObservedExit = o.Actual, o.Exit
				}
			}
			if t.Cause != nil {
				d.Cause = t.Cause.Error()
			}
			if t.Change == routing.Keep {
				if b.Next <= now {
					return routing.ErrStale
				}
				r.DenyAll = false
			}
			if compare {
				d.Against19 = "unavailable"
				if v, ok := current.observed[t.ID]; ok && now < v.Observation.Until && (t.Cause == nil || t.Cause == routing.ErrConflict && t.Target.Reason != "") {
					o := v.Observation
					switch {
					case t.Target.Reason == routing.PendingClass || t.Target.Reason == routing.PendingDNS:
						d.Against19 = "pending"
					case t.Target.Action == o.Actual && t.Target.Exit == o.Exit:
						d.Against19 = "same"
					default:
						d.Against19 = "different"
					}
				}
			}
			r.Decisions = append(r.Decisions, d)
		}
		return publish(ctx, r)
	})
}
