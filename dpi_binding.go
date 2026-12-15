package main

import (
	"fmt"
	"time"
	"vpnguard/internal/flowml"
)

// A heartbeat is decoded into a fresh frame, then published once. Readers
// retain the immutable slice even after the session replaces its current frame.
type dpiBoundary struct {
	Frame flowEventFrame
	At    time.Time
}

func (s *flowEventSession) dpiBoundary() (dpiBoundary, error) {
	if s == nil {
		return dpiBoundary{}, fmt.Errorf("events disabled")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.boundaryLocked()
}
func (s *flowEventSession) boundaryLocked() (dpiBoundary, error) {
	cutoff := time.Unix(0, s.frame.DrainedAtNs)
	if s.failed || s.frame.Epoch == "" || cutoff.After(s.last) || time.Since(cutoff) > 4*time.Second {
		return dpiBoundary{}, fmt.Errorf("event continuity unavailable")
	}
	return dpiBoundary{Frame: s.frame, At: cutoff}, nil
}

type dpiBinding struct {
	Epoch, Generation string
	Observation       dpiObservation
}

// Each observed tuple must be unique in both event frames. Index the small
// capture once instead of scanning two complete frames per observation.
func bindDPIBatch(observed []dpiObservation, c dpiCapture, before, after dpiBoundary) map[string]dpiBinding {
	if len(observed) == 0 || before.Frame.Epoch == "" || before.Frame.Epoch != after.Frame.Epoch || before.At.After(c.Start) || after.At.Before(c.End) || c.End.Before(c.Start) || c.End.Sub(c.Start) > 3*time.Second || c.Start.Sub(before.At) > 4*time.Second || after.At.Sub(c.End) > 4*time.Second || !c.GuessDisabled || c.Version != "4.2.0" {
		return nil
	}
	type pair struct{ first, last *flowLifetime }
	matches := make([]pair, len(observed))
	candidates := make(map[dpiTuple]*pair, len(observed))
	for i, d := range observed {
		key := originalTuple(d.Flow)
		if _, duplicate := candidates[key]; duplicate {
			return nil
		}
		candidates[key] = &matches[i]
	}
	for side, frame := range []flowEventFrame{before.Frame, after.Frame} {
		for j := range frame.Rows {
			life := &frame.Rows[j]
			key := originalTuple(life.Row)
			m := candidates[key]
			if m == nil {
				continue
			}
			target := &m.first
			if side == 1 {
				target = &m.last
			}
			if *target != nil {
				// A CSV row has no zone. Never select one of several matches.
				delete(candidates, key)
				*m = pair{}
				continue
			}
			*target = life
		}
	}
	var sequence map[string]flowml.Context
	bindings := make(map[string]dpiBinding, len(observed))
	for i, d := range observed {
		a, b := matches[i].first, matches[i].last
		if a == nil || b == nil || d.Source != c.Source || d.First.Before(c.Start) || d.Last.After(c.End) || d.Last.Before(d.First) || !d.matches(a.Row, c.Start, c.End) {
			continue
		}
		if a.Generation == "" || a.Generation != b.Generation || a.Row.ConntrackID == nil || b.Row.ConntrackID == nil || *a.Row.ConntrackID != *b.Row.ConntrackID || a.Row.Zone != b.Row.Zone || a.ObservedNewAt != b.ObservedNewAt || a.ObservedNewAt > float64(c.Start.UnixNano())/1e9 {
			continue
		}
		if d.features != nil {
			if sequence == nil {
				sequence = connectionContexts(before.Frame.Rows)
			}
			f := *d.features
			f.Context = sequence[a.Generation]
			d.features = &f
		}
		bindings[a.Generation] = dpiBinding{Epoch: before.Frame.Epoch, Generation: a.Generation, Observation: d}
	}
	return bindings
}

// Labels apply to the generation observed on both sides of the sample.
// Recheck the current frame after the snapshot, including zone and original tuple.
type dpiTuple struct {
	Protocol, Source, Destination string
	SourcePort, DestinationPort   int
}

func originalTuple(r flowRow) dpiTuple {
	return dpiTuple{r.Protocol, r.Source, r.Destination, r.SourcePort, r.DestinationPort}
}

type dpiRowKey struct {
	ID   uint32
	Zone uint16
	dpiTuple
}

func dpiKey(r flowRow) dpiRowKey {
	return dpiRowKey{*r.ConntrackID, r.Zone, originalTuple(r)}
}

func (m *flowModule) snapshotLabels() map[dpiRowKey]dpiObservation {
	if len(m.bindings) == 0 || m.at.IsZero() || m.truncated {
		return nil
	}
	current, err := m.events.dpiBoundary()
	if err != nil || current.At.Before(m.at) {
		return nil
	}
	// The DPI export has no zone. Suppress tuples duplicated in the full snapshot.
	counts := make(map[dpiTuple]int, len(m.bindings))
	for _, b := range m.bindings {
		counts[originalTuple(b.Observation.Flow)] = 0
	}
	for _, r := range m.rows {
		key := originalTuple(r)
		if _, candidate := counts[key]; candidate {
			counts[key]++
		}
	}
	wgIface := wgMod.iface()
	labels := make(map[dpiRowKey]dpiObservation, len(m.bindings))
	for i := range current.Frame.Rows {
		life := &current.Frame.Rows[i]
		b, ok := m.bindings[life.Generation]
		if ok && b.Epoch == current.Frame.Epoch && life.Row.ConntrackID != nil && originalTuple(b.Observation.Flow) == originalTuple(life.Row) && counts[originalTuple(life.Row)] == 1 && (b.Observation.Source == wgIface || m.sampleInterface != "" && b.Observation.Source == m.sampleInterface) {
			b.Observation.generation = b.Epoch + "/" + b.Generation
			labels[dpiKey(life.Row)] = b.Observation
		}
	}
	return labels
}
