package main

import (
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"

	"vpnguard/adapters/linuxflow"
	"vpnguard/contracts/classification"
	"vpnguard/internal/core/routing"
)

// Identity of the host-attested namespace and its immutable path inventory.
// The host restricts each export to one ingress, profile and zone.
type linuxOrigin struct {
	NetNS     uint64
	Zone      uint16
	Ingress   string
	Marks     map[uint32]routing.Target
	WireGuard map[string]linuxflow.Peer
}

// A persistent NEW-event tracker must supply instance identity. Neither
// a conntrack ID nor a five-tuple can distinguish reuse on its own.
type lifetime struct {
	Serial    uint64
	StartedMS int64
	Tuple     classification.Tuple
}

type linuxInput struct {
	Origin           linuxOrigin
	Fence            routing.Fence
	Sequence         uint64
	Seen             int64
	Complete         bool
	Conntrack        string
	Generations      map[uint32]lifetime
	LatestHandshakes string
	Journal          *eventJournal `json:",omitempty"`
}

type linuxReader struct {
	feed                    io.Reader
	config                  *linuxflow.FeedConfig
	initialized, observed19 bool
	origin                  *linuxOrigin
	live                    map[uint32]lifetime
	bySerial                map[uint64]uint32
	byTuple                 map[classification.Tuple]uint64
	seen                    int64
	journal                 journalState
	latest                  map[linuxflow.Peer]int64
}

func (r *linuxReader) normalize(e *envelope) error {
	l := e.Linux
	if r.initialized && ((l == nil) != (r.origin == nil) || e.Observed19 != r.observed19) {
		return routing.ErrScope
	}
	r.initialized, r.observed19 = true, e.Observed19
	if l == nil {
		return nil
	}
	s := &e.Snapshot
	src := l.Origin
	if !l.Complete || l.Fence != s.Policy.Fence || l.Sequence != s.Sequence || l.Seen != e.HealthSeen || l.Seen <= 0 || l.Seen > 1<<40 ||
		src.NetNS == 0 || src.Ingress != s.Ingress || s.Samples != nil || e.TunnelExits != nil {
		return routing.ErrScope
	}
	if old := r.origin; old != nil && (old.NetNS != src.NetNS || old.Zone != src.Zone || old.Ingress != src.Ingress ||
		!maps.Equal(old.Marks, src.Marks) || !maps.Equal(old.WireGuard, src.WireGuard)) {
		return routing.ErrScope
	}
	if r.origin != nil && ((r.journal.stream != 0) != (l.Journal != nil) || l.Seen < r.seen) {
		return routing.ErrConflict
	}
	latest := maps.Clone(r.latest)
	if latest == nil {
		latest = map[linuxflow.Peer]int64{}
	}
	if err := prepareExits(e, l, latest); err != nil {
		return err
	}
	entries, err := linuxflow.Conntrack(l.Conntrack, src.Zone)
	if err != nil {
		return err
	}
	if len(s.Bindings) > 8192 || len(s.Witnesses) > len(entries) {
		return routing.ErrConflict
	}
	owners := make(map[netip.Addr]routing.Member)
	for _, b := range s.Bindings {
		if b.Member.Ingress == s.Ingress {
			owners[b.Source] = b.Member
		}
	}
	journal := r.journal
	if l.Journal != nil {
		journal, err = journal.advance(l, entries, owners)
		if err != nil {
			return err
		}
	}
	if len(entries) != len(l.Generations) {
		return routing.ErrConflict
	}
	live := make(map[uint64]uint32, len(entries))
	tuples := make(map[classification.Tuple]uint64, len(entries))
	for _, entry := range entries {
		t := entry.Tuple
		m, owned := owners[t.Source.Addr()]
		path, known := src.Marks[entry.Mark]
		if !owned || !known {
			return routing.ErrScope
		}
		g := l.Generations[entry.ID]
		if g.Serial == 0 || g.StartedMS <= 0 || g.StartedMS/1000 > l.Seen {
			return routing.ErrInvalid
		}
		if g.Tuple != t {
			return routing.ErrConflict
		}
		// A repeated ID may represent a later NEW, but changing a serial
		// must never revive the same connection after a rejected path.
		if prev, ok := r.live[entry.ID]; ok && prev != g && ((l.Journal == nil && g.StartedMS/1000 <= r.seen) || g.Serial <= prev.Serial) {
			return routing.ErrConflict
		}
		if prior, ok := r.byTuple[t]; ok && prior != g.Serial && (l.Journal == nil && g.StartedMS/1000 <= r.seen) {
			return routing.ErrConflict
		}
		tuples[t] = g.Serial
		if id, ok := r.bySerial[g.Serial]; ok && id != entry.ID {
			return routing.ErrConflict
		}
		if _, duplicate := live[g.Serial]; duplicate {
			return routing.ErrConflict
		}
		live[g.Serial] = entry.ID
		flow := routing.Flow{Member: m, Direction: "out", Protocol: t.Protocol, Src: t.Source.Addr(), Dst: t.Destination.Addr(), DstPort: t.Destination.Port()}
		conn := routing.Connection{ID: "ct-" + strconv.FormatUint(g.Serial, 10), SrcPort: t.Source.Port(), Flow: flow}
		s.Samples = append(s.Samples, routing.Sample{Serial: g.Serial, Observation: routing.ConnectionObservation{
			Connection: conn, Actual: path.Action, Exit: path.Exit, Seen: l.Seen, Until: l.Seen + int64(entry.Timeout),
		}})
	}
	// The classifier independently verifies client, tuple, mapping, serial,
	// and that the first observed packet belongs to this lifetime.
	for _, w := range s.Witnesses {
		if id, ok := live[w.Serial]; !ok || journal.flows[id].observationOnly || w.StartedMS != l.Generations[id].StartedMS {
			return routing.ErrConflict
		}
	}
	r.origin, r.live, r.bySerial = &src, l.Generations, live
	r.byTuple, r.seen = tuples, l.Seen
	r.journal, r.latest = journal, latest
	return nil
}

func prepareExits(e *envelope, l *linuxInput, latest map[linuxflow.Peer]int64) error {
	src := l.Origin
	if len(src.Marks) == 0 || len(src.Marks) > 2048 || len(src.WireGuard) > 1024 {
		return routing.ErrInvalid
	}
	known := map[string]bool{}
	for mark, t := range src.Marks {
		if mark == 0 || !t.ValidObservation() || t.Action == routing.Block {
			return routing.ErrInvalid
		}
		if t.Action == routing.Route {
			known[t.Exit] = true
		}
	}
	for name := range e.Snapshot.Active.Up {
		if !known[name] {
			return routing.ErrScope
		}
	}
	handshakes, err := linuxflow.Handshakes(l.LatestHandshakes, l.Seen)
	if err != nil {
		return err
	}
	peers := map[linuxflow.Peer]bool{}
	e.TunnelExits = slices.Sorted(maps.Keys(src.WireGuard))
	for _, exit := range e.TunnelExits {
		peer := src.WireGuard[exit]
		if !known[exit] || !peer.Valid() || peers[peer] {
			return routing.ErrConflict
		}
		peers[peer] = true
		// Zero or absent means unknown. Keep the high-water mark so that a
		// later snapshot cannot revive an earlier handshake after an outage.
		if ts := handshakes[peer]; ts != 0 {
			if ts < latest[peer] {
				return routing.ErrConflict
			}
			latest[peer] = ts
		}
		p, ok := e.Probes[exit]
		if !ok {
			continue
		}
		if p.Handshake != nil {
			return routing.ErrConflict
		}
		ts := handshakes[peer]
		p.Handshake = &ts
		e.Probes[exit] = p
	}
	return nil
}
