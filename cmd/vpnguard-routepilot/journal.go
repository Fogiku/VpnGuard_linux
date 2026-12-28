package main

import (
	"maps"
	"net/netip"

	"vpnguard/adapters/linuxflow"
	"vpnguard/contracts/classification"
	"vpnguard/internal/core/routing"
)

// Number is the trusted collector's sequence after zone/ingress filtering.
// Multicast nlmsg_seq is usually zero and cannot detect dropped events.
type linuxEvent struct {
	Number  uint64
	AtMS    int64
	Message []byte
}

type eventJournal struct {
	Stream, Through uint64
	UntilMS         int64
	Overflow        bool
	Events          []linuxEvent
}

type trackedFlow struct {
	lifetime
	mark uint32
}

type journalState struct {
	stream, through, frame, highest uint64
	untilMS                         int64
	flows                           map[uint32]trackedFlow
}

// Start from an empty tracker. Replay its birth records before the first
// complete snapshot. NEW can precede ASSURED; do not emit such a connection
// until the trusted snapshot contains independent evidence for it.
func (old journalState) advance(l *linuxInput, rows []linuxflow.Entry, owners map[netip.Addr]routing.Member) (journalState, error) {
	j := l.Journal
	var invalid journalState
	if l.Generations != nil || j.Stream == 0 || j.Overflow || len(j.Events) > 4096 ||
		old.frame == ^uint64(0) || l.Sequence != old.frame+1 ||
		old.stream != 0 && old.stream != j.Stream ||
		j.UntilMS/1000 != l.Seen || j.UntilMS < old.untilMS ||
		j.Through < old.through || j.Through-old.through != uint64(len(j.Events)) {
		return invalid, routing.ErrConflict
	}
	next := old
	next.stream, next.frame, next.untilMS = j.Stream, l.Sequence, j.UntilMS
	next.flows = maps.Clone(old.flows)
	if next.flows == nil {
		next.flows = make(map[uint32]trackedFlow)
	}
	tuples := make(map[classification.Tuple]uint32, len(next.flows))
	for id, f := range next.flows {
		tuples[f.Tuple] = id
	}
	var last int64
	for _, ev := range j.Events {
		if ev.Number != next.through+1 || ev.AtMS <= old.untilMS || ev.AtMS < last || ev.AtMS > j.UntilMS {
			return invalid, routing.ErrConflict
		}
		n, err := linuxflow.ParseNotification(ev.Message, l.Origin.Zone)
		if err != nil {
			return invalid, err
		}
		if _, ok := owners[n.Tuple.Source.Addr()]; !ok {
			return invalid, routing.ErrScope
		}
		if _, ok := l.Origin.Marks[n.Mark]; n.Mark != 0 && !ok {
			return invalid, routing.ErrScope
		}
		f, exists := next.flows[n.ID]
		if n.Destroy {
			if !exists || f.Tuple != n.Tuple || n.Mark != 0 && f.mark != 0 && n.Mark != f.mark {
				return invalid, routing.ErrConflict
			}
			delete(next.flows, n.ID)
			delete(tuples, n.Tuple)
		} else {
			if exists || tuples[n.Tuple] != 0 || len(next.flows) >= 8192 {
				return invalid, routing.ErrConflict
			}
			next.flows[n.ID] = trackedFlow{lifetime: lifetime{Tuple: n.Tuple, StartedMS: ev.AtMS}, mark: n.Mark}
			tuples[n.Tuple] = n.ID
		}
		next.through, last = ev.Number, ev.AtMS
	}
	// Allocate serials in order of first ASSURED appearance. NEW order alone
	// would retire a slow handshake if another connection becomes ready first.
	generations := make(map[uint32]lifetime, len(rows))
	for _, row := range rows {
		f, ok := next.flows[row.ID]
		if !ok || f.Tuple != row.Tuple || f.mark != 0 && f.mark != row.Mark {
			return invalid, routing.ErrConflict
		}
		if f.Serial == 0 {
			next.highest++
			if next.highest == 0 {
				return invalid, routing.ErrConflict
			}
			f.Serial = next.highest
			f.mark = row.Mark
			next.flows[row.ID] = f
		}
		generations[row.ID] = f.lifetime
	}
	for id, f := range next.flows {
		if f.Serial != 0 && generations[id].Serial == 0 {
			return invalid, routing.ErrConflict
		}
	}
	l.Generations = generations
	return next, nil
}
