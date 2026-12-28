package routebridge

import (
	"context"
	"net/netip"
	"time"

	"vpnguard/contracts/classification"
	"vpnguard/internal/core/routing"
)

// Mapping is an operator-controlled exact pair. Prefix and substring matches
// are deliberately unsupported (HTTP is not the same as HTTP.YouTube).
type Mapping struct{ ProtocolID, Label, Class string }

// Witness comes from an independent trusted classifier and the connection
// tracker, never from CSV. StartedMS is the birth of this connection instance.
// ConfirmedMS is the last time the tracker checked both identity and class.
type Witness struct {
	Serial                 uint64
	Connection             routing.Connection
	StartedMS, ConfirmedMS int64
}

// Classified is a complete snapshot for one ingress. The capture runner
// independently stamps Fence and Sequence when the collection is requested.
// Only the host may populate Witnesses or supply the mapping table.
type Classified struct {
	Frame     routing.Frame
	Fence     routing.Fence
	Sequence  uint64
	Batch     classification.Batch
	Witnesses []Witness
}

type Finding string

const (
	Missing     Finding = "no_exact_tuple"
	Unknown     Finding = "unknown"
	Unmapped    Finding = "unmapped"
	Unconfirmed Finding = "unconfirmed"
	Confirmed   Finding = "confirmed"
)

type labelKey struct{ num, label string }
type classifier struct {
	producer, ingress string
	classes           map[labelKey]string
	lastEnd           int64
}

// RunClassified joins observations without granting the detector control over
// the policy, lifetime, client, ingress, or route. As with Run, an error
// invalidates every prior permit. Changing the runner starts a fresh watch.
func RunClassified(ctx context.Context, owner routing.Fence, producer, ingress string, bindings []Binding, table []Mapping, in <-chan Classified, publish func(context.Context, Update) error) error {
	c, err := newClassifier(producer, ingress, table)
	if err != nil {
		return err
	}
	return run(ctx, owner, producer, bindings, in, c.prepare, publish)
}

func newClassifier(producer, ingress string, table []Mapping) (classifier, error) {
	if (ingress != "lan" && ingress != "wg") || len(table) == 0 || len(table) > 1024 {
		return classifier{}, routing.ErrInvalid
	}
	c := classifier{producer: producer, ingress: ingress, classes: make(map[labelKey]string, len(table))}
	for _, m := range table {
		if m.ProtocolID == "" || len(m.ProtocolID) > 32 || m.Label == "" || m.Label == "Unknown" || len(m.Label) > 96 || m.Class == "" || len(m.Class) > 64 {
			return classifier{}, routing.ErrInvalid
		}
		k := labelKey{m.ProtocolID, m.Label}
		if c.classes[k] != "" {
			return classifier{}, routing.ErrConflict
		}
		c.classes[k] = m.Class
	}
	return c, nil
}

func (c *classifier) prepare(raw Classified, owners map[source]routing.Member, now int64) (snapshot, error) {
	f, b := raw.Frame, raw.Batch
	if raw.Fence != f.Active.Fence || raw.Sequence != f.Sequence || b.Producer != c.producer || b.Ingress != c.ingress {
		return snapshot{}, routing.ErrScope
	}
	if len(f.Samples) > 4096 || len(raw.Witnesses) > len(f.Samples) || len(b.Rows) > 1024 {
		return snapshot{}, routing.ErrInvalid
	}
	// Cap the classification lease at 30 s from the last packet. Time is
	// rounded down for expiry, never up. Re-exporting does not renew the lease.
	const ttl = 30
	if b.StartMS <= 0 || b.EndMS < b.StartMS || b.EndMS-b.StartMS > 60000 || b.EndMS < c.lastEnd || b.EndMS > time.Now().UnixMilli() || b.EndMS/1000+ttl <= now {
		return snapshot{}, routing.ErrStale
	}
	rows := make(map[classification.Tuple]classification.Observation, len(b.Rows))
	for _, r := range b.Rows {
		if r.FirstMS < b.StartMS || r.LastMS < r.FirstMS || r.LastMS > b.EndMS {
			return snapshot{}, routing.ErrStale
		}
		if _, exists := rows[r.Tuple]; exists {
			return snapshot{}, routing.ErrConflict
		}
		rows[r.Tuple] = r
	}
	witnesses := make(map[uint64]Witness, len(raw.Witnesses))
	for _, w := range raw.Witnesses {
		if _, exists := witnesses[w.Serial]; exists {
			return snapshot{}, routing.ErrConflict
		}
		if w.Serial == 0 || w.Connection.Flow.Class == "" || w.StartedMS <= 0 || w.ConfirmedMS < w.StartedMS || w.ConfirmedMS > time.Now().UnixMilli() {
			return snapshot{}, routing.ErrInvalid
		}
		witnesses[w.Serial] = w
	}
	input := Input{Frame: f}
	findings := make(map[string]Finding, len(f.Samples))
	for _, s := range f.Samples {
		o := s.Observation
		conn := o.Connection
		flow := conn.Flow
		if flow.Member.Ingress != c.ingress {
			return snapshot{}, routing.ErrScope
		}
		w, ok := witnesses[s.Serial]
		if ok {
			delete(witnesses, s.Serial)
			conn.Flow.Class = w.Connection.Flow.Class
			if conn != w.Connection {
				return snapshot{}, routing.ErrConflict
			}
		}
		key := classification.Tuple{Protocol: flow.Protocol, Source: netip.AddrPortFrom(flow.Src, conn.SrcPort), Destination: netip.AddrPortFrom(flow.Dst, flow.DstPort)}
		r, found := rows[key]
		class := c.classes[labelKey{r.ProtocolID, r.Label}]
		switch {
		case !found:
			findings[conn.ID] = Missing
		case r.Label == "Unknown":
			findings[conn.ID] = Unknown
		case class == "":
			findings[conn.ID] = Unmapped
		case !ok:
			findings[conn.ID] = Unconfirmed
		case class != w.Connection.Flow.Class:
			return snapshot{}, routing.ErrConflict
		case r.FirstMS < w.StartedMS || r.LastMS > w.ConfirmedMS || w.ConfirmedMS/1000 > o.Seen || r.LastMS/1000+ttl <= now:
			return snapshot{}, routing.ErrStale
		default:
			findings[conn.ID] = Confirmed
			input.Classes = append(input.Classes, Evidence{Producer: c.producer, Fence: raw.Fence, Serial: s.Serial, Connection: conn, Seen: r.LastMS / 1000, Until: r.LastMS/1000 + ttl})
		}
	}
	if len(witnesses) != 0 {
		return snapshot{}, routing.ErrConflict
	}
	next, err := bind(input, c.producer, owners, now)
	if err != nil {
		return snapshot{}, err
	}
	c.lastEnd = b.EndMS
	next.findings = findings
	return next, nil
}
