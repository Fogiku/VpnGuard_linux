// Package controller implements the receiving side of the loopback pilot.
// The controller has no access to the Core, gateway or their databases.
package controller

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/linkstate"
)

// The sender offers one entry at a time in order, and does not advance
// until it receives an ACK or evicts the entry under pressure. Persist
// the last accepted sample even when the reported queue becomes empty.
const retained = 32

type Observation struct {
	Sample remote.Sample
	Stale  bool
}
type Progress struct {
	Stream                                            string
	Watermark, LostSamples, LostTransitions, Received uint64
	Tail                                              []Observation
}
type record struct {
	Schema  uint8
	Binding [32]byte
	Data    Progress
}
type envelope struct {
	Body   record
	Digest [32]byte
}

func (r record) encode() []byte {
	b, _ := json.Marshal(r)
	data, _ := json.Marshal(envelope{r, sha256.Sum256(b)})
	return data
}

type inbox struct {
	slot  *linkstate.Slot
	state record
}

func streamID(s string) bool {
	return len(s) == 26 && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
}
func (p Progress) valid() bool {
	if !streamID(p.Stream) || p.LostSamples > p.Watermark || p.LostTransitions > p.Watermark-p.LostSamples || p.Received > p.Watermark || uint64(len(p.Tail)) != min(p.Received, retained) {
		return false
	}
	var prev uint64
	for _, o := range p.Tail {
		if o.Sample.AtMS <= 0 || o.Sample.Number <= prev || o.Sample.Number > p.Watermark {
			return false
		}
		prev = o.Sample.Number
	}
	return prev >= p.Received && prev-p.Received <= p.LostSamples+p.LostTransitions
}
func initialize(slot *linkstate.Slot) error {
	empty := record{Schema: 1, Binding: slot.Binding}.encode()
	raw, err := slot.Read()
	if err != nil || raw != nil && !bytes.Equal(raw, empty) {
		return linkstate.ErrState
	}
	return slot.Replace(empty)
}
func openInbox(slot *linkstate.Slot) (*inbox, error) {
	box := &inbox{slot: slot, state: record{Schema: 1, Binding: slot.Binding}}
	raw, err := slot.Read()
	if err != nil {
		return nil, err
	}
	var e envelope
	if len(raw) == 0 || json.Unmarshal(raw, &e) != nil || e.Body.Schema != 1 || e.Body.Binding != slot.Binding || !bytes.Equal(raw, e.Body.encode()) ||
		(e.Body.Data.Stream == "" && !bytes.Equal(raw, box.state.encode())) || (e.Body.Data.Stream != "" && !e.Body.Data.valid()) {
		return nil, linkstate.ErrState
	}
	box.state = e.Body
	return box, nil
}

// accept never derives current readiness from a historical delivery.
// Retransmission can change the stale flag and the sender's counters,
// but changing the sample under the same ID is a protocol failure.
func (b *inbox) accept(d remote.Delivery, live remote.Reply, now time.Time) error {
	next := b.state
	p := &next.Data
	if !b.slot.Ready() {
		return linkstate.ErrState
	}
	if p.Stream != "" && d.Stream != p.Stream || d.Watermark < p.Watermark || d.LostSamples < p.LostSamples || d.LostTransitions < p.LostTransitions {
		return remote.ErrProtocol
	}
	p.Stream = d.Stream
	p.Watermark, p.LostSamples, p.LostTransitions = d.Watermark, d.LostSamples, d.LostTransitions
	var last remote.Sample
	if len(p.Tail) > 0 {
		last = p.Tail[len(p.Tail)-1].Sample
	}
	s := d.Sample
	switch {
	case s.Number == 0:
		if s != (remote.Sample{}) || d.Stale || p.Watermark-p.Received > p.LostSamples+p.LostTransitions {
			return remote.ErrProtocol
		}
	case s.Number < last.Number || s.Number == last.Number && s != last:
		return remote.ErrProtocol
	case s.Number > last.Number:
		age := now.Sub(time.UnixMilli(s.AtMS))
		stale := d.Stale || age < 0 || age >= time.Minute || s.Number != d.Watermark || s.Ready != live.Ready || s.Revision != live.Revision || s.Generation != live.Generation
		tail := append([]Observation(nil), p.Tail...)
		if len(tail) == retained {
			tail = tail[1:]
		}
		p.Tail = append(tail, Observation{s, stale})
		p.Received++
	}
	if !p.valid() {
		return remote.ErrProtocol
	}
	if p.Stream == b.state.Data.Stream && p.Received == b.state.Data.Received && p.Watermark == b.state.Data.Watermark &&
		p.LostSamples == b.state.Data.LostSamples && p.LostTransitions == b.state.Data.LostTransitions {
		return nil
	}
	if err := b.slot.Replace(next.encode()); err != nil {
		return err
	}
	b.state = next
	return nil
}
