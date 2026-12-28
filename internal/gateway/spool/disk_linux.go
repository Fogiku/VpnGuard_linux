// Package spool owns a bounded one-writer journal of sanitized status samples.
package spool

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/linkstate"
)

const (
	Capacity = 64
	maxImage = 16 << 10
	image    = "telemetry.v1"
	pending  = "telemetry.pending"
)

var ErrSpool = linkstate.ErrState

type journal struct {
	Version                      uint8
	Stream                       string
	Binding                      [32]byte
	Last                         remote.Sample
	LostSamples, LostTransitions uint64
	Entries                      []remote.Sample
}
type fileImage struct {
	Body     journal
	Checksum [32]byte
}

// Queue is driven serially by a single gateway worker. The lock is held
// on the directory so atomic replacement cannot open a second writer.
type Queue struct {
	slot  *linkstate.Slot
	state journal
}

// Open requires a dedicated, existing 0700 directory and an identity bound
// to the profile, local socket and controller. A corrupt image is never reset.
func Open(path string, binding [32]byte) (*Queue, error) {
	slot, err := linkstate.Open(path, binding)
	if err != nil {
		return nil, err
	}
	return fromSlot(slot)
}
func fromSlot(slot *linkstate.Slot) (*Queue, error) {
	q := &Queue{slot: slot}
	if err := q.load(slot.Binding); err != nil {
		q.Close()
		return nil, err
	}
	return q, nil
}
func (q *Queue) Close() error { return q.slot.Close() }
func encode(j journal) []byte {
	data, _ := json.Marshal(j)
	raw, _ := json.Marshal(fileImage{j, sha256.Sum256(data)})
	return raw
}
func (q *Queue) load(binding [32]byte) error {
	b, err := q.slot.Read()
	if err == nil && b == nil {
		return q.save(journal{Version: 1, Stream: rand.Text(), Binding: binding})
	}
	var v fileImage
	if err != nil || len(b) > maxImage || json.Unmarshal(b, &v) != nil || !bytes.Equal(b, encode(v.Body)) {
		return ErrSpool
	}
	j := v.Body
	if j.Version != 1 || j.Binding != binding || len(j.Stream) != 26 || len(j.Entries) > Capacity || j.LostSamples > j.Last.Number || j.LostTransitions > j.Last.Number-j.LostSamples {
		return ErrSpool
	}
	var prev uint64
	for _, s := range j.Entries {
		if s.Number <= prev || s.Number > j.Last.Number || s.AtMS <= 0 {
			return ErrSpool
		}
		prev = s.Number
	}
	q.state = j
	return nil
}

// No pending image is ever promoted after a crash. A record is considered
// accepted only after fsync(file), rename and fsync(directory) succeed.
func (q *Queue) save(next journal) error {
	if !q.slot.Ready() {
		return ErrSpool
	}
	if err := q.slot.Replace(encode(next)); err != nil {
		return err
	}
	q.state = next
	return nil
}

// Record prioritizes changes in readiness and profile versions over periodic
// snapshots. Retained entries always replay in original order.
func (q *Queue) Record(now time.Time, ready bool, revision, generation uint64) error {
	j := q.state
	p := j.Last
	if now.UnixMilli() <= 0 || p.Number == ^uint64(0) {
		return ErrSpool
	}
	s := remote.Sample{Number: p.Number + 1, AtMS: now.UnixMilli(), Revision: revision, Generation: generation, Ready: ready,
		Transition: p.Number == 0 || p.Ready != ready || p.Revision != revision || p.Generation != generation}
	j.Last = s
	j.Entries = append([]remote.Sample(nil), j.Entries...)
	if len(j.Entries) == Capacity {
		i := 0
		for i < len(j.Entries) && j.Entries[i].Transition {
			i++
		}
		if i == Capacity {
			if !s.Transition {
				j.LostSamples++
				return q.save(j)
			}
			i = 0
			j.LostTransitions++
		} else {
			j.LostSamples++
		}
		j.Entries = append(j.Entries[:i], j.Entries[i+1:]...)
	}
	j.Entries = append(j.Entries, s)
	return q.save(j)
}
func (q *Queue) Head(now time.Time, session string, seq uint64) (remote.Delivery, error) {
	if !q.slot.Ready() {
		return remote.Delivery{}, ErrSpool
	}
	j := q.state
	d := remote.Delivery{Session: session, Stream: j.Stream, Sequence: seq, Watermark: j.Last.Number, LostSamples: j.LostSamples, LostTransitions: j.LostTransitions}
	if len(j.Entries) > 0 {
		d.Sample = j.Entries[0]
		age := now.Sub(time.UnixMilli(d.Sample.AtMS))
		d.Stale = age < 0 || age >= time.Minute || d.Sample.Number != d.Watermark
	}
	return d, nil
}
func (q *Queue) Confirm(number uint64) error {
	j := q.state
	if len(j.Entries) == 0 || j.Entries[0].Number != number {
		return ErrSpool
	}
	j.Entries = j.Entries[1:]
	return q.save(j)
}
