package controller

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/linkstate"
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
func openTest(t *testing.T, dir string, fresh bool) *inbox {
	t.Helper()
	slot, err := linkstate.Open(dir, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slot.Close() })
	if fresh && initialize(slot) != nil {
		t.Fatal("initialize")
	}
	b, err := openInbox(slot)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestCursorReplay(t *testing.T) {
	dir := privateDir(t)
	b := openTest(t, dir, true)
	now := time.Now()
	d := remote.Delivery{Stream: rand.Text(), Watermark: 1, Sample: remote.Sample{Number: 1, AtMS: now.UnixMilli(), Revision: 4}}
	live := remote.Reply{Revision: 5}
	if b.accept(d, live, now) != nil {
		t.Fatal("first sample")
	}
	b.slot.Close()
	b = openTest(t, dir, false)
	if err := b.accept(d, live, now); err != nil || b.state.Data.Received != 1 || !b.state.Data.Tail[0].Stale {
		t.Fatal("lost ACK", err)
	}
	reject := func(bad remote.Delivery) {
		t.Helper()
		before := b.state.encode()
		if b.accept(bad, live, now) == nil || !bytes.Equal(before, b.state.encode()) {
			t.Fatal("accepted invalid delivery", bad)
		}
	}
	bad := d
	bad.Sample.Revision++
	reject(bad)
	bad = d
	bad.Stream = rand.Text()
	reject(bad)
	bad = d
	bad.Watermark = 3
	bad.Sample.Number = 3
	reject(bad)
	bad.Sample = remote.Sample{}
	reject(bad)
	d.LostTransitions = 1
	for n := uint64(3); n < 100; n++ {
		d.Sample.Number = n
		d.Watermark = n
		if err := b.accept(d, live, now); err != nil {
			t.Fatal(n, err)
		}
	}
	bad = d
	bad.Sample.Number--
	reject(bad)
	bad = d
	bad.LostTransitions = 0
	reject(bad)
	d.Sample = remote.Sample{}
	if err := b.accept(d, live, now); err != nil {
		t.Fatal(err)
	}
	b.slot.Close()
	p := openTest(t, dir, false).state.Data
	if p.Received != 98 || len(p.Tail) != retained || p.Tail[0].Sample.Number != 68 || p.LostTransitions != 1 {
		t.Fatal(p)
	}
}
func TestSaveBeforeAck(t *testing.T) {
	for _, fail := range []bool{false, true} {
		dir := privateDir(t)
		b := openTest(t, dir, true)
		if fail {
			if err := os.Mkdir(filepath.Join(dir, "telemetry.pending"), 0700); err != nil {
				t.Fatal(err)
			}
		}
		c, peer := net.Pipe()
		deadline := time.Now().Add(3 * time.Second)
		peer.SetDeadline(deadline)
		s := session{conn: c, in: bufio.NewReader(c), hello: remote.Hello{Version: 1, Session: rand.Text(), Scope: "office"}, until: deadline}
		done := make(chan error, 1)
		go func() { _, _, err := s.receive(b); c.Close(); done <- err }()
		reader := bufio.NewReader(peer)
		q, err := remote.Read[remote.Request](reader)
		if err != nil {
			t.Fatal(err)
		}
		d := remote.Delivery{Session: q.Session, Sequence: q.Sequence, Stream: rand.Text(), Watermark: 1, Sample: remote.Sample{Number: 1, AtMS: time.Now().UnixMilli()}}
		if remote.Write(peer, remote.Reply{Code: "snapshot", Sequence: q.Sequence, ID: q.ID}) != nil || remote.Write(peer, d) != nil {
			t.Fatal("exchange")
		}
		if fail {
			if _, err = remote.Read[remote.Ack](reader); err == nil {
				t.Fatal("ACK after failed fsync path")
			}
		}
		peer.Close() // in the successful write case, lose the ACK on the wire
		err = <-done
		if err == nil || fail != errors.Is(err, linkstate.ErrState) {
			t.Fatal(err)
		}
		b.slot.Close()
		after := openTest(t, dir, false)
		if (after.state.Data.Received == 1) == fail {
			t.Fatal("wrong durable cursor")
		}
		if !fail {
			if after.accept(d, remote.Reply{}, time.Now()) != nil || after.state.Data.Received != 1 {
				t.Fatal("duplicate")
			}
		}
	}
}
func TestResumeRejectsMissingOrCorruptCursor(t *testing.T) {
	for _, body := range []string{"", "{}"} {
		dir := privateDir(t)
		slot, err := linkstate.Open(dir, [32]byte{1})
		if err != nil {
			t.Fatal(err)
		}
		if body != "" && slot.Replace([]byte(body)) != nil {
			t.Fatal("write")
		}
		if _, err = openInbox(slot); err == nil {
			t.Fatal("lost cursor silently reset")
		}
		slot.Close()
	}
}

func TestEnrollInterruption(t *testing.T) {
	dir := privateDir(t)
	open := func() *linkstate.Registry {
		r, e := linkstate.OpenRegistry(dir, [32]byte{1})
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(r.Close)
		return r
	}
	r := open()
	pins := linkstate.Pins{Client: [32]byte{2}, ClientKey: [32]byte{3}, Controller: [32]byte{4}, ControllerKey: [32]byte{5}}
	interrupt := func(s *linkstate.Slot) error {
		if err := initialize(s); err != nil {
			t.Fatal(err)
		}
		return errors.New("interrupted")
	}
	if _, err := r.ApplyPrepared("register", 1, pins, interrupt); err == nil {
		t.Fatal("interrupted enrollment accepted")
	}
	r.Close()
	r = open()
	if _, err := r.ApplyPrepared("resume", 1, pins, initialize); err == nil {
		t.Fatal("incomplete enrollment resumed")
	}
	s, err := r.ApplyPrepared("register", 1, pins, initialize)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err = openInbox(s); err != nil {
		t.Fatal(err)
	}
}
