package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"vpnguard/internal/core/routing"
)

func notice(num uint64, at int64, close bool, mark uint32) linuxEvent {
	// A synthetic IPv6 TCP event with the same tuple as linuxExample.
	raw := make([]byte, 120)
	u16 := func(offset int, value uint16) { binary.NativeEndian.PutUint16(raw[offset:], value) }
	binary.NativeEndian.PutUint32(raw, uint32(len(raw)))
	u16(4, 0x100)
	u16(6, 0x600)
	if close {
		u16(4, 0x102)
		u16(6, 0)
	}
	raw[16] = 10
	for _, a := range [][3]uint16{
		{20, 76, 0x8001}, {24, 44, 0x8001}, {28, 20, 3}, {48, 20, 4},
		{68, 28, 0x8002}, {72, 5, 1}, {80, 6, 2}, {88, 6, 3}, {96, 8, 12}, {104, 8, 8}, {112, 6, 18},
	} {
		u16(int(a[0]), a[1])
		u16(int(a[0])+2, a[2])
	}
	copy(raw[32:], netip.MustParseAddr("2001:db8:1::10").AsSlice())
	copy(raw[52:], netip.MustParseAddr("2001:db8:2::20").AsSlice())
	raw[76] = 6
	binary.BigEndian.PutUint16(raw[84:], 41004)
	binary.BigEndian.PutUint16(raw[92:], 80)
	binary.BigEndian.PutUint32(raw[100:], 84672)
	binary.BigEndian.PutUint32(raw[108:], mark)
	binary.BigEndian.PutUint16(raw[116:], 7)
	return linuxEvent{Number: num, AtMS: at * 1000, Message: raw}
}

func journalExample(now int64, frame, serial uint64, birth int64, mark int, tail uint64, events ...linuxEvent) (envelope, string) {
	e, csv := linuxExample(now, frame, serial, birth, mark)
	e.Linux.Generations = nil
	e.Linux.Journal = &eventJournal{Stream: 37, Through: tail, UntilMS: now * 1000, Events: events}
	return e, csv
}

func TestJournalReconnect(t *testing.T) {
	now := time.Now().Unix()
	a, x := journalExample(now-6, 1, 1, now-11, 101, 1, notice(1, now-11, false, 101))
	b, y := journalExample(now-5, 2, 1, now-11, 101, 1)
	b.Linux.LatestHandshakes = ""
	c, z := journalExample(now, 3, 2, now-3, 102, 3, notice(2, now-4, true, 101), notice(3, now-3, false, 0))
	c.Linux.LatestHandshakes = ""
	meta := bytes.Join([][]byte{record(t, a), record(t, b), record(t, c)}, nil)
	rows, err := runStream(t, meta, x+y+z)
	if err != nil || len(rows) != 3 {
		t.Fatal(rows, err)
	}
	for k, change := range []routing.Change{routing.Keep, routing.Reconnect, routing.Keep} {
		if len(rows[k].Decisions) != 1 || rows[k].Decisions[0].Change != change {
			t.Fatal(k, rows[k])
		}
	}
	if rows[1].Decisions[0].Target.Exit != "backup" || rows[2].Decisions[0].ObservedExit != "backup" {
		t.Fatal(rows)
	}
}

func TestJournalNoDirectOnTunnelFailure(t *testing.T) {
	now := time.Now().Unix()
	e, csv := journalExample(now, 1, 1, now-4, 101, 1, notice(1, now-4, false, 0))
	e.Linux.LatestHandshakes = ""
	delete(e.Snapshot.Active.Up, "backup")
	rows, err := runStream(t, record(t, e), csv)
	if err != nil || len(rows) != 1 || !rows[0].DenyAll || rows[0].Decisions[0].Target.Action != routing.Block {
		t.Fatal(rows, err)
	}
}

func TestJournalRequiresEvidence(t *testing.T) {
	now := time.Now().Unix()
	for name, edit := range map[string]func(*envelope){
		"wrong-close":   func(e *envelope) { e.Linux.Journal.Events[0].Message[66] ^= 1 },
		"restart":       func(e *envelope) { e.Linux.Journal.Stream++ },
		"overflow":      func(e *envelope) { e.Linux.Journal.Overflow = true },
		"stale-event":   func(e *envelope) { e.Linux.Journal.Events[0].AtMS = (now - 6) * 1000 },
		"changed-id":    func(e *envelope) { e.Linux.Journal.Events[1].Message[103]++ },
		"changed-mark":  func(e *envelope) { e.Linux.Journal.Events[1].Message[111] = 101 },
		"changed-tuple": func(e *envelope) { e.Linux.Journal.Events[1].Message[67]++ },
		"wrong-witness": func(e *envelope) { e.Snapshot.Witnesses[0].Serial = 1 },
		"missing-new":   func(e *envelope) { e.Linux.Journal.Events = e.Linux.Journal.Events[:1]; e.Linux.Journal.Through-- },
		"old-handshake": func(e *envelope) { e.Linux.LatestHandshakes = fmt.Sprintf("wg1\t%s\t%d\n", peerKey, now-30) },
		"missing-tail":  func(e *envelope) { e.Linux.Journal.Through++ },
		"reorder":       func(e *envelope) { e.Linux.Journal.Events[0].AtMS = (now - 1) * 1000 },
		"duplicate-new": func(e *envelope) { e.Linux.Journal.Events[0] = notice(2, now-4, false, 101) },
		"switch-mode": func(e *envelope) {
			e.Linux.Journal = nil
			plain, _ := linuxExample(now, 2, 2, now-3, 102)
			e.Linux.Generations = plain.Linux.Generations
		},
		"mixed":         func(e *envelope) { e.Linux.Generations = map[uint32]lifetime{} },
		"foreign-zone":  func(e *envelope) { e.Linux.Journal.Events[1].Message[117] = 8 },
		"gap":           func(e *envelope) { e.Linux.Journal.Events[1].Number++ },
		"frame-gap":     func(e *envelope) { e.Linux.Sequence++; e.Snapshot.Sequence++; e.Snapshot.CaptureSequence++ },
		"future-event":  func(e *envelope) { e.Linux.Journal.Events[1].AtMS = now*1000 + 1 },
		"clock":         func(e *envelope) { e.Linux.Journal.UntilMS -= 1000 },
		"foreign-owner": func(e *envelope) { e.Linux.Journal.Events[1].Message[47]++ },
		"unattested-disappearance": func(e *envelope) {
			e.Linux.Journal.Events = nil
			e.Linux.Journal.Through = 1
			e.Linux.Conntrack = ""
			e.Snapshot.Witnesses = nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, x := journalExample(now-6, 1, 1, now-11, 101, 1, notice(1, now-11, false, 101))
			b, y := journalExample(now, 2, 2, now-3, 102, 3, notice(2, now-4, true, 101), notice(3, now-3, false, 102))
			edit(&b)
			rows, err := runStream(t, append(record(t, a), record(t, b)...), x+y)
			if err == nil || len(rows) != 1 || rows[0].DenyAll {
				t.Fatal(err, rows)
			}
		})
	}
}

func TestJournalBeforeAssured(t *testing.T) {
	now := time.Now().Unix()
	var reader linuxReader
	first, _ := journalExample(now-1, 1, 1, now-5, 101, 1, notice(1, now-5, false, 0))
	first.Linux.Conntrack = ""
	first.Snapshot.Witnesses = nil
	if err := reader.normalize(&first); err != nil || len(first.Snapshot.Samples) != 0 {
		t.Fatal(err)
	}
	second, _ := journalExample(now, 2, 1, now-5, 101, 1)
	if err := reader.normalize(&second); err != nil || len(second.Snapshot.Samples) != 1 {
		t.Fatal(err)
	}
}
