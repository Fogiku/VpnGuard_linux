package gateway

import (
	"bufio"
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/gateway/spool"
)

func TestReceiptBoundToExactDelivery(t *testing.T) {
	// The parent is the private per-test MkdirTemp root. The numbered
	// child inherits the runner’s umask and can be group-readable.
	q, err := spool.Open(filepath.Dir(t.TempDir()), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	now := time.Now()
	if err = q.Record(now, true, 12, 14); err != nil {
		t.Fatal(err)
	}
	d, err := q.Head(now, "session", 3)
	if err != nil || d.Stale {
		t.Fatal(d, err)
	}
	current := remote.Reply{Sequence: 3, Code: "snapshot", Revision: 13, Generation: 15, Ready: true}
	for _, change := range []func(*remote.Ack){
		func(a *remote.Ack) { a.Sequence++ },
		func(a *remote.Ack) { a.Number++ },
		func(a *remote.Ack) { a.Stream = "another" },
		func(a *remote.Ack) { a.Session = "old" },
	} {
		var ack bytes.Buffer
		r := d.Receipt()
		change(&r)
		if err = remote.Write(&ack, r); err != nil {
			t.Fatal(err)
		}
		if err = deliver(q, io.Discard, bufio.NewReader(&ack), d.Session, current); err == nil {
			t.Fatal("unmatched ACK accepted")
		}
	}
	var ack, out bytes.Buffer
	if err = remote.Write(&ack, d.Receipt()); err != nil {
		t.Fatal(err)
	}
	if err = deliver(q, &out, bufio.NewReader(&ack), d.Session, current); err != nil {
		t.Fatal(err)
	}
	frame, err := remote.Read[remote.Delivery](bufio.NewReader(&out))
	if err != nil || !frame.Stale || frame.Sample != d.Sample {
		t.Fatal("stale comparison", frame, err)
	}
	empty, err := q.Head(now, "another", 1)
	if err != nil || empty.Sample.Number != 0 || empty.Watermark != 1 {
		t.Fatal(empty, err)
	}
	if err = deliver(q, io.Discard, bufio.NewReader(strings.NewReader("")), "another", current); err != nil {
		t.Fatal("waited for empty ACK", err)
	}
}
