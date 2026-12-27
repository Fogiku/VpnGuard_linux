package remote

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryWire(t *testing.T) {
	now := time.Unix(1000, 0)
	h := Hello{1, strings.Repeat("a", 26), "home"}
	q := Request{Session: h.Session, ID: strings.Repeat("a", 64), Scope: h.Scope, Sequence: 1, Method: "snapshot", DeadlineMS: now.Add(time.Second).UnixMilli()}
	var b bytes.Buffer
	if err := Write(&b, q); err != nil || strings.Contains(b.String(), "After") {
		t.Fatal("legacy request", b.String())
	}
	if err := Write(&b, Reply{ID: q.ID, Sequence: 1, Code: "snapshot"}); err != nil || strings.Contains(b.String(), "Capabilities") || strings.Contains(b.String(), "History") {
		t.Fatal("legacy reply", b.String())
	}
	for _, method := range []string{"history", "capabilities"} {
		q.Method = method
		if q.Valid(h, 1, now) {
			t.Fatal("first request", method)
		}
		q.Sequence = 2
		if !q.Valid(h, 2, now) {
			t.Fatal("after snapshot", method)
		}
		q.Change = &Edit{}
		if q.Valid(h, 2, now) {
			t.Fatal("unauthorized edit")
		}
		q.Change = nil
		q.Sequence = 1
	}
	q.Sequence = 2
	q.After = 1
	for _, method := range []string{"capabilities", "snapshot", "close", "set_pool"} {
		q.Method = method
		if q.Valid(h, 2, now) {
			t.Fatal("unexpected cursor", method)
		}
	}
	q.Method = "history"
	q.After = MaxRevision + 1
	if q.Valid(h, 2, now) {
		t.Fatal("unsafe revision")
	}
	q.After = MaxRevision - PageSize
	r := Reply{Sequence: q.Sequence, ID: q.ID, Code: "history", Revision: MaxRevision, Generation: ^uint64(0), History: &Page{Watermark: MaxRevision}}
	for i := 1; i <= PageSize; i++ {
		r.History.Entries = append(r.History.Entries, Revision{q.After + uint64(i), 1<<63 - 1, 64, 60000})
	}
	b.Reset()
	if !r.Valid(q) || Write(&b, r) != nil || b.Len() > MaxFrame {
		t.Fatal("maximum page", b.Len())
	}
	v, err := Read[Reply](bufio.NewReaderSize(&b, MaxFrame))
	if err != nil || !v.Valid(q) {
		t.Fatal("page round trip", err)
	}
	v.History.Entries[1].Number++
	if v.Valid(q) {
		t.Fatal("nonconsecutive page accepted")
	}
	r.Code = "denied"
	if r.Valid(q) {
		t.Fatal("denial contains history")
	}
}
