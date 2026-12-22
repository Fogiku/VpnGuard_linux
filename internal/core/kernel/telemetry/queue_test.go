package telemetry

import (
	"testing"
	"time"
)

func TestLoss(t *testing.T) {
	now := time.Unix(100, 0)
	q, err := New(2, 6, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	q.now = func() time.Time { return now }
	offer := func(id string, seq int64, data string) bool {
		b := []byte(data)
		accepted := q.Offer(Sample{id, seq, now, b})
		b[0] = 'X'
		return accepted
	}
	if !offer("a", 1, "a") || !offer("b", 2, "b") || !offer("b", 3, "B") || !offer("c", 4, "c") || offer("x", 5, "oversize") || offer("a", 3, "a") {
		t.Fatal("admission")
	}
	s, ok, loss := q.Take()
	if !ok || s.Sequence != 3 || string(s.Data) != "B" || loss != (Loss{Coalesced: 1, Evicted: 1, Rejected: 2}) {
		t.Fatal(s, ok, loss)
	}
	if !offer("a", 6, "12345") {
		t.Fatal("byte eviction")
	}
	now = now.Add(2 * time.Second)
	if _, ok, loss = q.Take(); ok || loss.Expired != 1 || loss.Evicted != 2 || q.used != 0 {
		t.Fatal(ok, loss)
	}
}
