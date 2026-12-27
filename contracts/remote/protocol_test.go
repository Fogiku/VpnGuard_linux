package remote

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestRequestBoundary(t *testing.T) {
	now := time.Unix(100, 0)
	h := Hello{1, strings.Repeat("a", 26), "home"}
	q := Request{h.Session, 1, "req", h.Scope, "snapshot", now.Add(time.Second).UnixMilli(), nil, 0}
	if !h.Valid("home") || !q.Valid(h, 1, now) {
		t.Fatal("valid snapshot")
	}
	var buf bytes.Buffer
	if err := Write(&buf, q); err != nil {
		t.Fatal(err)
	}
	s := buf.String()
	for _, line := range []string{strings.TrimSpace(s), s[:len(s)-1] + " \n", strings.Replace(s, "{", "{\"ID\":\"other\",", 1), strings.Replace(s, "{", "{\"Actor\":\"owner\",", 1), strings.Repeat("x", MaxFrame) + "\n"} {
		if _, err := Read[Request](bufio.NewReaderSize(strings.NewReader(line), MaxFrame)); err == nil {
			t.Fatal("noncanonical input")
		}
	}
	for _, change := range []func(*Request){
		func(r *Request) { r.Scope = "office" }, func(r *Request) { r.Session = "old" },
		func(r *Request) { r.Method = "exec" }, func(r *Request) { r.Sequence++ },
		func(r *Request) { r.Change = &Edit{} }, func(r *Request) { r.Method = "set_pool"; r.Change = &Edit{} },
		func(r *Request) { r.DeadlineMS = now.UnixMilli() }, func(r *Request) { r.DeadlineMS = now.Add(Idle).UnixMilli() + 1 },
		func(r *Request) { r.ID = "line\n" }, func(r *Request) { r.ID = strings.Repeat("b", 65) },
	} {
		r := q
		change(&r)
		if r.Valid(h, 1, now) {
			t.Fatal("accepted", r)
		}
	}
}
