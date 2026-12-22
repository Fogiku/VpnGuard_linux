package netapi

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPlatformExamples(t *testing.T) {
	data, err := os.ReadFile("../../docs/core-v2/contracts/platform.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples []json.RawMessage
	if err = json.Unmarshal(data, &examples); err != nil || len(examples) != 4 {
		t.Fatal(err, len(examples))
	}
	var q Command
	var r Receipt
	for i, v := range []any{&q, &r} {
		raw := examples[i+2]
		if err = json.Unmarshal(raw, v); err != nil {
			t.Fatal(err)
		}
		out, err := json.Marshal(v)
		var want, got map[string]any
		if err != nil || json.Unmarshal(raw, &want) != nil || json.Unmarshal(out, &got) != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(i, err, got)
		}
	}
	if err := r.Validate(q); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"unknown", "refused"} {
		v := r
		v.Status = status
		if v.Validate(q) != ErrInvalid {
			t.Fatal(status)
		}
		v.Error = "timeout"
		if v.Validate(q) != nil {
			t.Fatal(status)
		}
		v.Error = "raw error"
		if v.Validate(q) != ErrInvalid {
			t.Fatal(v)
		}
	}
	r.Error = "timeout"
	if r.Validate(q) != ErrInvalid {
		t.Fatal(r)
	}
	r.Error = ""
	for _, alter := range []func(*Receipt){
		func(v *Receipt) { v.Epoch++ }, func(v *Receipt) { v.Phase = Compensate }, func(v *Receipt) { v.PlanDigest = q.ResourceSetDigest },
		func(v *Receipt) { v.CorrelationID += "x" }, func(v *Receipt) { v.OperationID += "x" },
	} {
		v := r
		alter(&v)
		if v.Validate(q) != ErrConflict {
			t.Fatal(v)
		}
	}
}

func TestAuthorityAndFreshness(t *testing.T) {
	rs := []Resource{{Namespace: "root", Kind: "tunnel", ID: "exit"}, {Namespace: "root", Kind: "nft", ID: "policy"}}
	stage := func(phase Phase) Plan {
		p, err := Stage(phase, 1, 2, [32]byte{1}, Window{100, 110}, Linux|IPv6|Tunnel, rs)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := stage(Apply)
	slices.Reverse(rs)
	if p != stage(Apply) {
		t.Fatal("order dependent")
	}
	q, err := p.Command("op", "request", time.Unix(110, 0))
	if err != nil {
		t.Fatal(err)
	}
	a := Authority{OperationID: "op", CorrelationID: "request", Peer: Owner, Enabled: true, Epoch: 1, Generation: 2, Supported: all}
	now := time.Unix(100, 0)
	if p.Check(q, a, now) != nil {
		t.Fatal(q)
	}
	for _, n := range []int64{99, 110, 111} {
		if p.Check(q, a, time.Unix(n, 0)) != ErrExpired {
			t.Fatal(n)
		}
	}
	for _, d := range []time.Time{now, time.Unix(111, 0), time.Unix(105, 1)} {
		if _, err = p.Command("op", "req", d); err != ErrInvalid {
			t.Fatal(d)
		}
	}
	undo := stage(Compensate)
	if undo.Check(q, a, now) != ErrConflict {
		t.Fatal("apply reused")
	}
	u, err := undo.Command("op", "request", time.Unix(105, 0))
	if err != nil || undo.Check(u, a, now) != nil || u.PlanDigest == q.PlanDigest {
		t.Fatal(u, err)
	}
	rs[0].ID = "other"
	if p.Check(q, a, now) != nil || stage(Apply).Check(q, a, now) != ErrConflict {
		t.Fatal("changed resources")
	}
	for _, alter := range []func(*Authority){
		func(v *Authority) { v.OperationID = "another" }, func(v *Authority) { v.CorrelationID = "another" }, func(v *Authority) { v.Peer = "module" }, func(v *Authority) { v.Enabled = false }, func(v *Authority) { v.Epoch++ }, func(v *Authority) { v.Generation++ },
	} {
		v := a
		alter(&v)
		if p.Check(q, v, now) != ErrDenied {
			t.Fatal(v)
		}
	}
	for _, alter := range []func(*Command){
		func(v *Command) { v.Deadline = "2030-01-01T00:00:00Z" }, func(v *Command) { v.Phase = Compensate }, func(v *Command) { v.ResourceSetDigest = q.PlanDigest }, func(v *Command) { v.PlanDigest = q.ResourceSetDigest },
	} {
		v := q
		alter(&v)
		if p.Check(v, a, now) != ErrConflict {
			t.Fatal(v)
		}
	}
	for _, alter := range []func(*Command){
		func(v *Command) { v.Owner = "foreign" }, func(v *Command) { v.Version++ }, func(v *Command) { v.OperationID = "a/b" }, func(v *Command) { v.Deadline = "2026-02-31T00:00:00Z" }, func(v *Command) { v.Epoch = maxCounter + 1 },
	} {
		v := q
		alter(&v)
		if p.Check(v, a, now) != ErrInvalid {
			t.Fatal(v)
		}
	}
	a.Supported &^= Tunnel
	if p.Check(q, a, now) != ErrIncompatible {
		t.Fatal(a)
	}
}

func TestResourceOverlap(t *testing.T) {
	raw := Resource{"host", "mark", "raw", 0x40000000, 0x40000000}
	mark := Resource{"host", "mark", "foreign", 1297436754, 0xffffffff}
	test := func(want error, items ...Resource) {
		t.Helper()
		_, err := Stage(Apply, 1, 1, [32]byte{3}, Window{100, 110}, Linux|IPv4, items)
		if err != want {
			t.Fatal(err, items)
		}
	}
	test(ErrConflict, raw, mark)
	test(ErrConflict, raw, raw)
	mark.Namespace = "other"
	test(nil, raw, mark)
	mark.Namespace = "host"
	mark.Mark = 17
	test(nil, raw, mark)
	mark.Mask = 0
	test(ErrInvalid, mark)
	test(ErrInvalid)
	for _, kind := range []string{"queue", "tunnel", "shell", "xdp"} {
		test(ErrInvalid, Resource{Namespace: "host", Kind: kind, ID: "target"})
	}
}

func TestBrokerWire(t *testing.T) {
	data, err := os.ReadFile("../../docs/core-v2/contracts/platform.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples []json.RawMessage
	if err = json.Unmarshal(data, &examples); err != nil || len(examples) != 4 {
		t.Fatal(err)
	}
	raw := examples[2]
	q, err := DecodeCommand(raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err := DecodeReceipt(examples[3], q)
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{`"epoch":2,`, `"\u0065poch":3,`, `"Epoch":3,`, `"extra":null,`} {
		if _, err := DecodeCommand([]byte("{" + prefix + string(raw[1:]))); err != ErrInvalid {
			t.Fatal(prefix, err)
		}
	}
	if _, err := DecodeCommand(append([]byte(string(raw)), []byte(" {}")...)); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err := DecodeCommand([]byte(strings.Repeat(" ", 4096) + string(raw))); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err := DecodeCommand([]byte(strings.Replace(string(raw), "operationId", "OperationId", 1))); err != ErrInvalid {
		t.Fatal(err)
	}
	for _, extra := range []string{`"error":"",`, `"error":null,`, `"status":"unknown",`} {
		if _, err := DecodeReceipt([]byte("{"+extra+string(examples[3][1:])), q); err != ErrInvalid {
			t.Fatal(extra, err)
		}
	}
	r.Status, r.Error = "unknown", "timeout"
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeReceipt(body, q); err != nil || got != r {
		t.Fatal(err)
	}
	q.OperationID = "other"
	if _, err := DecodeReceipt(body, q); err != ErrConflict {
		t.Fatal(err)
	}
}
