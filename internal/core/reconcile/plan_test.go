package reconcile

import (
	"slices"
	"testing"
	"time"

	"vpnguard/internal/core/state"
)

var start = time.Unix(100, 0).UTC()

const writer = "core.policy"

type fixture struct {
	t       *testing.T
	key     state.Key
	object  *state.Object
	version state.Version
}

func setup(t *testing.T, scope string) *fixture {
	t.Helper()
	k := state.Key{Type: "policy", ID: "test", Scope: scope}
	o, err := state.New(k, state.Owners{Desired: "config", Observed: "reader", Applied: "engine", Runtime: "runtime", Recovery: "journal"})
	if err != nil {
		t.Fatal(err)
	}
	x := &fixture{t, k, o, state.Version{Revision: 1, Generation: 1}}
	x.publish(state.Desired, 1, start)
	return x
}

func (x *fixture) publish(kind state.Kind, digest byte, at time.Time) {
	x.t.Helper()
	owner := map[state.Kind]string{state.Desired: "config", state.Applied: "engine", state.Observed: "reader", state.Recovery: "journal"}[kind]
	r := state.Record{Key: x.key, Kind: kind, Owner: owner, Source: "test", Version: x.version, Recorded: at, Digest: [32]byte{digest}}
	if kind == state.Observed {
		r.Expires = at.Add(time.Minute)
	}
	if err := x.object.Publish(r, at); err != nil {
		x.t.Fatal(err)
	}
}

func (x *fixture) input(at time.Time) Input {
	return Input{x.key, x.object.Snapshot(at), writer, 7, true}
}

func expect(t *testing.T, in Input, now time.Time, want Status) Plan {
	t.Helper()
	p, err := Build(writer, now, []Input{in}, 1)
	if err != nil || len(p.Findings) != 1 || p.Findings[0].Status != want || (len(p.Repairs) == 1) != (want == Drift) {
		t.Fatalf("want %s, got %+v, %v", want, p, err)
	}
	return p
}

func TestDriftAndReadback(t *testing.T) {
	x := setup(t, "lan")
	expect(t, x.input(start), start, Observe)
	x.publish(state.Observed, 2, start)
	in := x.input(start)
	r := expect(t, in, start, Drift).Repairs[0]
	if !r.StillNeeded(in, start) || r.Target().Digest[0] != 1 || r.Epoch() != 7 {
		t.Fatal("lost target")
	}
	late := start.Add(time.Minute)
	expect(t, in, late, Observe)
	if r.StillNeeded(in, late) {
		t.Fatal("expired evidence")
	}
	effect := start.Add(time.Second)
	if r.Verified(in, effect, effect) {
		t.Fatal("old observation")
	}
	x.publish(state.Observed, 1, effect)
	if r.Verified(x.input(effect), effect, effect) {
		t.Fatal("observation at effect time")
	}
	after := effect.Add(time.Second)
	x.publish(state.Observed, 1, after)
	in = x.input(after)
	expect(t, in, after, Confirm)
	if r.StillNeeded(in, after) || !r.Verified(in, effect, after) {
		t.Fatal("wrong verification")
	}
	if r.Verified(in, start.Add(-time.Second), after) || r.Verified(in, effect, after.Add(time.Minute)) {
		t.Fatal("invalid observation window")
	}
	x.publish(state.Applied, 1, after)
	expect(t, x.input(after), after, Current)
	x.publish(state.Observed, 3, after.Add(time.Second))
	expect(t, x.input(after.Add(time.Second)), after.Add(time.Second), Drift)
	x.version.Generation++
	x.publish(state.Desired, 1, after.Add(time.Second))
	expect(t, x.input(after.Add(time.Second)), after.Add(time.Second), Observe)
	x.publish(state.Observed, 1, after.Add(time.Second))
	if r.Verified(x.input(after.Add(time.Second)), effect, after.Add(time.Second)) {
		t.Fatal("other generation")
	}
}

func TestEffectRequiresUnexpiredEvidence(t *testing.T) {
	x := setup(t, "one")
	x.publish(state.Observed, 2, start)
	r := expect(t, x.input(start), start, Drift).Repairs[0]
	expired := start.Add(time.Minute)
	after := expired.Add(time.Second)
	x.publish(state.Observed, 1, after)
	if r.Verified(x.input(after), expired, after) {
		t.Fatal("effect after observation expired")
	}
}

func TestBoundaries(t *testing.T) {
	x := setup(t, "one")
	x.publish(state.Observed, 2, start)
	in := x.input(start)
	r := expect(t, in, start, Drift).Repairs[0]
	for _, tc := range []struct {
		owner   string
		epoch   uint64
		enabled bool
		status  Status
	}{
		{"legacy", 7, true, Foreign}, {"", 7, true, Blocked}, {writer, 0, true, Blocked}, {writer, 7, false, Blocked},
		{writer, 8, true, Drift}, {"reader", 7, true, Foreign},
	} {
		c := in
		c.Owner, c.Epoch, c.Enabled = tc.owner, tc.epoch, tc.enabled
		if !expect(t, c, start, tc.status).Findings[0].DriftSeen || r.StillNeeded(c, start) {
			t.Fatal("lost drift or reused stale repair", tc)
		}
	}
	x.publish(state.Recovery, 3, start)
	expect(t, x.input(start), start, Recovery)
	after := start.Add(time.Second)
	x.publish(state.Observed, 1, after)
	if r.Verified(x.input(after), start, after) {
		t.Fatal("unresolved recovery")
	}

	y := setup(t, "one")
	y.publish(state.Observed, 1, after)
	changed := y.input(after)
	changed.Epoch++
	if r.Verified(changed, start, after) {
		t.Fatal("epoch changed")
	}
	changed.Epoch--
	changed.Owner = "legacy"
	if r.Verified(changed, start, after) {
		t.Fatal("owner changed")
	}
	changed.Owner = "reader"
	p, err := Build("reader", after, []Input{changed}, 1)
	if err != nil || p.Findings[0].Status != Observe {
		t.Fatal("self verification")
	}
}

func TestBatchIsDeterministicAndNeverTruncated(t *testing.T) {
	var inputs []Input
	for _, scope := range []string{"z", "a", "b"} {
		x := setup(t, scope)
		x.publish(state.Observed, 2, start)
		inputs = append(inputs, x.input(start))
	}
	p, err := Build(writer, start, inputs, 3)
	if err != nil || len(p.Repairs) != 3 || p.Repairs[0].Target().Key.Scope != "a" || inputs[0].Key.Scope != "z" {
		t.Fatal(p, err)
	}
	slices.Reverse(inputs)
	q, err := Build(writer, start, inputs, 3)
	if err != nil || !slices.Equal(p.Repairs, q.Repairs) || !slices.Equal(p.Findings, q.Findings) {
		t.Fatal("order changed")
	}
	for _, n := range []int{0, 2} {
		q, err := Build(writer, start, inputs, n)
		if err != ErrLimit || len(q.Repairs) != 0 || len(q.Findings) != 3 {
			t.Fatal("partial plan", q, err)
		}
	}
	wrong := inputs[0]
	wrong.Key.Scope = "different"
	for _, tc := range []struct {
		in   []Input
		n    int
		want error
	}{
		{make([]Input, MaxObjects+1), 1, ErrLimit}, {inputs, MaxRepairs + 1, ErrLimit}, {inputs, -1, ErrLimit},
		{[]Input{inputs[0], inputs[0]}, 2, ErrInvalid}, {[]Input{wrong}, 1, ErrInvalid}, {[]Input{{}}, 1, ErrInvalid},
	} {
		q, err := Build(writer, start, tc.in, tc.n)
		if err != tc.want || len(q.Repairs) != 0 {
			t.Fatal(q, err)
		}
	}
	if _, err := Build("", start, inputs, 1); err != ErrInvalid {
		t.Fatal(err)
	}
}

func TestConfirmationLag(t *testing.T) {
	x := setup(t, "lag")
	x.publish(state.Observed, 1, start)
	confirmed := start.Add(2 * time.Second)
	x.publish(state.Applied, 1, confirmed)
	expect(t, x.input(confirmed), confirmed, Current)
	// An out-of-order mismatch predating the confirmation requires a new read.
	x.publish(state.Observed, 2, start.Add(time.Second))
	expect(t, x.input(confirmed), confirmed, Observe)
	newer := confirmed.Add(time.Second)
	x.publish(state.Observed, 2, newer)
	expect(t, x.input(newer), newer, Drift)
}
