package state

import (
	"sync"
	"testing"
	"time"
)

var (
	key     = Key{"policy", "home", "tenant"}
	owners  = Owners{"config", "engine", "reader", "supervisor", "engine"}
	instant = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

func object(t *testing.T) *Object {
	t.Helper()
	o, err := New(key, owners)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func record(k Kind, gen uint64) Record {
	r := Record{Key: key, Kind: k, Owner: [limit]string{"", "config", "engine", "reader", "supervisor", "engine"}[k],
		Source: "unit", Version: Version{1, gen}, Recorded: instant, Digest: [32]byte{1}}
	if k == Observed || k == Runtime {
		r.Expires = instant.Add(time.Second)
	}
	return r
}

func put(t *testing.T, o *Object, r Record, now time.Time, want error) {
	t.Helper()
	before := o.Snapshot(now)
	if err := o.Publish(r, now); err != want {
		t.Fatalf("%+v: got %v want %v", r, err, want)
	}
	if want != nil && before != o.Snapshot(now) {
		t.Fatal("rejected update modified snapshot")
	}
}

func TestIndependentViewsAndGeneration(t *testing.T) {
	o := object(t)
	for _, k := range []Kind{Applied, Observed, Runtime, Recovery} {
		put(t, o, record(k, 1), instant, ErrStale)
	}
	for _, k := range []Kind{Desired, Runtime, Recovery, Observed, Applied} {
		r := record(k, 1)
		put(t, o, r, instant, nil)
		put(t, o, r, instant, nil)
	}
	before := o.Snapshot(instant)
	next := record(Desired, 2)
	next.Digest[0] = 2 // recompile at unchanged revision
	put(t, o, next, instant, nil)
	after := o.Snapshot(instant)
	for k := Desired; k < limit; k++ {
		r, ok := before.Get(k)
		if !ok || r != record(k, 1) {
			t.Fatalf("old view %d", k)
		}
		last, current := after.Get(k)
		if current != (k == Desired) || k != Desired && last != r {
			t.Fatalf("new view %d", k)
		}
		put(t, o, r, instant, ErrStale)
	}
	applied := record(Applied, 2)
	applied.Digest = next.Digest
	put(t, o, applied, instant, ErrUnverified)
	for _, k := range []Kind{Kind(0), limit, 255} {
		if r, ok := after.Get(k); ok || r != (Record{}) {
			t.Fatal(k)
		}
	}
}

func TestBadIdentityAndInput(t *testing.T) {
	bad := owners
	bad.Observed = bad.Applied
	if _, err := New(key, bad); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err := New(Key{}, owners); err != ErrInvalid {
		t.Fatal(err)
	}
	if _, err := New(key, Owners{}); err != ErrInvalid {
		t.Fatal(err)
	}
	o := object(t)
	r := record(Desired, 1)
	put(t, o, r, instant, nil)
	for _, change := range []func(*Record){
		func(v *Record) { v.Key.Scope = "other" }, func(v *Record) { v.Source = "" },
		func(v *Record) { v.Kind = limit }, func(v *Record) { v.Version.Generation = 0 },
		func(v *Record) { v.Recorded = time.Time{} }, func(v *Record) { v.Expires = instant.Add(time.Second) },
		func(v *Record) { v.Digest = [32]byte{} },
	} {
		v := r
		change(&v)
		put(t, o, v, instant, ErrInvalid)
	}
	r.Owner = "reader"
	put(t, o, r, instant, ErrOwner)
	r = record(Desired, 1)
	r.Version.Revision++
	put(t, o, r, instant, ErrConflict)
	r.Version = Version{0, 2}
	put(t, o, r, instant, ErrStale)
	for _, k := range []Kind{Observed, Runtime} {
		r = record(k, 1)
		r.Expires = time.Time{}
		put(t, o, r, instant, ErrInvalid)
		r.Expires = instant
		put(t, o, r, instant, ErrInvalid)
	}
}

func TestObservationWindowAndDrift(t *testing.T) {
	o := object(t)
	put(t, o, record(Desired, 1), instant, nil)
	seen := record(Observed, 1)
	applied := record(Applied, 1)
	put(t, o, applied, instant, ErrUnverified)
	put(t, o, seen, instant.Add(-time.Millisecond), ErrStale)
	put(t, o, seen, seen.Expires, ErrStale)
	seen.Version.Revision++
	put(t, o, seen, instant, ErrStale)
	seen.Version.Revision--
	seen.Digest[0] = 2
	put(t, o, seen, instant, nil)
	put(t, o, applied, instant, ErrUnverified)
	seen.Digest = applied.Digest
	put(t, o, seen, instant, ErrConflict)
	now := instant.Add(time.Millisecond)
	seen.Recorded = now
	put(t, o, seen, now, nil)
	put(t, o, record(Observed, 1), now, ErrStale)
	put(t, o, applied, now, ErrUnverified)
	applied.Recorded = now
	put(t, o, applied, seen.Expires, ErrUnverified)
	if _, ok := o.Snapshot(seen.Expires).Get(Observed); ok {
		t.Fatal("expired observation")
	}
	put(t, o, applied, now, nil)
	if _, ok := o.Snapshot(seen.Expires).Get(Applied); !ok {
		t.Fatal("lost verified state")
	}
}

func TestConcurrentPublish(t *testing.T) {
	o := object(t)
	var wg sync.WaitGroup
	for i := 1; i <= 128; i++ {
		wg.Go(func() {
			for _, k := range []Kind{Desired, Observed, Applied} {
				err := o.Publish(record(k, uint64(i)), instant)
				if err != nil && err != ErrStale {
					t.Errorf("%d: %v", i, err)
				}
				snap := o.Snapshot(instant)
				desired, _ := snap.Get(Desired)
				for _, view := range []Kind{Observed, Applied} {
					if r, ok := snap.Get(view); ok && r.Version != desired.Version {
						t.Error("torn snapshot")
					}
				}
			}
		})
	}
	wg.Wait()
	for _, k := range []Kind{Desired, Observed, Applied} {
		if r, ok := o.Snapshot(instant).Get(k); !ok || r.Version.Generation != 128 {
			t.Fatal(k, r)
		}
	}
}
