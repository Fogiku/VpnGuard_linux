package services

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func service(id string, log *[]string, deps ...string) Service {
	s := Service{ID: id, Version: 1,
		Start: func(context.Context) error { *log = append(*log, "+"+id); return nil },
		Stop:  func(ctx context.Context) error { *log = append(*log, "-"+id); return ctx.Err() }}
	for _, d := range deps {
		s.Requires = append(s.Requires, Dependency{d, 1})
	}
	return s
}

func TestValidationBeforeEffects(t *testing.T) {
	var log []string
	a := service("a", &log)
	b := service("b", &log, "a")
	b.Version = 2
	for _, input := range [][]Service{
		nil, make([]Service, MaxServices+1), {a, a}, {service("bad id", &log)}, {b},
		{service("a", &log, "a")}, {service("a", &log, "b"), service("b", &log, "a")},
		{a, service("b", &log, "a", "a")}, {a, b, service("c", &log, "b")},
		{a, {ID: "b", Version: 1}}, {a, service("b", &log, make([]string, MaxDependencies+1)...)},
	} {
		if p, err := Compile(input); err == nil || p != nil {
			t.Fatalf("accepted %v", input)
		}
	}
	if len(log) > 0 {
		t.Fatal(log)
	}
}

func TestOrderAndPlanIsolation(t *testing.T) {
	var log []string
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	input := []Service{service("api", &log, "state", "db"), service("state", &log, "db"), service("db", &log)}
	p, err := Compile(input)
	if err != nil {
		t.Fatal(err)
	}
	input[0].Requires[0].ID = "other"
	input[1].Start = nil
	if err = p.Run(ctx, time.Second, time.Second, func(_ context.Context, f []Failure) error {
		if len(f) != 0 {
			t.Fatal(f)
		}
		log = append(log, "ready")
		cancel()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(log, []string{"+db", "+state", "+api", "ready", "-api", "-state", "-db"}) {
		t.Fatal(log)
	}
}

func TestOptionalFailureAndDependent(t *testing.T) {
	for _, optional := range []bool{false, true} {
		var log []string
		ctx, cancel := context.WithCancel(t.Context())
		fault := errors.New("source offline")
		s := service("source", &log)
		s.Optional = true
		s.Start = func(context.Context) error { return fault }
		d := service("display", &log, "source")
		d.Optional = optional
		p, err := Compile([]Service{service("base", &log), d, s})
		if err != nil {
			t.Fatal(err)
		}
		ready := false
		err = p.Run(ctx, time.Second, time.Second, func(_ context.Context, f []Failure) error {
			ready = true
			if len(f) != 2 || f[0].ID != "source" || !errors.Is(f[0].Err, fault) || f[1].ID != "display" {
				t.Fatal(f)
			}
			cancel()
			return nil
		})
		cancel()
		if ready != optional || (err == nil) != optional || !slices.Equal(log, []string{"+base", "-base"}) {
			t.Fatal(optional, ready, err, log)
		}
	}
}

func TestShutdownAfterFailure(t *testing.T) {
	for _, atReady := range []bool{false, true} {
		var log []string
		startErr, stopErr := errors.New("start"), errors.New("stop")
		b := service("b", &log, "a")
		b.Stop = func(context.Context) error { log = append(log, "-b"); return stopErr }
		c := service("c", &log, "b")
		if !atReady {
			c.Start = func(context.Context) error { return startErr }
		}
		p, err := Compile([]Service{b, service("a", &log), c})
		if err != nil {
			t.Fatal(err)
		}
		err = p.Run(t.Context(), time.Second, time.Second, func(context.Context, []Failure) error {
			if !atReady {
				t.Fatal("unexpected readiness")
			}
			return startErr
		})
		want := []string{"+a", "+b", "-b", "-a"}
		if atReady {
			want = []string{"+a", "+b", "+c", "-c", "-b", "-a"}
		}
		if !errors.Is(err, startErr) || !errors.Is(err, stopErr) || !slices.Equal(log, want) {
			t.Fatal(err, log)
		}
	}
}

func TestDeadlines(t *testing.T) {
	var log []string
	a := service("a", &log)
	wait := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	never := func(context.Context, []Failure) error { t.Fatal("unexpected readiness"); return nil }
	a.Start = wait
	p, err := Compile([]Service{a})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Run(t.Context(), 5*time.Millisecond, time.Second, never); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	a = service("a", &log)
	b := service("b", &log, "a")
	b.Stop = wait
	p, err = Compile([]Service{a, b})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err = p.Run(ctx, time.Second, 5*time.Millisecond, func(context.Context, []Failure) error { cancel(); return nil }); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err = p.Run(ctx, time.Second, time.Second, never); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if !slices.Equal(log, []string{"+a", "+b"}) {
		t.Fatal(log)
	}
}

// Exhaust all 64 DAGs with four ordered vertices and compare reversed input.
func TestOrderProperty(t *testing.T) {
	for mask := 0; mask < 64; mask++ {
		var log []string
		var input []Service
		bit := 1
		for i, id := range []string{"z", "a", "b", "c"} {
			s := service(id, &log)
			for j := 0; j < i; j++ {
				if mask&bit != 0 {
					s.Requires = append(s.Requires, Dependency{input[j].ID, 1})
				}
				bit <<= 1
			}
			input = append(input, s)
		}
		p, err := Compile(input)
		if err != nil {
			t.Fatal(err)
		}
		slices.Reverse(input)
		for _, s := range input {
			slices.Reverse(s.Requires)
		}
		q, err := Compile(input)
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for i, s := range p.order {
			if seen[s.ID] || s.ID != q.order[i].ID {
				t.Fatal(mask, s.ID)
			}
			for _, dep := range s.Requires {
				if !seen[dep.ID] {
					t.Fatal(mask, dep)
				}
			}
			seen[s.ID] = true
		}
		if len(seen) != 4 {
			t.Fatal(mask)
		}
	}
}

func TestOptionalStartupHasSeparateBudget(t *testing.T) {
	var log []string
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	optional := service("a", &log)
	optional.Optional = true
	var deadline time.Time
	optional.Start = func(step context.Context) error {
		deadline, _ = step.Deadline()
		return context.DeadlineExceeded
	}
	p, err := Compile([]Service{optional, service("b", &log)})
	if err != nil {
		t.Fatal(err)
	}
	err = p.Run(ctx, time.Second, time.Second, func(boot context.Context, f []Failure) error {
		end, _ := boot.Deadline()
		if deadline.IsZero() || !deadline.Before(end) || len(f) != 1 || !errors.Is(f[0].Err, context.DeadlineExceeded) {
			t.Fatal(deadline, end, f)
		}
		cancel()
		return nil
	})
	if err != nil || !slices.Equal(log, []string{"+b", "-b"}) {
		t.Fatal(err, log)
	}
}
