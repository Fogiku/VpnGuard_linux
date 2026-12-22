package integration

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/profile"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
)

type interruptedPool struct {
	simulator.Pool
	cut            string
	applies, undos int
}

func (s *interruptedPool) Apply(ctx context.Context, c pilot.Change) error {
	s.applies++
	err := s.ApplyPartial(ctx, c)
	if errors.Is(err, pilot.ErrPartial) && s.cut == "before-cancel" {
		os.Exit(23)
	}
	return err
}

func (s *interruptedPool) Undo(ctx context.Context, c pilot.Compensation) error {
	s.undos++
	switch s.cut {
	case "before-undo":
		os.Exit(23)
	case "unavailable":
		return errors.New("undo unavailable")
	case "transfer":
		if err := s.Transfer(ctx, "other", c.Probe.Epoch+1); err != nil {
			return err
		}
	case "altered-grant":
		c.Effect.Before.Parallel++
	case "expired":
		c.Until = time.Now().Add(-time.Second)
	}
	if err := s.Pool.Undo(ctx, c); err != nil {
		return err
	}
	switch s.cut {
	case "after-undo":
		os.Exit(23)
	case "reply-lost":
		return errors.New("lost undo reply")
	}
	return nil
}

func (s *interruptedPool) Seal(ctx context.Context, p recovery.Probe) (pilot.Observation, error) {
	v, err := s.Pool.Seal(ctx, p)
	if err != nil {
		return v, err
	}
	switch s.cut {
	case "stale-readback":
		if s.undos != 0 {
			v.Recorded = time.Now().Add(-time.Hour)
		}
	case "wrong-owner":
		v.Owner = "other"
	case "wrong-epoch":
		v.Epoch++
	case "wrong-previous":
		v.Receipt.Before.Parallel++
	case "wrong-target":
		v.Receipt.Target.TimeoutMS++
	case "third-state":
		v.Actual.Parallel++
	case "wrong-id":
		v.Receipt.ID = "different"
	case "wrong-generation":
		v.Receipt.Generation++
	case "unfenced":
		v.Receipt.Sealed = false
	}
	return v, nil
}

func crashPartial(t *testing.T, opts pilot.Options, p simulator.Pool, cut string, restart bool) {
	t.Helper()
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPilotInterruptedCompensation$")
	child.Env = append(os.Environ(), "VPNGUARD_COMPENSATION="+cut, "VPNGUARD_COMPENSATION_DB="+opts.Directory, "VPNGUARD_COMPENSATION_POOL="+p.Directory)
	if restart {
		child.Env = append(child.Env, "VPNGUARD_COMPENSATION_RESTART=1")
	}
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatalf("%s: %v %s", cut, err, out)
	}
}

func checkPartial(t *testing.T, opts pilot.Options, p simulator.Pool, phase op.Phase, cancelled bool, undos uint64) {
	t.Helper()
	ctx := t.Context()
	e, err := p.Receipt(ctx)
	if err != nil || e.Writes != 1 || e.Undos != undos || e.Partial != (undos == 0) || e.Before != opts.Baseline {
		t.Fatal(e, err)
	}
	if undos == 1 && (!e.Sealed || e.Actual != e.Before) {
		t.Fatal(e)
	}
	if err := store.WithActive(ctx, opts.Directory, func(db *store.Store) error {
		r, err := db.Get(ctx, e.ID)
		if err != nil || r.Phase != phase || !r.Claimed || r.Cancelled != cancelled {
			t.Fatal(r, err)
		}
		b, err := db.PolicyBatch(ctx, opts.Scope, 1)
		if err != nil || len(b.Events) != 0 {
			t.Fatal(b, err)
		}
		h, err := db.LoadHead(ctx, opts.Scope, profile.Normalized(opts.Scope, opts.Baseline))
		if phase == op.Compensated {
			if err != nil || h.Generation != r.Plan.Generation+1 || h.Revision != 0 {
				t.Fatal(h, err)
			}
		} else if !errors.Is(err, store.ErrUnresolved) {
			t.Fatal(h, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func recoverPartial(t *testing.T, opts pilot.Options, p simulator.Pool, cut string, wantUndos int) {
	t.Helper()
	f := &interruptedPool{Pool: p, cut: cut}
	o, stop, done := startPilot(t, opts, f)
	r := <-submit(t, o, edit(t, o))
	stop()
	if err := <-done; err != nil || r.Err != nil || !r.Replay || r.Phase != op.Compensated || f.applies != 0 || f.undos != wantUndos {
		t.Fatal(r, err, f)
	}
	checkPartial(t, opts, p, op.Compensated, true, 1)
}

func TestPilotInterruptedCompensation(t *testing.T) {
	if cut := os.Getenv("VPNGUARD_COMPENSATION"); cut != "" {
		opts := pilot.Options{Directory: os.Getenv("VPNGUARD_COMPENSATION_DB"), Scope: "home", Epoch: 7, Queue: 1, Timeout: 5 * time.Second, Baseline: pool(2)}
		f := &interruptedPool{Pool: simulator.Pool{Directory: os.Getenv("VPNGUARD_COMPENSATION_POOL")}, cut: cut}
		o, _, _ := startPilot(t, opts, f)
		if os.Getenv("VPNGUARD_COMPENSATION_RESTART") != "" {
			t.Fatal("restart did not stop inside compensation")
		}
		t.Fatal(<-submit(t, o, edit(t, o)))
	}
	for _, cut := range []string{"before-cancel", "before-undo", "after-undo"} {
		t.Run(cut, func(t *testing.T) {
			opts, p := lab(t)
			crashPartial(t, opts, p, cut, false)
			switch cut {
			case "before-cancel":
				checkPartial(t, opts, p, op.Applying, false, 0)
				// Interrupt the recovery procedure itself on two consecutive boots.
				crashPartial(t, opts, p, "before-undo", true)
				checkPartial(t, opts, p, op.Compensating, true, 0)
				crashPartial(t, opts, p, "after-undo", true)
				checkPartial(t, opts, p, op.Compensating, true, 1)
			case "before-undo":
				checkPartial(t, opts, p, op.Compensating, true, 0)
				recoverPartial(t, opts, p, "reply-lost", 1)
			case "after-undo":
				checkPartial(t, opts, p, op.Compensating, true, 1)
			}
			recoverPartial(t, opts, p, "", 0)
		})
	}
}

func TestPilotCompensationRejectsInconsistentEvidence(t *testing.T) {
	for _, cut := range []string{
		"wrong-id", "wrong-generation", "wrong-previous", "wrong-target", "wrong-owner", "wrong-epoch",
		"third-state", "unfenced", "transfer", "altered-grant", "expired", "unavailable", "stale-readback",
	} {
		t.Run(cut, func(t *testing.T) {
			opts, p := lab(t)
			crashPartial(t, opts, p, "before-cancel", false)
			f := &interruptedPool{Pool: p, cut: cut}
			o, err := pilot.New(opts, f)
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			if err = o.Run(ctx); !errors.Is(err, recovery.ErrPending) || o.Status().Ready || f.applies != 0 {
				t.Fatal(err, o.Status(), f)
			}
			if _, ok := o.Status().Views.Get(state.Recovery); !ok {
				t.Fatal("missing recovery checkpoint")
			}
			switch cut {
			case "transfer", "expired", "unavailable", "altered-grant":
				checkPartial(t, opts, p, op.Recovery, true, 0)
				if cut != "transfer" {
					recoverPartial(t, opts, p, "", 1)
				}
			case "stale-readback":
				checkPartial(t, opts, p, op.Recovery, true, 1)
				recoverPartial(t, opts, p, "", 0)
			default:
				checkPartial(t, opts, p, op.Recovery, false, 0)
				recoverPartial(t, opts, p, "", 1)
			}
		})
	}
}

func TestPilotCompensationRejectsChangedCheckpoint(t *testing.T) {
	opts, _ := lab(t)
	ctx := t.Context()
	err := store.WithActive(ctx, opts.Directory, func(db *store.Store) error {
		r := seedRecovery(t, db, 0)
		_, err := recovery.Recover(ctx, db, func(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
			// A concurrent transition invalidates the first observation.
			if _, err := db.Advance(ctx, p.ID, op.Verify, op.Evidence{}); err != nil {
				t.Fatal(err)
			}
			return op.Evidence{}, recovery.ErrNeedsCancel
		})
		if !errors.Is(err, op.ErrConflict) {
			t.Fatal(err)
		}
		next, err := db.Get(ctx, r.ID)
		if err != nil || next.Cancelled || next.Phase != op.Verifying {
			t.Fatal(next, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
