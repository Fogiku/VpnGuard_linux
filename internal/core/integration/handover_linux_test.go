package integration

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/simulator"
	"vpnguard/internal/core/state"
	"vpnguard/internal/core/store"
)

type handoverPool struct {
	simulator.Pool
	cut       string
	transfers int
}

func (p *handoverPool) TransferEpoch(ctx context.Context, change pilot.Transfer) error {
	p.transfers++
	switch p.cut {
	case "before":
		os.Exit(41)
	case "offline":
		return errors.New("transfer unavailable")
	}
	if err := p.Pool.TransferEpoch(ctx, change); err != nil {
		return err
	}
	switch p.cut {
	case "after":
		os.Exit(41)
	case "lost":
		return errors.New("transfer reply lost")
	}
	return nil
}

func crashHandover(t *testing.T, opts pilot.Options, p simulator.Pool, cut string) {
	t.Helper()
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPilotHandoverCrash$")
	child.Env = append(os.Environ(), "VPNGUARD_EPOCH_CUT="+cut, "VPNGUARD_EPOCH_DB="+opts.Directory, "VPNGUARD_EPOCH_POOL="+p.Directory)
	out, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 41 {
		t.Fatalf("%s: %v %s", cut, err, out)
	}
}

func TestPilotHandoverCrash(t *testing.T) {
	if cut := os.Getenv("VPNGUARD_EPOCH_CUT"); cut != "" {
		opts := pilot.Options{Directory: os.Getenv("VPNGUARD_EPOCH_DB"), Scope: "home", Epoch: 7, Queue: 1, Timeout: 5 * time.Second, Baseline: pool(2)}
		p := &handoverPool{Pool: simulator.Pool{Directory: os.Getenv("VPNGUARD_EPOCH_POOL")}, cut: cut}
		run := pilot.Handover
		if cut == "resume" {
			p.cut = "after"
			run = pilot.ResumeHandover
		}
		if err := run(t.Context(), opts, 8, p); err != nil {
			t.Fatal(err)
		}
		if cut == "confirmed" {
			os.Exit(41)
		}
		t.Fatal("expected abrupt exit")
	}
	for _, cut := range []string{"before", "after", "resume", "confirmed"} {
		t.Run(cut, func(t *testing.T) {
			ctx := t.Context()
			opts, p := lab(t)
			o, stop, done := startPilot(t, opts, p)
			cmd := edit(t, o)
			r := <-submit(t, o, cmd)
			if r.Err != nil || r.Phase != op.Committed {
				t.Fatal(r)
			}
			stop()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if cut == "resume" {
				crashHandover(t, opts, p, "before")
			}
			crashHandover(t, opts, p, cut)
			epoch := int64(8)
			if cut == "before" {
				epoch = 7
			}
			pending := cut != "confirmed"
			expected := opts
			expected.Epoch = epoch
			if pending {
				if err := member(t, expected, p).Run(ctx); !errors.Is(err, pilot.ErrHandoverPending) {
					t.Fatal(err)
				}
				if err := pilot.Handover(ctx, opts, 8, p); !errors.Is(err, pilot.ErrHandoverPending) {
					t.Fatal(err)
				}
			}
			tracked := &handoverPool{Pool: p}
			start := time.Now()
			status, err := pilot.DiagnoseHandover(ctx, opts, 8, tracked)
			if err != nil || status.Pending != pending || status.Epoch != epoch || status.Version.Revision != 1 ||
				status.Recorded.Before(start) || !status.Expires.After(status.Recorded) || tracked.transfers != 0 {
				t.Fatal(status, err, tracked.transfers)
			}
			if pending {
				if err = pilot.ResumeHandover(ctx, opts, 8, tracked); err != nil {
					t.Fatal(err)
				}
			}
			if err = pilot.ResumeHandover(ctx, opts, 8, tracked); !errors.Is(err, op.ErrConflict) {
				t.Fatal(err)
			}
			wantTransfers := 0
			if cut == "before" {
				wantTransfers = 1
			}
			if tracked.transfers != wantTransfers {
				t.Fatal("unexpected transfers", tracked.transfers)
			}
			status, err = pilot.DiagnoseHandover(ctx, opts, 8, tracked)
			if err != nil || status.Pending || status.Epoch != 8 {
				t.Fatal(status, err)
			}
			if err = member(t, opts, p).Run(ctx); !errors.Is(err, state.ErrUnverified) {
				t.Fatal(err)
			}
			opts.Epoch = 8
			o, stop, done = startPilot(t, opts, p)
			if replay := <-submit(t, o, cmd); replay.Err != nil || !replay.Replay || replay.ID != r.ID {
				t.Fatal(replay)
			}
			stop()
			if err = <-done; err != nil {
				t.Fatal(err)
			}
			actual, err := p.Receipt(ctx)
			if err != nil || actual.Writes != 1 || actual.ID != r.ID || actual.Epoch != 8 {
				t.Fatal(actual, err)
			}
		})
	}
}

func TestPilotHandoverRejectsUncertainty(t *testing.T) {
	ctx := t.Context()
	opts, p := lab(t)
	offline := &handoverPool{Pool: p, cut: "offline"}
	if err := pilot.Handover(ctx, opts, 8, offline); !errors.Is(err, pilot.ErrHandoverPending) {
		t.Fatal(err)
	}
	if err := pilot.ResumeHandover(ctx, opts, 9, p); !errors.Is(err, state.ErrUnverified) {
		t.Fatal(err)
	}
	for _, fault := range []string{"owner", "third-epoch", "stale", "unstable", "receipt", "settings"} {
		t.Run(fault, func(t *testing.T) {
			calls := 0
			f := faults{Pool: p, inspect: func(ctx context.Context, scope string) (pilot.Observation, error) {
				calls++
				v, err := p.Inspect(ctx, scope)
				switch fault {
				case "owner":
					v.Owner = "unknown"
				case "third-epoch":
					v.Epoch = 11
				case "stale":
					v.Recorded = v.Recorded.Add(-time.Hour)
				case "unstable":
					if calls%2 == 0 {
						v.Epoch = 8
					}
				case "receipt":
					v.Receipt.Partial = true
				case "settings":
					v.Actual.TimeoutMS++
				}
				return v, err
			}}
			if s, err := pilot.DiagnoseHandover(ctx, opts, 8, f); !errors.Is(err, state.ErrUnverified) || s.Epoch != 0 {
				t.Fatal(s, err)
			}
			if err := pilot.ResumeHandover(ctx, opts, 8, f); !errors.Is(err, state.ErrUnverified) {
				t.Fatal(err)
			}
			s, err := pilot.DiagnoseHandover(ctx, opts, 8, p)
			if err != nil || !s.Pending || s.Epoch != 7 {
				t.Fatal(s, err)
			}
		})
	}
	// The first attempt to resume changes the epoch but loses its reply.
	lost := &handoverPool{Pool: p, cut: "lost"}
	if err := pilot.ResumeHandover(ctx, opts, 8, lost); !errors.Is(err, pilot.ErrHandoverPending) {
		t.Fatal(err)
	}
	if err := pilot.ResumeHandover(ctx, opts, 8, lost); err != nil || lost.transfers != 1 {
		t.Fatal(err, lost.transfers)
	}
}

func TestPilotHandoverCorruptCheckpoint(t *testing.T) {
	ctx := t.Context()
	opts, p := lab(t)
	blocked := &handoverPool{Pool: p, cut: "offline"}
	if err := pilot.Handover(ctx, opts, 8, blocked); !errors.Is(err, pilot.ErrHandoverPending) {
		t.Fatal(err)
	}
	matches, err := filepath.Glob(filepath.Join(opts.Directory, ".handover-*"))
	if err != nil || len(matches) != 1 {
		t.Fatal(matches, err)
	}
	if err = os.WriteFile(matches[0], []byte("torn"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = member(t, opts, p).Run(ctx); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal(err)
	}
	if err = pilot.ResumeHandover(ctx, opts, 8, p); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal(err)
	}
	if r, err := p.Receipt(ctx); err != nil || r.Epoch != 7 {
		t.Fatal(r, err)
	}
}

func TestPilotHandoverRechecksDiagnosis(t *testing.T) {
	ctx := t.Context()
	opts, p := lab(t)
	offline := &handoverPool{Pool: p, cut: "offline"}
	if err := pilot.Handover(ctx, opts, 8, offline); !errors.Is(err, pilot.ErrHandoverPending) {
		t.Fatal(err)
	}
	status, err := pilot.DiagnoseHandover(ctx, opts, 8, p)
	if err != nil || !status.Pending || status.Epoch != 7 {
		t.Fatal(status, err)
	}
	// Another authority intervenes after the read-only diagnosis.
	if err = p.Transfer(ctx, "other", 9); err != nil {
		t.Fatal(err)
	}
	tracked := &handoverPool{Pool: p}
	if err = pilot.ResumeHandover(ctx, opts, 8, tracked); !errors.Is(err, state.ErrUnverified) || tracked.transfers != 0 {
		t.Fatal(err, tracked.transfers)
	}
	if err = member(t, opts, p).Run(ctx); !errors.Is(err, pilot.ErrHandoverPending) {
		t.Fatal(err)
	}
	if r, err := p.Receipt(ctx); err != nil || r.Owner != "other" || r.Epoch != 9 {
		t.Fatal(r, err)
	}
}
