package runtimehost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"vpnguard/internal/core/config"
	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/store"
	"vpnguard/internal/core/workflow"
)

func TestRuntimeFleetInventory(t *testing.T) {
	for _, names := range [][]string{nil, {""}, {"home", "home"}, {".."}, {"home/office"}, make([]string, pilot.MaxProfiles+1)} {
		root := filepath.Join(t.TempDir(), "fleet")
		if err := InitFleet(t.Context(), root, names); err == nil {
			t.Fatal("invalid inventory", names)
		}
		if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("created invalid root", err)
		}
	}
	ctx := t.Context()
	for _, fault := range []string{"missing", "extra", "symlink", "drift", "mixed"} {
		t.Run(fault, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "fleet")
			if err := InitFleet(ctx, root, []string{"office", "home"}); err != nil {
				t.Fatal(err)
			}
			bad := filepath.Join(root, "profiles", "office")
			var err error
			switch fault {
			case "missing":
				err = os.Rename(bad, filepath.Join(root, "missing"))
			case "extra":
				opts, _ := layout(root)
				err = store.WithActive(ctx, opts.Directory, func(db *store.Store) error { return db.InitScope(ctx, "extra", []byte("baseline")) })
			case "symlink":
				if err = os.Rename(bad, filepath.Join(root, "outside")); err == nil {
					err = os.Symlink(filepath.Join(root, "outside"), bad)
				}
			case "drift":
				_, pool := profileLayout(root, "office", true)
				err = pool.Transfer(ctx, "other", 2)
			case "mixed":
				err = os.Mkdir(filepath.Join(root, "simulator"), 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := SetProfile(ctx, root, "home", 0, 4, 50, "one"); err == nil {
				t.Fatal("partial admission")
			}
			if err := Set(ctx, root, 0, 4, 50, "one"); err == nil {
				t.Fatal("single profile accepted fleet root")
			}
			_, p := profileLayout(root, "home", true)
			if r, err := p.Receipt(ctx); err != nil || r.Writes != 0 {
				t.Fatal(r, err)
			}
			d := new(dependency)
			err = RunFleet(ctx, root, []Service{d}, func(FleetEvent) error { return errors.New("unexpected readiness") })
			if err == nil || !slices.Equal(d.steps, []string{"close"}) {
				t.Fatal(d.steps, err)
			}
		})
	}
}

func TestRuntimeFleetMax(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	root := filepath.Join(t.TempDir(), "fleet")
	names := make([]string, pilot.MaxProfiles)
	for i := range names {
		names[i] = fmt.Sprintf("profile-%02d", len(names)-1-i)
	}
	if err := InitFleet(ctx, root, names); err != nil {
		t.Fatal(err)
	}
	for _, idx := range []int{0, 0, len(names) - 1} {
		if err := SetProfile(ctx, root, names[idx], 0, 4, 50, "one"); err != nil {
			t.Fatal(err)
		}
	}
	if err := SetProfile(ctx, root, "unknown", 0, 4, 50, "one"); !errors.Is(err, operation.ErrInvalid) {
		t.Fatal(err)
	}
	if err := SetProfile(ctx, root, names[0], 0, 4, 50, "stale"); err == nil {
		t.Fatal("stale revision accepted")
	}
	if err := SetProfile(ctx, root, names[0], 0, 5, 50, "one"); err == nil {
		t.Fatal("same token changed command")
	}
	var states []kernel.State
	err := RunFleet(ctx, root, nil, func(e FleetEvent) error {
		states = append(states, e.State)
		if len(e.Profiles) != len(names) || e.Schema != "vpnguard.core-fleet.v1" {
			return errors.New("incomplete fleet")
		}
		for i, p := range e.Profiles {
			rev := uint64(0)
			if i == 0 || i == len(names)-1 {
				rev = 1
			}
			if p.Scope != names[len(names)-i-1] || p.Revision != rev || p.Generation != rev+1 {
				return fmt.Errorf("wrong profile %d: %+v", i, p)
			}
		}
		if e.State == kernel.Ready {
			e.Profiles[0].Revision = 999
			if err := SetProfile(ctx, root, names[1], 0, 4, 50, "two"); !errors.Is(err, store.ErrBusy) {
				return fmt.Errorf("unlocked store: %v", err)
			}
			cancel()
		}
		return nil
	})
	if err != nil || !slices.Equal(states, []kernel.State{kernel.Ready, kernel.Stopped}) {
		t.Fatal(states, err)
	}
}

type fleetService struct {
	name string
	hook func(string) error
}

func (s *fleetService) Start(context.Context) error { return s.hook("start" + s.name) }
func (s *fleetService) Check(context.Context) error { return s.hook("check" + s.name) }
func (s *fleetService) Stop(context.Context) error  { return s.hook("stop" + s.name) }
func (s *fleetService) Close() error                { return s.hook("close" + s.name) }

func TestRuntimeFleetServices(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fleet")
	if err := InitFleet(t.Context(), root, []string{"home", "office"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ fail, want string }{
		{"startB", "startA startB stopA closeB closeA"},
		{"checkA", "startA startB checkA stopB stopA closeB closeA"},
		{"checkB", "startA startB checkA checkB stopB stopA closeB closeA"},
		{"ready", "startA startB checkA checkB ready stopB stopA closeB closeA"},
		{"stopB", "startA startB checkA checkB ready stopB stopA closeB closeA"},
		{"closeB", "startA startB checkA checkB ready stopB stopA closeB closeA"},
		{"tick", "startA startB checkA checkB ready checkA checkB stopB stopA closeB closeA"},
		{"", "startA startB checkA checkB ready stopB stopA closeB closeA stopped"},
	} {
		t.Run(tc.fail, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			failure := errors.New("dependency failure")
			var steps []string
			ready := false
			hook := func(step string) error {
				steps = append(steps, step)
				if strings.HasPrefix(step, "close") {
					err := store.WithActive(t.Context(), filepath.Join(root, "store"), func(*store.Store) error { return nil })
					if !errors.Is(err, store.ErrBusy) {
						t.Errorf("lock lost before Close: %v", err)
					}
				}
				if step == tc.fail || tc.fail == "tick" && ready && step == "checkB" {
					return failure
				}
				return nil
			}
			deps := []Service{&fleetService{"A", hook}, &fleetService{"B", hook}}
			err := RunFleet(ctx, root, deps, func(e FleetEvent) error {
				if e.State == kernel.Ready {
					ready = true
					if tc.fail != "tick" {
						cancel()
					}
				}
				return hook(string(e.State))
			})
			if tc.fail != "" && !errors.Is(err, failure) || tc.fail == "" && err != nil || strings.Join(steps, " ") != tc.want {
				t.Fatal(steps, tc.want, err)
			}
		})
	}
}

func TestRuntimeFleetRecovery(t *testing.T) {
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "fleet")
	if err := InitFleet(ctx, root, []string{"office", "home"}); err != nil {
		t.Fatal(err)
	}
	opts, pool := profileLayout(root, "office", true)
	// Simulate process loss after a grant was journaled but before dispatch.
	err := store.WithActive(ctx, opts.Directory, func(db *store.Store) error {
		coord, err := workflow.Open(ctx, db, opts.Scope, opts.Baseline)
		if err != nil {
			return err
		}
		req := config.Request{Settings: config.Settings{Schema: 1, Parallel: 4, TimeoutMS: 99}, Reason: "interrupted"}
		plan, err := coord.Preview(req)
		if err != nil {
			return err
		}
		_, grant, err := coord.Start(ctx, workflow.Command{Actor: "operator", Token: "lost", Epoch: opts.Epoch, Deadline: time.Now().Add(time.Minute), Request: req, Digest: plan.Digest})
		if err == nil && !grant {
			return errors.New("missing initial grant")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		work, cancel := context.WithCancel(ctx)
		dep := &fleetService{"A", func(step string) error {
			if step == "startA" {
				r, err := pool.Receipt(ctx)
				if err != nil || !r.Sealed || r.Writes != 0 || r.ID == "" {
					return fmt.Errorf("dependency started before recovery: %+v %v", r, err)
				}
			}
			return nil
		}}
		err = RunFleet(work, root, []Service{dep}, func(e FleetEvent) error {
			cancel()
			if !slices.Equal(e.Profiles, []ProfileState{{"home", 0, 1}, {"office", 0, 3}}) {
				return fmt.Errorf("unverified head: %+v", e.Profiles)
			}
			return nil
		})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestRuntimeFleetInvalidServices(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fleet")
	if err := InitFleet(t.Context(), root, []string{"home"}); err != nil {
		t.Fatal(err)
	}
	a := new(dependency)
	for _, services := range [][]Service{{a, a}, {a, nil}, {a, (*dependency)(nil)}} {
		a.steps = nil
		err := RunFleet(t.Context(), root, services, func(e FleetEvent) error { return errors.New("unexpected readiness") })
		if err == nil || !slices.Equal(a.steps, []string{"close"}) {
			t.Fatal(a.steps, err)
		}
	}
}

func TestRuntimeSingleRejectsUnknownInventory(t *testing.T) {
	ctx := t.Context()
	root := filepath.Join(t.TempDir(), "single")
	if err := Init(ctx, root); err != nil {
		t.Fatal(err)
	}
	opts, _ := layout(root)
	err := store.WithActive(ctx, opts.Directory, func(db *store.Store) error {
		return db.InitScope(ctx, "extra", []byte("baseline"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = Set(ctx, root, 0, 4, 50, "one"); !errors.Is(err, store.ErrIntegrity) {
		t.Fatal(err)
	}
	err = Run(ctx, root, nil, func(Event) error { return errors.New("unexpected readiness") })
	if !errors.Is(err, store.ErrIntegrity) {
		t.Fatal(err)
	}
}
