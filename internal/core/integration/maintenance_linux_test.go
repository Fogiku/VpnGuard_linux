package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/runtimehost"
	"vpnguard/internal/core/store"
)

func TestFleetMaintenance(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	private := func() string {
		path := t.TempDir()
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	root := filepath.Join(private(), "core")
	if err := runtimehost.InitFleet(ctx, root, []string{"office", "home"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"office", "home"} {
		if err := runtimehost.SetProfile(ctx, root, name, 0, 4, 50, "same"); err != nil {
			t.Fatal(err)
		}
	}
	schedule := store.BackupSchedule{Archive: private(), Catalog: private(), Receiver: store.AuditReceiver{Installation: "fleet", Directory: private()},
		Interval: time.Second, Retention: store.BackupRetention{Keep: 2, MinAge: time.Second, Limit: 1}}
	dir := filepath.Join(root, "store")
	var first store.BackupRun
	if err := store.WithActive(ctx, dir, func(s *store.Store) error {
		events, err := s.PolicyBatch(ctx, "office", 1)
		if err != nil {
			return err
		}
		if err = s.Acknowledge(ctx, events.Events[0]); err != nil {
			return err
		}
		if _, err = schedule.Receiver.Enroll(ctx, s); err != nil {
			return err
		}
		first, err = schedule.Initialize(ctx, s, time.Now().Add(-time.Minute))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	initial := make(chan struct{}, 1)
	var reports []pilot.MaintenanceReport
	var states []kernel.State
	policy := pilot.Maintenance{Interval: time.Second, Backups: &schedule, Report: func(_ context.Context, r pilot.MaintenanceReport) error {
		reports = append(reports, r)
		if len(reports) == 1 {
			initial <- struct{}{}
		}
		if len(reports) == 3 {
			stop()
		}
		return nil
	}}
	err := runtimehost.RunMaintainedFleet(ctx, root, nil, policy, func(e runtimehost.FleetEvent) error {
		states = append(states, e.State)
		if e.State == kernel.Ready {
			select {
			case <-initial:
			default:
				return errors.New("ready without maintenance")
			}
			if err := store.WithActive(ctx, dir, func(*store.Store) error { return nil }); !errors.Is(err, store.ErrBusy) {
				return errors.New("lost lock")
			}
		}
		return nil
	})
	if err != nil || len(reports) != 3 || !slices.Equal(states, []kernel.State{kernel.Ready, kernel.Stopped}) {
		t.Fatal(reports, states, err)
	}
	if !reports[0].BackupDeferred || reports[0].Backup.Created {
		t.Fatal("snapshot spent readiness budget", reports[0])
	}
	for i, r := range reports[1:] {
		if r.WAL.After.AdmissionBlocked() || !r.Backup.Created || r.BackupDeferred || r.Backup.Removed != i {
			t.Fatal(r)
		}
	}
	if _, err = os.Stat(first.Latest.Path(schedule.Archive)); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	clone, point, err := schedule.RestoreLatest(t.Context(), filepath.Join(private(), "restored.db"))
	if err != nil || point != reports[2].Backup.Latest {
		t.Fatal(point, err)
	}
	defer clone.Close()
	for name, cursor := range map[string]int64{"home": 0, "office": 1} {
		batch, err := clone.PolicyBatch(t.Context(), name, 2)
		if err != nil || batch.Watermark != 1 || batch.Cursor != cursor || int64(len(batch.Events)) != 1-cursor {
			t.Fatal(batch, err)
		}
		if err := runtimehost.SetProfile(t.Context(), root, name, 0, 4, 50, "same"); err != nil {
			t.Fatal("lost idempotency after cleanup", err)
		}
	}
}

func TestFleetMaintenanceFailure(t *testing.T) {
	root := filepath.Join(t.TempDir(), "fleet")
	if err := runtimehost.InitFleet(t.Context(), root, []string{"home"}); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("report failed")
	for _, policy := range []pilot.Maintenance{
		{Interval: time.Millisecond},
		{Backups: &store.BackupSchedule{}},
		{Report: func(context.Context, pilot.MaintenanceReport) error { return fail }},
	} {
		announced := false
		err := runtimehost.RunMaintainedFleet(t.Context(), root, nil, policy, func(runtimehost.FleetEvent) error { announced = true; return fail })
		if announced || err == nil || policy.Report != nil && !errors.Is(err, fail) {
			t.Fatal(announced, err)
		}
	}
	if err := runtimehost.SetProfile(t.Context(), root, "home", 0, 4, 50, "after"); err != nil {
		t.Fatal(err)
	}
}

func TestFleetMaintenancePeriodicFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	root := filepath.Join(t.TempDir(), "fleet")
	if err := runtimehost.InitFleet(ctx, root, []string{"office", "home"}); err != nil {
		t.Fatal(err)
	}
	fault := errors.New("required reporter unavailable")
	calls := 0
	var states []kernel.State
	policy := pilot.Maintenance{Interval: time.Second, Report: func(context.Context, pilot.MaintenanceReport) error {
		calls++
		if calls > 1 {
			return fault
		}
		return nil
	}}
	err := runtimehost.RunMaintainedFleet(ctx, root, nil, policy, func(e runtimehost.FleetEvent) error {
		states = append(states, e.State)
		return nil
	})
	if !errors.Is(err, fault) || calls != 2 || !slices.Equal(states, []kernel.State{kernel.Ready}) {
		t.Fatal(err, calls, states)
	}
	if err := runtimehost.SetProfile(ctx, root, "home", 0, 4, 50, "restart"); err != nil {
		t.Fatal("lingering owner", err)
	}
}
