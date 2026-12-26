package pilot

import (
	"context"
	"fmt"
	"time"

	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/store"
)

// Maintenance belongs to one installation, not one profile. The zero
// value only maintains SQLite. A host must explicitly enroll and initialize
// a protected backup catalog before supplying Backups. Never initialize
// or select a snapshot implicitly, even on a missing or damaged catalog.
// Report runs serially, before readiness and on each pass. It must honor
// cancellation. Failure of a required task stops this fleet.
type Maintenance struct {
	Interval time.Duration
	Backups  *store.BackupSchedule
	Report   func(context.Context, MaintenanceReport) error
}

// Copies and restore rehearsals can take longer than a profile operation.
// Cap them separately without relaxing readiness or command deadlines.
const backupTimeout = 2 * time.Minute

type MaintenanceReport struct {
	At             time.Time
	WAL            store.WALReport
	Backup         store.BackupRun
	BackupDeferred bool
}

// WithMaintenance uses the same inventory and owner barriers as WithFleet.
func WithMaintenance(ctx context.Context, policy Maintenance, use func(context.Context) error, owners ...*Owner) error {
	if use == nil {
		return op.ErrInvalid
	}
	return runFleet(ctx, use, owners, policy)
}

func (m *Maintenance) prepare() error {
	if m.Interval == 0 {
		m.Interval = 10 * time.Second
	}
	if m.Interval < time.Second || m.Interval > time.Hour {
		return op.ErrInvalid
	}
	if m.Backups != nil {
		schedule := *m.Backups
		m.Backups = &schedule
	}
	return nil
}

func (m Maintenance) pass(ctx context.Context, db *store.Store, startup bool) error {
	wal, err := db.MaintainWAL(ctx)
	if err != nil {
		return fmt.Errorf("WAL maintenance: %w", err)
	}
	r := MaintenanceReport{At: time.Now().UTC(), WAL: wal}
	if m.Backups != nil {
		// Startup has verified the existing catalog. Schedule the next
		// potentially expensive snapshot after the readiness barrier.
		if startup || wal.After.AdmissionBlocked() || wal.Deferred {
			r.BackupDeferred = true
		} else {
			r.Backup, err = m.Backups.RunDue(ctx, db, r.At)
			if err != nil {
				return fmt.Errorf("scheduled backup: %w", err)
			}
		}
	}
	if m.Report != nil {
		if err := m.Report(ctx, r); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// One timer per store. Reset after completion to avoid catch-up storms.
func (m Maintenance) loop(ctx context.Context, db *store.Store, timeout time.Duration) error {
	if m.Backups != nil {
		timeout = backupTimeout
	}
	timer := time.NewTimer(m.Interval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			work, cancel := context.WithTimeout(ctx, timeout)
			err := m.pass(work, db, false)
			cancel()
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				return err
			}
			timer.Reset(m.Interval)
		}
	}
}
