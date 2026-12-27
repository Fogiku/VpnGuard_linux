package runtimehost

import (
	"context"
	"sync"

	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
)

// StorageEvent is a bounded local diagnostic. Never emit database paths,
// profile names, backup credentials, or raw operation data in this record.
type StorageEvent struct {
	Schema         string `json:"schema"`
	At             int64  `json:"at"`
	DatabaseBytes  int64  `json:"database_bytes"`
	WALBytes       int64  `json:"wal_bytes"`
	WALThreshold   int64  `json:"wal_threshold"`
	AvailableBytes int64  `json:"available_bytes"`
	ReserveBytes   int64  `json:"reserve_bytes"`
	Blocked        bool   `json:"admission_blocked"`
	Deferred       bool   `json:"checkpoint_deferred"`
	Truncated      bool   `json:"wal_truncated"`
}

// MonitorFleet is an opt-in local stream, separate from the v1 ready/stopped
// protocol. It does not enroll a backup catalog or enable retention.
func MonitorFleet(ctx context.Context, root string, emit func(any) error) error {
	if emit == nil {
		return operation.ErrInvalid
	}
	send := serialize(emit)
	return RunMaintainedFleet(ctx, root, nil, monitored(send), func(e FleetEvent) error { return send(e) })
}

func serialize(emit func(any) error) func(any) error {
	var mu sync.Mutex
	return func(e any) error { mu.Lock(); defer mu.Unlock(); return emit(e) }
}

func monitored(send func(any) error) pilot.Maintenance {
	return pilot.Maintenance{Report: func(_ context.Context, r pilot.MaintenanceReport) error {
		s := r.WAL.After
		return send(StorageEvent{Schema: "vpnguard.core-storage.v1", At: r.At.Unix(), DatabaseBytes: s.Pages * s.PageBytes,
			WALBytes: s.WALBytes, WALThreshold: s.WALThreshold, AvailableBytes: s.AvailableBytes, ReserveBytes: s.ReserveBytes,
			Blocked: s.AdmissionBlocked(), Deferred: r.WAL.Deferred, Truncated: r.WAL.Truncated})
	}}
}
