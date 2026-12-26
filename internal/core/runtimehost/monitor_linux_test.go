package runtimehost

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/internal/core/kernel"
)

func TestMonitorFleet(t *testing.T) {
	root := filepath.Join(t.TempDir(), "pilot")
	if err := InitFleet(t.Context(), root, []string{"home"}); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("output closed")
	if err := MonitorFleet(t.Context(), root, func(v any) error {
		if _, ok := v.(StorageEvent); !ok {
			t.Errorf("unexpected readiness: %T", v)
		}
		return failure
	}); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	var order []any
	err := MonitorFleet(ctx, root, func(v any) error {
		order = append(order, v)
		if e, ok := v.(FleetEvent); ok && e.State == kernel.Ready {
			stop()
		}
		return nil
	})
	if err != nil || len(order) != 3 {
		t.Fatal(err, order)
	}
	s, ok := order[0].(StorageEvent)
	if !ok || s.At <= 0 || s.DatabaseBytes <= 0 || s.WALThreshold <= 0 || s.ReserveBytes <= 0 || s.WALBytes < 0 || s.Blocked || order[1].(FleetEvent).State != kernel.Ready || order[2].(FleetEvent).State != kernel.Stopped {
		t.Fatal(order)
	}
}
