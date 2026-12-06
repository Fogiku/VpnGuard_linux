package main

import (
	"fmt"
	"testing"
)

func TestEgressObservationsDistinguishFailureFromNoMeasurement(t *testing.T) {
	loss := 100.0
	probe := qualityResult{Sent: 5, Loss: &loss}
	if egressObservationState(true, nil) != "unmeasured" ||
		egressObservationState(false, &probe) != "unavailable" ||
		egressObservationState(true, &probe) != "no-reply" {
		t.Fatal("provider readiness, missing probes and ICMP failure were conflated")
	}
	loss, probe.Received = 20, 4
	if egressObservationState(true, &probe) != "degraded" {
		t.Fatal("packet loss was ignored")
	}
}

func TestQualityProbeBudgetRotatesAcrossProviders(t *testing.T) {
	networkTelemetry.Lock()
	old := networkTelemetry.qualityCursor
	networkTelemetry.qualityCursor = 0
	networkTelemetry.Unlock()
	t.Cleanup(func() {
		networkTelemetry.Lock()
		networkTelemetry.qualityCursor = old
		networkTelemetry.Unlock()
	})
	var targets []qualityTarget
	for i := 0; i < maxQualityProbes+2; i++ {
		targets = append(targets, qualityTarget{ID: fmt.Sprint(i)})
	}
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		batch := qualityProbeBatch(targets)
		if len(batch) != maxQualityProbes {
			t.Fatalf("unexpected batch size: %d", len(batch))
		}
		for _, item := range batch {
			seen[item.ID] = true
		}
	}
	if len(seen) != len(targets) {
		t.Fatal("the probe budget starved a provider")
	}
}
