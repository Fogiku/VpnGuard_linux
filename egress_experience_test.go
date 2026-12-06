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
		batch := qualityProbeBatch(targets, maxQualityProbes)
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

func TestReachabilityNeedsComparableControl(t *testing.T) {
	loss, healthy := 100.0, 0.0
	path := qualityResult{ID: "one", Iface: "tun0", Target: "192.0.2.1", At: 100, Sent: 5, Loss: &loss}
	control := qualityResult{ID: "two", Iface: "tun1", Target: "192.0.2.2", At: 100, Sent: 5, Received: 5, Loss: &healthy}
	if result := compareEgressReachability([]qualityResult{path, control}, 101); len(result) != 1 || result[0].State != "no-reply" {
		t.Fatalf("unrelated target used as control: %+v", result)
	}
	control.Target = path.Target
	if result := compareEgressReachability([]qualityResult{path, control}, 101); len(result) != 1 || result[0].State != "path-specific-no-reply" {
		t.Fatalf("same-target difference was lost: %+v", result)
	}
}

func TestProbeBudgetDefersOptionalWorkUnderMemoryPressure(t *testing.T) {
	if got := qualityProbeBudget(&byteUsage{Used: 1<<30 - 1024, Total: 1 << 30}); got != 2 {
		t.Fatalf("low-memory budget = %d", got)
	}
	if got := qualityProbeBudget(nil); got != maxQualityProbes {
		t.Fatalf("normal probe budget = %d", got)
	}
}
