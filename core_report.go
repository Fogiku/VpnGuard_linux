package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"vpnguard/internal/command"
)

// The audited collector is part of the binary, including on repository upgrades.
// No paths, arguments or external addresses are accepted from the request.
//
//go:embed tools/corecheck/core_snapshot.py
var coreSnapshotScript string

var collectingCoreReport atomic.Bool

type coreReport struct {
	Pair        *pairEvidence              `json:"pairCheck,omitempty"`
	ClientPaths *clientPathReport          `json:"clientPaths,omitempty"`
	LastArchive *archiveEvidence           `json:"lastVerifiedArchive,omitempty"`
	LastExport  *copyEvidence              `json:"lastConfigExport,omitempty"`
	LastCopy    *copyEvidence              `json:"lastVerifiedConfigCopy,omitempty"`
	Schema      string                     `json:"schema"`
	Version     string                     `json:"version"`
	Simulation  bool                       `json:"simulation"`
	CapturedUTC string                     `json:"capturedUtc"`
	Inventory   map[string]json.RawMessage `json:"inventory"`
	RoutingIPv6 *coreIPv6Rules             `json:"routingIPv6"`
	RoutingIPv4 *coreRouteReport           `json:"routingIPv4"`
}

func collectCoreReport(ctx context.Context, options map[string]json.RawMessage) (any, error) {
	if string(options["clientPaths"]) == "true" {
		return collectReport(ctx, func(ctx context.Context, report *coreReport) { report.ClientPaths = measureClientPaths(ctx, nil) })
	}
	return collectReport(ctx, nil)
}

func collectReport(ctx context.Context, capture func(context.Context, *coreReport)) (any, error) {
	if !collectingCoreReport.CompareAndSwap(false, true) {
		return nil, errors.New("отчёт Core уже формируется, повторите через несколько секунд")
	}
	defer collectingCoreReport.Store(false)
	report := coreReport{Schema: "vpnguard.core-report.v1", Version: Version, Simulation: Sim, CapturedUTC: time.Now().UTC().Format(time.RFC3339)}
	if Sim {
		// A simulator must not inspect the host running it.
		return report, nil
	}
	parent, release := gatewayCommands.Bind(ctx)

	budget := 40 * time.Second
	if capture != nil {
		budget += 15 * time.Second
	}
	parent, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	defer release()
	if capture != nil {
		capture(parent, &report)
	}
	output, _, code := command.Run(parent, 40*time.Second, coreSnapshotScript, "/usr/bin/python3",
		[]string{"-I", "-B", "-", "--sample", fmt.Sprintf("--guard-sha256=%x", sha256.Sum256(routeGuardSource)), "--data=" + DataDir}, true, nil)
	if code != 0 || len(output) > 128<<10 || json.Unmarshal([]byte(output), &report.Inventory) != nil ||
		string(report.Inventory["schema"]) != `"vpnguard.inventory.v1"` {
		return nil, errors.New("не удалось собрать отчёт Core. Проверьте доступность Python 3 на шлюзе и повторите сбор")
	}
	// Only the standalone baseline tool compares to the historic 1.9.173 tag.
	delete(report.Inventory, "runningMatches1_9_173")
	report.recordCopies(currentCopyRecords())
	report.RoutingIPv4, report.RoutingIPv6 = collectCoreRouting(parent)
	return report, nil
}

// Use one snapshot for the last operation, last export and archive check.
// The encrypted file digest stays in the agent.
func (report *coreReport) recordCopies(records copyRecords) {
	report.LastCopy = records.latest
	report.LastExport = records.exported
	report.LastArchive = records.archive
}

// Local labels have their own authenticated response. Never put them into
// coreReport or its downloadable JSON, including when a request is retried.
func collectCoreLabels(ctx context.Context, _ map[string]json.RawMessage) (any, error) {
	var result struct {
		Names []string `json:"localNames"`
	}
	if Sim {
		result.Names = []string{}
		return result, nil
	}
	if !collectingCoreReport.CompareAndSwap(false, true) {
		return nil, errors.New("повторите после завершения сбора Core")
	}
	defer collectingCoreReport.Store(false)
	parent, release := gatewayCommands.Bind(ctx)
	defer release()
	raw, _, code := command.Run(parent, 15*time.Second, coreSnapshotScript, "/usr/bin/python3",
		[]string{"-I", "-B", "-", "--local-names"}, true, nil)
	if code != 0 || len(raw) > 16<<10 || json.Unmarshal([]byte(raw), &result) != nil || result.Names == nil || len(result.Names) > 26 {
		return nil, errors.New("не удалось определить локальные имена")
	}
	return result, nil
}
