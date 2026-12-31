package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"vpnguard/internal/command"
	"vpnguard/internal/support"
)

// Rights are bound to one explicitly confirmed direct session. There is no
// fallback to the legacy /cmd dispatcher or to module actions with arguments.
func directDiagnosticsAccess(mode, confirm string, hours int) (support.DiagnosticsAccess, error) {
	var access support.DiagnosticsAccess
	if mode == "combined" {
		if confirm != "combined-login" || hours != 0 {
			return access, support.ErrConfig
		}
		return support.DiagnosticsAccess{Read: supportRead, Check: supportCheck}, nil
	}
	if mode == "openssh" {
		if confirm != "linux-login" || hours != 1 {
			return access, support.ErrConfig
		}
		return access, nil
	}
	if mode == "ssh" {
		access.Read = supportRead
	}
	if (mode == "ssh" || mode == "sealed") && confirm == "run-diagnostics" && hours == 1 {
		return support.DiagnosticsAccess{Read: supportRead, Check: supportCheck}, nil
	}
	if mode == "probe" && confirm == "check-only" || mode != "probe" && confirm == "read-report" {
		return access, nil
	}
	return support.DiagnosticsAccess{}, support.ErrConfig
}

func supportRead(ctx context.Context, name string) (any, error) {
	switch name {
	case "status":
		return readDiagnosticSnapshotV1(), nil
	case "network":
		return supportNetwork(ctx), nil
	case "resources":
		return gatewayResources(), nil
	case "events":
		return supportEvents(), nil
	case "core":
		return observeCore(time.Now()), nil
	case "flows":
		return map[string]any{"flows": flowsMod.snapshotCounts(), "dpi": flowsMod.diagnosticDPI(), "applications": summarizeApplications(time.Now())}, nil
	case "egress":
		return map[string]any{"egress": summarizeEgress(time.Now().Unix()), "linkQuality": diagnosticQualityWindow()}, nil
	case "telemetry":
		return telemetry.diagnosticWindow(time.Now().Unix()), nil
	case "issues":
		return supportIssues(snapshotAgentLog()), nil
	case "services":
		return supportServices(ctx)
	case "checks":
		// Only static IDs, never free-form messages, log lines or account data.
		diagMu.Lock()
		defer diagMu.Unlock()
		rows := map[string]bool{}
		for _, c := range diagRes {
			switch c.ID {
			case "sys.inet", "sys.forward", "sys.time", "sys.disk", "meduza.daemon", "meduza.signin", "meduza.killswitch", "meduza.connected", "meduza.iface", "meduza.traffic", "meduza.version", "wg.unit", "wg.enabled", "wg.file", "wg.endpoint", "awg.unit", "awg.handshake", "awg.traffic", "awg.table", "zapret.unit", "zapret.sites":
				rows[c.ID] = c.OK
			}
		}
		return map[string]any{"refreshing": supportRefreshing.Load(), "results": rows}, nil
	}
	return nil, support.ErrConfig
}

var supportRefreshing atomic.Bool
var errDiagnosticsBusy = errors.New("проверка недоступна или уже выполняется")

func supportCheck(ctx context.Context, name string) (any, error) {
	if ctx.Err() != nil || !liveKernel() || !webTailMode() || workers.Context().Err() != nil || routesStarting.Load() || requireNoRelease() != nil || requireNoNetplanChange() != nil {
		return nil, errDiagnosticsBusy
	}
	switch name {
	case "core-debug":
		if !allow("support.core-debug", 1, 10*time.Second) {
			return nil, errDiagnosticsBusy
		}
		return supportCoreDebug(ctx), ctx.Err()
	case "refresh":
		if !supportRefreshing.CompareAndSwap(false, true) {
			return nil, errDiagnosticsBusy
		}
		if !allow("support.refresh", 1, time.Minute) || !workers.Go(func() {
			defer supportRefreshing.Store(false)
			runChecks()
			remMod.supportAudit("Agent refresh completed")
		}) {
			supportRefreshing.Store(false)
			return nil, errDiagnosticsBusy
		}
		return map[string]string{"state": "accepted", "result": "checks"}, nil
	case "dns-check":
		if !moduleOperational(dnsMod) || !dnsMod.Status().Up || !allow("support.dns", 1, 10*time.Second) {
			return nil, errDiagnosticsBusy
		}
		start := time.Now()
		dnsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		result, err := lookupLocalDNS(dnsCtx, "example.com")
		outcome := "ok"
		switch {
		case dnsCtx.Err() != nil:
			outcome = "timeout"
		case err != nil:
			outcome = "query-failed"
		case len(result) == 0:
			outcome = "no-ipv4"
		}
		return map[string]any{"outcome": outcome, "responding": err == nil, "ipv4": len(result), "elapsedMs": time.Since(start).Milliseconds()}, nil
	case "egress-check":
		if !cfgBool("net.qualityEnabled", true) || !allow("support.egress", 1, 15*time.Second) {
			return nil, errDiagnosticsBusy
		}
		return supportEgressCheck(ctx)
	}
	return nil, support.ErrConfig
}

// An on-demand measurement never updates adaptive policy. Target and
// interfaces come from local settings, not the operator request.
func supportEgressCheck(ctx context.Context) (any, error) {
	ip := cfg("net.qualityIP", "1.1.1.1")
	budget := currentResourceBudget()
	finish, ok := beginOptionalWork(validQualityIP(ip), budget)
	if !ok {
		return nil, errDiagnosticsBusy
	}
	defer finish()
	rows := map[string]any{}
	for _, target := range currentQualityTargets() {
		if len(rows) >= budget.QualityProbes || ctx.Err() != nil {
			break
		}
		if !slices.Contains(diagnosticQualityPaths[:], target.ID) || !qualityIface.MatchString(target.Iface) {
			continue
		}
		out, _, code := command.Run(ctx, 2*time.Second, "", "env", []string{"LC_ALL=C", "ping", "-4", "-n", "-c", "2", "-i", "0.2", "-W", "1", "-w", "1", "-I", target.Iface, ip}, false, nil)
		r := parseQualityPing(out, code, 2)
		rows[target.ID] = map[string]any{"measured": r.Loss != nil, "received": r.Received, "sent": r.Sent, "avgMs": r.RTT, "lossPercent": r.Loss}
	}
	return rows, ctx.Err()
}

// Free-form logs can include credentials, peer identities and subprocess
// output. Return only time, severity and recognized diagnostic categories.
func supportIssues(lines []LogLine) []map[string]string {
	out := []map[string]string{}
	for i := len(lines) - 1; i >= 0 && len(out) < 40; i-- {
		l := lines[i]
		if l.Lvl != "WARN" && l.Lvl != "ERROR" {
			continue
		}
		if _, err := time.Parse("2006-01-02 15:04:05", l.T); err != nil {
			continue
		}
		text := strings.ToLower(l.Text)
		classify := func(tags ...string) string {
			for _, tag := range tags {
				if strings.Contains(text, tag) {
					return tag
				}
			}
			return "unknown"
		}
		out = append(out, map[string]string{"time": l.T, "level": l.Lvl,
			"areaHint":    classify("discord", "youtube", "meduza", "zapret", "nfqws", "tailscale", "wireguard", "dns", "ndpi", "nft", "маршрут", "диагностик", "обновлен"),
			"symptomHint": classify("timeout", "таймаут", "отказ", "недоступ", "ошибка", "перезапуск", "отключ", "защищённая диагностика включена")})
	}
	return out
}

func supportServices(ctx context.Context) (any, error) {
	if !liveKernel() {
		return nil, errDiagnosticsBusy
	}
	rows := map[string]string{}
	for id, unit := range map[string]string{"agent": "vpnguard", "meduza": "meduzavpnd", "zapret": zUnit, "tailscale": "tailscaled", "wg": wgMod.unit()} {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if id == "wg" && !qualityIface.MatchString(wgMod.iface()) {
			continue
		}
		out, _, _ := command.Run(ctx, 750*time.Millisecond, "", "systemctl", []string{"is-active", "--", unit + ".service"}, true, nil)
		state := strings.TrimSpace(out)
		switch state {
		case "inactive", "active", "failed", "activating", "deactivating", "reloading":
			rows[id] = state
		default:
			rows[id] = "unknown"
		}
	}
	return rows, nil
}
