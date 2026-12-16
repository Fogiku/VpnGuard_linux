package main

import (
	"context"
	"os"
	"time"
)

const loadBits = screenLight | screenVideo

// Require zero transfers across three distinct methods under the same plan.
// One partial download or a successful control resets the sequence.
func (h searchHistory) needsLoadControl(plan screenPlan, now time.Time) bool {
	if plan&loadBits == 0 {
		return false
	}
	seen := map[string]bool{}
	for i := len(h) - 1; i >= 0; i-- {
		o := h[i]
		if now.Sub(o.At) > 30*time.Minute {
			break
		}
		if o.Source == "direct" && o.Plan == plan&loadBits {
			return false
		}
		if o.Plan != plan {
			continue
		}
		if !o.ZeroLoad {
			return false
		}
		seen[o.Method] = true
		if len(seen) >= 3 {
			return true
		}
	}
	return false
}

func (h searchHistory) loadPause(plan screenPlan, now time.Time) bool {
	if plan&loadBits == 0 {
		return false
	}
	for i := len(h) - 1; i >= 0; i-- {
		o := h[i]
		if now.Sub(o.At) >= 30*time.Minute {
			break
		}
		if o.Plan&loadBits != plan&loadBits {
			continue
		}
		if o.Source == "direct" {
			return o.Verdict == "shared" || o.Verdict == "unknown"
		}
		if o.Checks["h3_light"] == "ok" || o.Checks["h3_video"] == "ok" {
			return false
		}
	}
	return false
}

const loadPauseNote = "Одинаковый сбой HTTP/3 у трёх профилей. Контроль без обработки не подтвердил доступность Cloudflare. Пауза для этих нагрузок на 30 минут. Остальные проверки доступны."

func directLoad(ctx context.Context, plan screenPlan) isolatedResult {
	parent, err := os.Readlink("/proc/self/ns/net")
	exe, exeErr := os.Executable()
	if err != nil || exeErr != nil || plan == 0 || plan&^loadBits != 0 {
		return isolatedResult{}
	}
	job := map[string]any{"parent": parent, "exe": exe, "networkScreen": true, "directLoad": true, "compare": true, "video": "jNQXAC9IVRw"}
	plan.bind(job)
	return runIsolatedReserveJobContext(ctx, job, 150*time.Second)
}

func (z *zapret2) controlLoad(ctx context.Context, network string, plan screenPlan, run func(context.Context, screenPlan) isolatedResult) bool {
	now := time.Now()
	if ctx.Err() != nil || plan&loadBits == 0 || !readSearchHistory(network, now).needsLoadControl(plan, now) {
		return false
	}
	load := plan & loadBits
	r := run(ctx, load)
	z.tk.Lock()
	defer z.tk.Unlock()
	if ctx.Err() != nil || network != z.mediaNetwork() || !strategyEnabled() || z.stopping.Load() {
		return false
	}
	o := observeSearch(zStrategy{}, "direct", load, r, nil, "Повтор HTTP/3 без обработки после трёх нулевых замеров", time.Now())
	o.Method = "Cloudflare · без обработки"
	if r.Screen == nil || r.Screen.Plan != load || r.Screen.Windows != load.windows() || !r.Measured {
		o.Verdict = "unknown"
	} else if !r.Screen.good() {
		o.Verdict = "shared"
	}
	if err := rememberSearch(network, o, ""); err != nil {
		Log("WARN", "HTTP/3: %v", err)
	}
	return o.Verdict != "pass"
}
