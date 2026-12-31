package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vpnguard/internal/command"
)

// Only exact executable and unit names from the pilot distribution. A pilot
// can run without systemd, so observations of units and processes are separate.
var corePrograms = [...]string{"vpnguard-core", "vpnguard-core-pilot", "vpnguard-gateway", "vpnguard-controller", "vpnguard-net", "vpnguard-routepilot", "vpnguard-flowfeed"}

type coreUnit struct {
	Load       string  `json:"load"`
	State      string  `json:"state"`
	Restarts   *uint64 `json:"restarts,omitempty"`
	ExitStatus *uint64 `json:"lastStatus,omitempty"`
}
type coreLogCount struct {
	Warnings int `json:"warnings"`
	Errors   int `json:"errors"`
}

func coreUnitName(unit string) string {
	for _, name := range corePrograms {
		if unit == name+".service" {
			return name
		}
	}
	return ""
}

func coreUnits(raw string) map[string]coreUnit {
	out := map[string]coreUnit{}
	for _, block := range strings.Split(strings.TrimSpace(raw), "\n\n") {
		var name string
		u := coreUnit{Load: "unknown", State: "unknown"}
		for _, line := range strings.Split(block, "\n") {
			k, v, _ := strings.Cut(line, "=")
			switch k {
			case "Id":
				name = coreUnitName(v)
			case "LoadState":
				switch v {
				case "loaded", "not-found", "masked", "bad-setting", "error", "stub", "merged":
					u.Load = v
				}
			case "ActiveState":
				switch v {
				case "active", "inactive", "activating", "deactivating", "reloading", "failed", "maintenance", "refreshing":
					u.State = v
				}
			case "NRestarts", "ExecMainStatus":
				if n, e := strconv.ParseUint(v, 10, 32); e == nil {
					if k == "NRestarts" {
						u.Restarts = &n
					} else {
						u.ExitStatus = &n
					}
				}
			}
		}
		if name != "" {
			out[name] = u
		}
	}
	return out
}

// Only count visible executable names. Never export PIDs, arguments or paths.
// Hidepid, a different PID namespace or a renamed executable can mask a pilot.
func coreProcessCounts(ctx context.Context, dir string) (map[string]int, string) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, "unavailable"
	}
	defer f.Close()
	out := map[string]int{}
	for _, name := range corePrograms {
		out[name] = 0
	}
	state := "complete"
	for scanned := 0; scanned < 8192; scanned += 128 {
		entries, e := f.Readdirnames(128)
		if e == io.EOF {
			return out, state
		}
		if e != nil || ctx.Err() != nil {
			return out, "partial"
		}
		for _, pid := range entries {
			if _, err := strconv.ParseUint(pid, 10, 32); err != nil {
				continue
			}
			path, err := os.Readlink(filepath.Join(dir, pid, "exe"))
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					state = "partial"
				}
				continue
			}
			name := strings.TrimSuffix(filepath.Base(path), " (deleted)")
			if _, ok := out[name]; ok {
				out[name]++
			}
		}
	}
	return out, "partial"
}

func coreJournal(raw string) map[string]coreLogCount {
	out := map[string]coreLogCount{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var entry struct {
			Unit     string `json:"_SYSTEMD_UNIT"`
			Priority string `json:"PRIORITY"`
		}
		if json.Unmarshal([]byte(line), &entry) != nil {
			return nil
		}
		name := coreUnitName(entry.Unit)
		if name == "" {
			continue
		}
		v := out[name]
		switch entry.Priority {
		case "0", "1", "2", "3":
			v.Errors++
		case "4":
			v.Warnings++
		default:
			continue
		}
		out[name] = v
	}
	return out
}

func supportCoreDebug(ctx context.Context) map[string]any {
	live, reason := inspectCore(time.Now())
	processes, visibility := coreProcessCounts(ctx, "/proc")
	show := []string{"show", "--no-pager", "--property=Id,LoadState,ActiveState,NRestarts,ExecMainStatus", "--"}
	logs := []string{"--quiet", "--no-pager", "--boot", "--since=-1h", "--lines=50", "--priority=warning", "--output=json", "--output-fields=_SYSTEMD_UNIT,PRIORITY"}
	for _, name := range corePrograms {
		show = append(show, name+".service")
		logs = append(logs, "_SYSTEMD_UNIT="+name+".service")
	}
	// systemctl may return a nonzero status together with valid data for the
	// other units. Only accept recognized fixed fields and flag partial output.
	raw, _, rc := command.Run(ctx, 1500*time.Millisecond, "", "systemctl", show, true, nil)
	units := coreUnits(raw)
	state := "complete"
	if len(units) == 0 {
		state = "unavailable"
	} else if rc != 0 || len(units) != len(corePrograms) {
		state = "partial"
	}
	raw, warnings, rc := command.Run(ctx, 1500*time.Millisecond, "", "journalctl", logs, true, nil)
	var journal map[string]coreLogCount
	if rc == 0 && warnings == "" {
		journal = coreJournal(raw)
	}
	return map[string]any{"observer": reason, "coreTrial": trialSnapshot(), "live": live, "processes": processes, "processScan": visibility, "units": units, "unitScan": state, "journalLast50": journal}
}
