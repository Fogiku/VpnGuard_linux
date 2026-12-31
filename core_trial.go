package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed deploy/core_trial.py
var coreTrialScript string

const trialRelease = "1.9.186-experimental.1"

type trialAsset struct {
	size   int64
	digest string
}

var trialAssets = map[string]trialAsset{
	"amd64": {51865923, "7d2d7a3d87c62ac9f9577ad16c6d6a6fcdf83f0a92da489af60f219f7b5e14ae"},
	"arm64": {47958634, "0692d9a2677542ec1ca0f0fb50b0d94737342f86f18e16c024312cfa76b8069e"},
}

type trialInventory struct {
	Profiles int      `json:"profiles"`
	Rules    int      `json:"activeRules"`
	Clients  int      `json:"clients"`
	Review   []string `json:"review"`
}
type trialResult struct {
	Release           string          `json:"release"`
	Arch              string          `json:"arch"`
	State             string          `json:"state"`
	Started           string          `json:"started,omitempty"`
	Elapsed           int64           `json:"elapsedMs,omitempty"`
	Inventory         *trialInventory `json:"inventory,omitempty"`
	ActivationAllowed bool            `json:"activationAllowed"`
}

func trialPolicy(r Routes) *trialInventory {
	v := &trialInventory{Profiles: len(r.Profiles), Clients: len(r.Clients), Review: []string{}}
	flag := func(b bool, reason string) {
		if b {
			v.Review = append(v.Review, reason)
		}
	}
	flag(len(r.Profiles) == 0 || len(r.Profiles) > 64, "profiles")
	flag(len(r.Clients) == 0 || len(r.Clients) > 4096, "clients")
	flag(len(r.LAN) > 0, "lan")
	flag(len(r.Services)+len(r.Applications) > 0, "applications")
	flag(len(r.Overrides) > 0, "overrides")
	flag(len(r.Policy) > 0 || r.Global != nil, "policies")
	var exits, match, fallback bool
	for _, p := range r.Profiles {
		last := false
		for _, rule := range p.Rules {
			if rule.Disabled {
				continue
			}
			v.Rules++
			fallback = fallback || last
			last = rule.Last
			exits = exits || rule.Exit != "direct" && rule.Exit != "block"
			match = match || rule.Preset != "" || rule.Match != ""
		}
		fallback = fallback || !last
	}
	flag(exits, "exits")
	flag(match, "selectors")
	flag(fallback, "fallback")
	return v
}

var coreRun = struct {
	sync.Mutex
	result trialResult
}{result: trialResult{Release: trialRelease, Arch: runtime.GOARCH, State: "idle"}}

func trialSnapshot() trialResult {
	coreRun.Lock()
	defer coreRun.Unlock()
	return coreRun.result
}

func startCoreTrial(body map[string]json.RawMessage, str apiText) (any, error) {
	if len(body) != 1 || str(body, "confirm") != "isolated" || !liveKernel() || !webTailMode() || routesStarting.Load() || workers.Context().Err() != nil || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return nil, errors.New("изолированное испытание сейчас недоступно")
	}
	if _, ok := trialAssets[runtime.GOARCH]; !ok {
		return nil, errors.New("для испытания требуется amd64 или arm64")
	}
	coreRun.Lock()
	defer coreRun.Unlock()
	if coreRun.result.State == "running" || !allow("core.trial", 1, time.Minute) {
		return nil, errors.New("испытание выполняется или прошло меньше минуты с запуска")
	}
	started := time.Now()
	v := trialResult{Release: trialRelease, Arch: runtime.GOARCH, State: "running", Started: started.UTC().Format(time.RFC3339)}
	if !workers.Go(func() {
		rtMu.Lock()
		inventory := trialPolicy(rt)
		rtMu.Unlock()
		ctx, cancel := context.WithTimeout(workers.Context(), 4*time.Minute)
		defer cancel()
		state := executeCoreTrial(ctx)
		coreRun.Lock()
		coreRun.result.Inventory = inventory
		coreRun.result.State = state
		coreRun.result.Elapsed = time.Since(started).Milliseconds()
		coreRun.Unlock()
		Log("INFO", "Изолированное испытание Core · %s", state)
	}) {
		return nil, errors.New("служба останавливается")
	}
	coreRun.result = v
	return v, nil
}

func trialDownloadRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > 4 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Port() != "" {
		return errors.New("invalid asset redirect")
	}
	switch req.URL.Hostname() {
	case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return nil
	}
	return errors.New("unexpected asset host")
}

func verifyTrialArchive(f *os.File, r io.Reader, a trialAsset) string {
	sha := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, sha), io.LimitReader(r, a.size+1))
	if err != nil || n < a.size {
		return "download"
	}
	if n != a.size || fmt.Sprintf("%x", sha.Sum(nil)) != a.digest {
		return "checksum"
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return "storage"
	}
	return ""
}

func executeCoreTrial(ctx context.Context) string {
	f, err := os.CreateTemp("", "vg-core-trial-*")
	if err != nil {
		return "storage"
	}
	defer f.Close()
	if os.Remove(f.Name()) != nil {
		return "storage"
	}
	url := "https://github.com/Fogiku/VpnGuard_linux/releases/download/v" + trialRelease + "/vpnguard-linux-" + trialRelease + "-" + runtime.GOARCH + ".tar.gz"
	client := http.Client{Timeout: 2 * time.Minute, CheckRedirect: trialDownloadRedirect}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "download"
	}
	res, err := client.Do(req)
	if err != nil {
		return "download"
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "download"
	}
	if state := verifyTrialArchive(f, res.Body, trialAssets[runtime.GOARCH]); state != "" {
		return state
	}
	return isolatedTrial(ctx, f)
}

func isolatedTrial(ctx context.Context, f *os.File) string {
	// No service is installed. systemd owns the complete process tree and
	// enforces the deadline even if the agent itself terminates.
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect",
		"-p", "DynamicUser=yes", "-p", "PrivateNetwork=yes", "-p", "PrivateTmp=yes", "-p", "PrivateDevices=yes",
		"-p", "NoNewPrivileges=yes", "-p", "CapabilityBoundingSet=", "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes",
		"-p", "InaccessiblePaths=-/etc/vpnguard -/var/lib/vpnguard",
		// systemd 255 treats "none" as an invalid address family over D-Bus.
		// Block socket creation via seccomp and verify it before unpacking.
		"-p", "SystemCallFilter=~@network-io", "-p", "SystemCallErrorNumber=EPERM",
		"-p", "MemoryMax=320M", "-p", "CPUQuota=75%", "-p", "TasksMax=48", "-p", "RuntimeMaxSec=100s",
		"-p", "TimeoutStopSec=5s", "-p", "KillMode=control-group", "--", "/usr/bin/python3", "-I", "-B", "-c", coreTrialScript)
	cmd.Stdin = f
	cmd.WaitDelay = 3 * time.Second
	output, err := cmd.Output()
	return trialOutcome(string(output), err)
}

func trialOutcome(out string, err error) string {
	state := strings.TrimSpace(out)
	if err == nil && state == "passed" {
		return state
	}
	switch state {
	case "archive", "runtime", "profiles", "routes", "reopen", "cleanup":
		return state
	}
	return "isolation"
}
