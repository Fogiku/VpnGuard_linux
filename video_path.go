package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
	"vpnguard/internal/command"
)

//go:embed deploy/trace_video_path.py
var videoPathScript string

var videoPathLock sync.Mutex

func traceVideoClient(client string) (any, error) {
	ip, err := netip.ParseAddr(client)
	if Sim || err != nil || !ip.Unmap().Is4() || ip.IsLoopback() {
		return nil, errors.New("откройте панель физического шлюза с проверяемого ПК по IPv4")
	}
	if !videoPathLock.TryLock() {
		return nil, errors.New("на шлюзе уже идёт запись пути")
	}
	defer videoPathLock.Unlock()
	parent, release := gatewayCommands.Bind(workers.Context())
	defer release()
	ctx, cancel := context.WithTimeout(parent, 75*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-", ip.Unmap().String(), "--seconds", "60")
	cmd.Stdin = strings.NewReader(videoPathScript)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 3 * time.Second
	out, err := command.Output(cmd, 16<<20, cancel, false)
	if err != nil || ctx.Err() != nil {
		Log("WARN", "Не удалось завершить трассировку HTTPS: %v", err)
		return nil, errors.New("запись не завершена. Проверьте доступность Python 3 и nft monitor trace на шлюзе")
	}
	destinations := map[string]bool{}
	for _, line := range bytes.Split(out, []byte{'\n'}) {
		var row struct{ Dst string }
		if json.Unmarshal(line, &row) == nil && row.Dst != "" {
			destinations[row.Dst] = true
		}
	}
	now := time.Now()
	return map[string]any{"records": string(out), "destinationCount": len(destinations),
		"dns": map[string]any{"event": "dns_cache", "gatewayUTC": now.UTC(),
			"googlevideoNamesByIP": cachedVideoNames(routingDNS, destinations, now)}}, nil
}

func cachedVideoNames(engine *dnsEngine, destinations map[string]bool, now time.Time) map[string][]string {
	names := map[string][]string{}
	if engine == nil {
		return names
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	for name, entry := range engine.entries {
		if !dnsMatches(name, "googlevideo.com") {
			continue
		}
		for ip, expiry := range entry.Addresses {
			if destinations[ip] && expiry.After(now) {
				names[ip] = append(names[ip], name)
			}
		}
	}
	for ip := range names {
		sort.Strings(names[ip])
	}
	return names
}
