package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"testing"
	"time"
)

//go:embed deploy/profile_egress.py
var profileEgressScript string

func startThroughputFixture(t *testing.T, namespace, addr string) {
	t.Helper()
	args := []string{"python3", "-u", "-c", profileEgressScript, "serve", addr, "9002"}
	if namespace != "" {
		_, read := kernelPython(t, namespace, fmt.Sprintf("import os\nos.execvp('python3', %s)", pythonStringList(args)))
		if read() != "ready" {
			t.Fatal("throughput fixture did not start")
		}
		return
	}
	cmd := exec.Command(args[0], args[1:]...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var ready string
	if _, err := fmt.Fscanln(stdout, &ready); err != nil || ready != "ready" {
		t.Fatalf("throughput fixture did not start: %v", err)
	}
}

func pythonStringList(args []string) string {
	list, _ := json.Marshal(args)
	return string(list)
}

func measureEgressThroughput(t *testing.T, client, addr, peer, label string, mib, rounds int) {
	t.Helper()
	out, code := S.Run(35*time.Second, "", "nsenter", "-t", client, "-n", "python3", "-c",
		profileEgressScript, "sample", addr, "9002", "--mib", strconv.Itoa(mib), "--rounds", strconv.Itoa(rounds))
	var rows []struct {
		Direction string
		Bytes     int
		MBPS      float64
		Peer      string
	}
	if code != 0 || json.Unmarshal([]byte(out), &rows) != nil || len(rows) != rounds*2 {
		t.Fatalf("%s: invalid throughput result (exit %d): %s", label, code, out)
	}
	samples := map[string][]float64{"upload": {}, "download": {}}
	for _, row := range rows {
		if row.Bytes != mib<<20 || row.Peer != peer || row.MBPS <= 0 {
			t.Fatalf("%s: incorrect transfer or exit: %+v", label, row)
		}
		if _, ok := samples[row.Direction]; !ok {
			t.Fatalf("%s: invalid direction %+v", label, row)
		}
		samples[row.Direction] = append(samples[row.Direction], row.MBPS)
	}
	for _, direction := range []string{"upload", "download"} {
		values := samples[direction]
		if len(values) != rounds {
			t.Fatalf("%s: incomplete samples for %s", label, direction)
		}
		slices.Sort(values)
		t.Logf("%s %s median %.1f Mbit/s, %d runs × %d MiB", label, direction, values[len(values)/2], rounds, mib)
	}
}

func checkDPIThroughput(t *testing.T, client, server string, apply func()) {
	t.Helper()
	startThroughputFixture(t, server, "198.51.100.5")
	measureEgressThroughput(t, client, "198.51.100.5", "192.0.2.1", "IPv4 direct", 16, 3)

	gatewayConfig.values["flows.enabled"], gatewayConfig.values["flows.eventsEnabled"], gatewayConfig.values["flows.dpiEnabled"] = "true", "true", "true"
	key := dpiRouteKey{"10.253.0.2", "198.51.100.5", "tcp", 9002}
	clientKey := "synthetic-bench-peer"
	oldPub := wgMod.d.Clients[0].Pub
	wgMod.d.Clients[0].Pub = clientKey
	dpiRoutes.Lock()
	oldHints := dpiRoutes.hints
	dpiRoutes.hints = map[dpiRouteKey]dpiRouteHint{key: {label: "tls", owner: clientKey, expires: time.Now().Add(45 * time.Second)}}
	dpiRoutes.Unlock()
	rules := rt.Profiles[0].Rules
	defer func() {
		wgMod.d.Clients[0].Pub = oldPub
		delete(gatewayConfig.values, "flows.enabled")
		delete(gatewayConfig.values, "flows.eventsEnabled")
		delete(gatewayConfig.values, "flows.dpiEnabled")
		rt.Profiles[0].Rules = rules
		dpiRoutes.Lock()
		dpiRoutes.hints = oldHints
		dpiRoutes.Unlock()
	}()
	rt.Profiles[0].Rules = append([]Rule{{ID: "dpi", Match: "dpi:tls", Exit: "meduza"}}, rules...)
	apply()
	measureEgressThroughput(t, client, "198.51.100.5", "192.0.3.1", "IPv4 via nDPI route", 16, 3)
	dpiRoutes.Lock()
	hint := dpiRoutes.hints[key]
	hint.expires = time.Now().Add(4 * time.Second).Truncate(time.Second)
	dpiRoutes.hints[key] = hint
	dpiRoutes.Unlock()
	apply()
	time.Sleep(time.Until(hint.expires) + 100*time.Millisecond)
	measureEgressThroughput(t, client, "198.51.100.5", "192.0.2.1", "IPv4 expired nDPI route", 1, 1)
}
