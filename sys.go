// Слой системных команд. Модули обращаются к системе только через Sys:
// в работе это настоящие команды Ubuntu, в режиме имитации (--sim) — модель в sim.go.
package main

import (
	"context"
	"net"
	"os"
	"strings"
	"time"
	"vpnguard/internal/command"
	httpprobe "vpnguard/internal/probe"
)

var gatewayCommands = command.NewSupervisor()

type Sys interface {
	// Run возвращает общий вывод и код выхода (-1 — команду не удалось запустить).
	Run(timeout time.Duration, stdin, name string, args ...string) (string, int)
	// Stream — то же, но каждая строка вывода сразу передаётся в line (для команд, которые долго ждут,
	// например вход по QR). Возвращает код выхода.
	Stream(timeout time.Duration, stdin string, line func(string), name string, args ...string) int
	ReadFile(path string) (string, error)
	WriteFile(path, text string, mode os.FileMode) error
	Remove(path string) error
	List(dir string) []string
	Resolve(host string) []string
}

type realSys struct{}

func (realSys) Run(timeout time.Duration, stdin, name string, args ...string) (string, int) {
	output, _, code := runSystemCommand(timeout, stdin, name, args, false)
	return output, code
}

// Cancellable reads are separate from transactional commands, whose
// rollback may still need the OS after the background group stops.
func runProbeCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (string, int) {
	if ctx.Err() != nil {
		return "", -1
	}
	if _, real := S.(realSys); !real {
		return S.Run(timeout, "", name, args...)
	}
	out, _, code := runSystemCommandContext(ctx, timeout, "", name, args, false)
	return out, code
}

// JSON readers need unmodified stdout. Limit auxiliary diagnostics even when a command is noisy.
func runJSONCommand(timeout time.Duration, stdin, name string, args ...string) (string, string, int) {
	if _, ok := S.(realSys); !ok {
		out, code := S.Run(timeout, stdin, name, args...)
		return out, "", code
	}
	return runSystemCommand(timeout, stdin, name, args, true)
}

func runSystemCommand(timeout time.Duration, stdin, name string, args []string, jsonOutput bool) (string, string, int) {
	return runSystemCommandContext(context.Background(), timeout, stdin, name, args, jsonOutput)
}
func runSystemCommandContext(parent context.Context, timeout time.Duration, stdin, name string, args []string, jsonOutput bool) (string, string, int) {
	ctx, release := gatewayCommands.Bind(parent)
	defer release()
	return command.Run(ctx, timeout, stdin, name, args, jsonOutput, nil)
}
func (realSys) Stream(timeout time.Duration, stdin string, line func(string), name string, args ...string) int {
	ctx, release := gatewayCommands.Bind(workers.Context())
	defer release()
	_, _, code := command.Run(ctx, timeout, stdin, name, args, false, line)
	return code
}
func (realSys) ReadFile(p string) (string, error) { b, err := os.ReadFile(p); return string(b), err }
func (realSys) WriteFile(p, t string, m os.FileMode) error {
	return os.WriteFile(p, []byte(t), m)
}
func (realSys) Remove(p string) error { return os.Remove(p) }
func (realSys) List(dir string) []string {
	var out []string
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out
}
func (realSys) Resolve(h string) []string {
	var out []string
	ips, _ := net.LookupIP(h)
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	return out
}

func run(name string, args ...string) (string, int) { return S.Run(20*time.Second, "", name, args...) }
func active(unit string) bool {
	out, _ := run("systemctl", "is-active", unit)
	return strings.TrimSpace(out) == "active"
}

// probe — проходит ли трафик через интерфейс: HTTPS-запрос с привязкой к нему.
func probe(iface, url string) bool {
	if iface == "" {
		return false
	}
	ok, _ := probeMs(iface, url)
	return ok
}

var gatewayProbes = httpprobe.NewEngine()

// probeMs — то же и время ответа в миллисекундах (для теста протоколов).
func probeMs(iface, url string) (bool, int) {
	if iface == "" {
		return false, -1
	}
	ctx := workers.Context()
	h := gatewayProbes.Measure(ctx, httpprobe.Key{Interface: iface, Target: url}, func() httpprobe.HTTP {
		out, code := runProbeCommand(ctx, 9*time.Second, "curl", "--disable", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "--interface", iface, "--noproxy", "*", "--max-time", "6", "--", url)
		return httpprobe.Curl(out, code)
	})
	if !h.Available() {
		return false, -1
	}
	return true, h.Milliseconds
}
