package main

import (
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Keys exported to the dashboard contain only interface roles or configured client IPs.
type byteReading struct {
	source string
	bytes  uint64
}
type trafficWindow struct {
	At      int64              `json:"at"`
	Seconds float64            `json:"seconds"`
	Rates   map[string]float64 `json:"rates"`
}

var latestTraffic atomic.Pointer[trafficWindow]

func currentTraffic() *trafficWindow {
	s := latestTraffic.Load()
	if s != nil {
		age := time.Since(time.UnixMilli(s.At))
		if age >= 0 && age <= 15*time.Second {
			return s
		}
	}
	return &trafficWindow{Rates: map[string]float64{}}
}
func windowRates(a, b map[string]byteReading, dt time.Duration) map[string]float64 {
	rates := map[string]float64{}
	if dt < time.Second || dt > 15*time.Second {
		return rates
	}
	for key, n := range b {
		if prev, ok := a[key]; ok && prev.source == n.source && n.bytes >= prev.bytes {
			rates[key] = float64(n.bytes-prev.bytes) * 8 / dt.Seconds()
		}
	}
	return rates
}
func kernelBytes() map[string]byteReading {
	b := map[string]byteReading{}
	ifaceIndex := func(name string) string {
		if !qualityIface.MatchString(name) {
			return ""
		}
		v, err := S.ReadFile("/sys/class/net/" + name + "/ifindex")
		if err != nil {
			return ""
		}
		return strings.TrimSpace(v)
	}
	iface := func(name, id string, rx, tx string) {
		index := ifaceIndex(name)
		if index == "" {
			return
		}
		for _, v := range [][2]string{{rx, "rx_bytes"}, {tx, "tx_bytes"}} {
			if s, e := S.ReadFile("/sys/class/net/" + name + "/statistics/" + v[1]); e == nil {
				if n, e := strconv.ParseUint(strings.TrimSpace(s), 10, 64); e == nil {
					b[v[0]] = byteReading{id + index, n}
				}
			}
		}
	}
	wan := wanIface()
	iface(wan, wan, "inet.rx", "inet.tx")
	wg := wgMod.iface()
	iface(wg, wg, "wg.tx", "wg.rx") // WG dashboard directions are from the clients' perspective.
	if m, ok := mod("meduza").(*meduza); ok {
		m.mu.Lock()
		name := m.iface
		m.mu.Unlock()
		iface(name, name, "meduza.rx", "meduza.tx")
	}
	index := ifaceIndex(wg)
	if index == "" {
		return b
	}
	out, code := S.Run(2*time.Second, "", "wg", "show", wg, "transfer")
	if code != 0 {
		return b
	}
	byKey := map[string]string{}
	for _, p := range wgMod.Clients() {
		byKey[p.Pub] = p.IP
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		ip := byKey[f[0]]
		if ip == "" {
			continue
		}
		src := index + ":" + f[0]
		if n, e := strconv.ParseUint(f[2], 10, 64); e == nil {
			b["client."+ip] = byteReading{src, n}
		}
		if n, e := strconv.ParseUint(f[1], 10, 64); e == nil {
			b["upload."+ip] = byteReading{src, n}
		}
	}
	return b
}
func (s *zapretHistorySampler) collectWindow(values map[string]float64) {
	if Sim {
		s.collect(values)
		return
	}
	now := time.Now()
	raw := kernelBytes()
	rates := windowRates(s.kernel, raw, now.Sub(s.kernelAt))
	z := map[string]float64{}
	oldEpoch := s.epoch
	s.collect(z)
	if oldEpoch == s.epoch {
		for k, v := range z {
			rates[k] = v
		}
	}
	window := &trafficWindow{At: now.UnixMilli(), Rates: rates}
	if !s.kernelAt.IsZero() {
		window.Seconds = now.Sub(s.kernelAt).Seconds()
	}
	s.kernel, s.kernelAt = raw, now
	latestTraffic.Store(window)
	for k, v := range rates {
		if !strings.HasPrefix(k, "upload.") {
			values[k] = v
		}
	}
}
func (s *trafficWindow) value(key string) any {
	if v, ok := s.Rates[key]; ok {
		return v
	}
	return nil
}
