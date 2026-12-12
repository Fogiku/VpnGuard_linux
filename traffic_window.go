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
func trafficInterfaceIndex(name string, read func(string) (string, error)) string {
	if !qualityIface.MatchString(name) {
		return ""
	}
	v, err := read("/sys/class/net/" + name + "/ifindex")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// Only publish counters if both reads refer to the same interface instance.
func interfaceBytes(b map[string]byteReading, name, rx, tx string, read func(string) (string, error)) string {
	index := trafficInterfaceIndex(name, read)
	if index == "" {
		return ""
	}
	source := name + ":" + index
	var counts [2]byteReading
	for i, file := range []string{"rx_bytes", "tx_bytes"} {
		data, err := read("/sys/class/net/" + name + "/statistics/" + file)
		if err != nil {
			continue
		}
		if n, err := strconv.ParseUint(strings.TrimSpace(data), 10, 64); err == nil {
			counts[i] = byteReading{source, n}
		}
	}
	if trafficInterfaceIndex(name, read) != index {
		return ""
	}
	for i, key := range []string{rx, tx} {
		if counts[i].source != "" {
			b[key] = counts[i]
		}
	}
	return index
}

func kernelBytes() map[string]byteReading {
	b := map[string]byteReading{}
	type linkCounters struct {
		index  string
		rx, tx byteReading
	}
	links := make(map[string]linkCounters)
	read := func(iface, rx, tx string, reverse bool) string {
		link, present := links[iface]
		if !present {
			data := make(map[string]byteReading, 2)
			link = linkCounters{index: interfaceBytes(data, iface, "rx", "tx", S.ReadFile), rx: data["rx"], tx: data["tx"]}
			links[iface] = link
		}
		if reverse {
			link.rx, link.tx = link.tx, link.rx
		}
		if link.rx.source != "" {
			b[rx] = link.rx
		}
		if link.tx.source != "" {
			b[tx] = link.tx
		}
		return link.index
	}
	read(wanIface(), "inet.rx", "inet.tx", false)
	wg := wgMod.iface()
	index := ""
	if wgEnabled() {
		index = read(wg, "wg.tx", "wg.rx", false) // WG dashboard directions are from the clients' perspective.
		read(wg, "ingress.wg.rx", "ingress.wg.tx", true)
	}
	if zones, err := configuredIngress(); err == nil {
		for _, zone := range zones {
			key := "ingress." + zone.Interface
			read(zone.Interface, key+".rx", key+".tx", true)
		}
	}
	for _, provider := range egressProviders() {
		exit := provider.Exit()
		if exit == nil || exit.Queue || exit.Block || exit.Iface == "" {
			continue
		}
		id := provider.ID()
		key := "egress." + id
		read(exit.Iface, key+".rx", key+".tx", false)
		read(exit.Iface, id+".rx", id+".tx", false)
	}
	if index == "" {
		return b
	}
	out, code := S.Run(2*time.Second, "", "wg", "show", wg, "transfer")
	if code != 0 || strings.TrimSpace(out) == "" || trafficInterfaceIndex(wg, S.ReadFile) != index {
		return b
	}
	byKey := wgMod.peerAddresses()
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
		for src, dst := range map[string]string{"zapret.in_bps": "egress.zapret.rx", "zapret.out_bps": "egress.zapret.tx"} {
			if value, found := rates[src]; found {
				rates[dst] = value
			}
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
