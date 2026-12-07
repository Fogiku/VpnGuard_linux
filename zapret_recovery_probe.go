package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const zapretAppProbeTable = "vpnguard_zapret_app_probe"
const zapretAppProbeMark = 0x1e

func zapretQueueOwner() string {
	raw, err := S.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if err == nil {
		for _, line := range strings.Split(raw, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 8 && fields[0] == "200" && fields[1] != "0" {
				return fields[1]
			}
		}
	}
	return ""
}

func nfqLoad(raw string) (depth, drops uint64, ok bool) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 8 || fields[0] != "200" || fields[1] == "0" {
			continue
		}
		depth, firstErr := strconv.ParseUint(fields[2], 10, 64)
		kernel, secondErr := strconv.ParseUint(fields[5], 10, 64)
		userspace, thirdErr := strconv.ParseUint(fields[6], 10, 64)
		if firstErr == nil && secondErr == nil && thirdErr == nil {
			return depth, kernel + userspace, true
		}
	}
	return 0, 0, false
}

// Only optional checks are paused. No production queue rule is changed here.
func (m *zapret2) nfqDiagnosticPressure(now time.Time) bool {
	raw, err := S.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if err == nil {
		if depth, drops, ok := nfqLoad(raw); ok {
			if depth >= 64 || m.queueSampled && drops > m.queueDropTotal {
				m.queuePressureUntil = now.Add(time.Minute)
			}
			m.queueSampled, m.queueDropTotal = true, drops
		}
	}
	return now.Before(m.queuePressureUntil)
}

func zapretAppProbeRules(target applicationTarget, iface string) string {
	return fmt.Sprintf(`create table inet %[1]s
table inet %[1]s {
 set targets { type ipv4_addr; flags timeout; elements = { %[4]s timeout 30s } }
 chain test {
  type filter hook postrouting priority mangle; policy accept;
  meta mark 0x%[2]x oifname %[3]q ip daddr @targets %[5]s dport 443 ct direction original ct original packets 1-9 counter queue num 200 comment "vpnguard recovery application probe"
  meta mark 0x%[2]x oifname %[3]q ip daddr @targets %[5]s dport 443 return
  meta mark 0x%[2]x ip daddr @targets drop
 }
}
`, zapretAppProbeTable, zapretAppProbeMark, iface, target.addr.Addr(), target.policy.network())
}

// Remove an interrupted probe only after recognizing VpnGuard's table.
func recoverZapretApplicationProbe() {
	if Sim {
		return
	}
	out, code := run("nft", "list", "table", "inet", zapretAppProbeTable)
	if code != 0 || !strings.Contains(out, "vpnguard recovery application probe") {
		return
	}
	run("ip", "rule", "del", "fwmark", "0x1e", "lookup", "main", "priority", "1198")
	run("nft", "delete", "table", "inet", zapretAppProbeTable)
}

func queuedProbePackets(output string) int {
	fields := strings.Fields(output)
	for i, word := range fields {
		if word == "counter" && i+2 < len(fields) && fields[i+1] == "packets" {
			count, _ := strconv.Atoi(fields[i+2])
			return count
		}
	}
	return 0
}

func (m *zapret2) probeRecoveryApplication(ctx context.Context, target applicationTarget, iface string) bool {
	if Sim || ctx.Err() != nil || iface != wanIface() || !extraIfaceName.MatchString(iface) ||
		target.addr.Port() != 443 || !safeApplicationIPv4(target.addr.Addr()) ||
		zapretProofEndpoint(target.policy.URL) == "" || !m.tk.TryLock() {
		return false
	}
	defer m.tk.Unlock()
	return m.probeRecoveryApplicationLocked(ctx, target, iface)
}

func (m *zapret2) probeRecoveryApplicationLocked(ctx context.Context, target applicationTarget, iface string) bool {
	if m.stopping.Load() || !cfgBool("zapret.enabled", true) || m.nfqDiagnosticPressure(time.Now()) || !m.probeMu.TryLock() {
		return false
	}
	defer m.probeMu.Unlock()
	i := m.index(m.running)
	if i < 0 || target.policy.Transport == "quic" && !strings.Contains(m.installedArgs, "--payload=quic_initial") {
		return false
	}
	owner := zapretQueueOwner()
	if owner == "" || probeResourcesAvailable() != "" {
		return false
	}
	if _, code := S.Run(4*time.Second, zapretAppProbeRules(target, iface), "nft", "-f", "-"); code != 0 {
		return false
	}
	defer run("nft", "delete", "table", "inet", zapretAppProbeTable)
	if _, code := run("ip", "rule", "add", "fwmark", "0x1e", "lookup", "main", "priority", "1198"); code != 0 {
		return false
	}
	defer run("ip", "rule", "del", "fwmark", "0x1e", "lookup", "main", "priority", "1198")
	outcome := probeApplication(ctx, target, dnsEgressBinding{iface, zapretAppProbeMark})
	stats, code := S.Run(4*time.Second, "", "nft", "list", "chain", "inet", zapretAppProbeTable, "test")
	if ctx.Err() != nil || code != 0 || queuedProbePackets(stats) == 0 || owner != zapretQueueOwner() {
		return false
	}
	now := time.Now()
	storeZapretProofs(iface, []zapretPathProof{{
		Endpoint: zapretProofEndpoint(target.policy.URL), Transport: recoveryTarget(target).Transport,
		Address: target.addr.Addr(), At: now, Cause: outcome,
	}}, now)
	return true
}
