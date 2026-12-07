package main

import (
	"context"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const zapretPathProofTTL = 150 * time.Second

type zapretPathProof struct {
	Endpoint string
	Address  netip.Addr
	At       time.Time
	Cause    string
	Epoch    uint64
}

var zapretAdaptiveCheck, zapretAdaptiveRecovery atomic.Bool
var zapretPathProofs struct {
	sync.Mutex
	iface string
	rows  []zapretPathProof
	epoch uint64
}

func zapretProofEndpoint(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Port() != "" && u.Port() != "443" {
		return ""
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return dnsName(u.Hostname()) + path + "?" + u.RawQuery
}

func makeZapretPathProof(endpoint, output string, status int, now time.Time) zapretPathProof {
	values := strings.Fields(output)
	if len(values) != 6 {
		return zapretPathProof{}
	}
	ip, err := netip.ParseAddr(values[5])
	key := zapretProofEndpoint(endpoint)
	if err != nil || !safeApplicationIPv4(ip) || key == "" {
		return zapretPathProof{}
	}
	cause := "unknown"
	if status == 0 {
		code, _ := strconv.Atoi(values[0])
		cause = applicationHTTPOutcome(code)
	} else {
		kind, _ := diagnoseHTTPSResult(output, status)
		switch kind {
		case "tls-handshake", "tls-certificate":
			cause = "tls"
		case "timeout-undetermined":
			cause = "timeout"
		case "tcp-connect-failed":
			cause = "connect"
		}
	}
	return zapretPathProof{Endpoint: key, Address: ip, At: now, Cause: cause}
}

func publishZapretPathProofs(iface string, rows []zapretPathProof) {
	raw, err := S.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if err != nil {
		return
	}
	var listening bool
	for _, line := range strings.Split(raw, "\n") {
		if fields := strings.Fields(line); len(fields) > 2 && fields[0] == "200" && fields[1] != "0" {
			listening = true
			break
		}
	}
	zapretPathProofs.Lock()
	zapretPathProofs.iface = iface
	zapretPathProofs.rows = nil
	if listening {
		for _, row := range rows {
			if row.Endpoint != "" {
				row.Epoch = zapretPathProofs.epoch
				zapretPathProofs.rows = append(zapretPathProofs.rows, row)
			}
		}
	}
	zapretPathProofs.Unlock()
}

func clearZapretPathProofs() {
	zapretPathProofs.Lock()
	zapretPathProofs.rows = nil
	zapretPathProofs.epoch++
	zapretPathProofs.Unlock()
}

func currentZapretPathProof(target applicationTarget, iface string, now time.Time) zapretPathProof {
	if target.policy.network() != "tcp" || target.addr.Port() != 443 || !cfgBool("zapret.enabled", true) {
		return zapretPathProof{}
	}
	key := zapretProofEndpoint(target.policy.URL)
	zapretPathProofs.Lock()
	defer zapretPathProofs.Unlock()
	if iface != zapretPathProofs.iface {
		return zapretPathProof{}
	}
	for _, row := range zapretPathProofs.rows {
		if row.Endpoint == key && row.Address == target.addr.Addr() && !row.At.After(now) && now.Sub(row.At) < zapretPathProofTTL {
			return row
		}
	}
	return zapretPathProof{}
}

func (m *zapret2) SupportsRecoveryProbe(transport string) bool { return transport == "https" }

func zapretRecoveryTarget(target RecoveryProbeTarget) applicationTarget {
	return applicationTarget{policy: ApplicationPolicy{URL: target.URL, Transport: target.Transport},
		host: target.Host, addr: target.Address}
}

func (m *zapret2) MeasureRecovery(_ context.Context, target RecoveryProbeTarget, binding RecoveryProbeBinding, now time.Time) (RecoveryProof, bool) {
	zapretAdaptiveCheck.Store(true)
	path := currentZapretPathProof(zapretRecoveryTarget(target), binding.Interface, now)
	if path.At.IsZero() {
		return RecoveryProof{}, false
	}
	return RecoveryProof{Outcome: path.Cause, Source: "zapret2", Epoch: path.Epoch,
		ObservedAt: path.At.Unix(), ExpiresAt: path.At.Add(zapretPathProofTTL).Unix()}, true
}

func (m *zapret2) ValidRecoveryProof(target RecoveryProbeTarget, binding RecoveryProbeBinding, proof RecoveryProof, reserve bool, now time.Time) bool {
	path := currentZapretPathProof(zapretRecoveryTarget(target), binding.Interface, now)
	return !path.At.IsZero() && path.Epoch == proof.Epoch && path.At.Unix() >= proof.ObservedAt &&
		(!reserve || path.Cause == "responding")
}

func (m *zapret2) RequestRecoverySearch() { zapretAdaptiveRecovery.Store(true) }
