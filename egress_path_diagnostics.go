package main

import (
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const pathDiagnosisMaxAge = 150

type pathDiagnostic struct {
	controlExit string
	Exit        string `json:"exit"`
	Cause       string `json:"cause"`
	Scope       string `json:"scope"`
	HTTPStatus  int    `json:"httpStatus,omitempty"`
	ObservedAt  int64  `json:"observedAt"`
}

var pathDiagnostics struct {
	sync.Mutex
	cursor int
	target string
	rows   []pathDiagnostic
}

func diagnoseHTTPSResult(out string, code int) (string, int) {
	switch code {
	case 0:
		status, err := strconv.Atoi(strings.TrimSpace(out))
		if err != nil || status < 100 || status > 599 {
			return "undetermined", 0
		}
		switch {
		case status == 451:
			return "http-451-reported", status
		case status == 401 || status == 403:
			return "http-access-denied", status
		case status >= 500:
			return "http-server-error", status
		default:
			return "https-responding", status
		}
	case 6:
		return "dns-resolution", 0
	case 7:
		return "tcp-connect-failed", 0
	case 28:
		return "timeout-undetermined", 0
	case 35:
		return "tls-handshake", 0
	case 60:
		return "tls-certificate", 0
	case 45:
		return "local-interface", 0
	default:
		return "undetermined", 0
	}
}

func observeHTTPSPath(p qualityTarget, endpoint string) pathDiagnostic {
	out, code := S.Run(6*time.Second, "", "curl", "--disable", "--silent", "--head", "--output", "/dev/null",
		"--write-out", "%{http_code}", "--ipv4", "--noproxy", "*", "--proto", "=https", "--interface", "if!"+p.Iface,
		"--connect-timeout", "3", "--max-time", "5", "--", endpoint)
	cause, status := diagnoseHTTPSResult(out, code)
	return pathDiagnostic{Exit: p.ID, Cause: cause, Scope: "one-path", HTTPStatus: status, ObservedAt: time.Now().Unix()}
}

func collectPathDiagnostics(targets []qualityTarget) {
	if Sim || !cfgBool("net.diagnoseHTTPS", false) {
		return
	}
	endpoint := cfg("vpn.probeUrl", "https://1.1.1.1")
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return
	}
	candidates := make([]qualityTarget, 0, len(targets))
	seen := map[string]bool{}
	for _, p := range targets {
		if !seen[p.Iface] && qualityIface.MatchString(p.Iface) {
			candidates = append(candidates, p)
			seen[p.Iface] = true
		}
	}
	if len(candidates) == 0 {
		return
	}
	pathDiagnostics.Lock()
	index := pathDiagnostics.cursor % len(candidates)
	pathDiagnostics.cursor = (index + 1) % len(candidates)
	pathDiagnostics.Unlock()
	result := observeHTTPSPath(candidates[index], endpoint)
	if len(candidates) > 1 {
		control := observeHTTPSPath(candidates[(index+1)%len(candidates)], endpoint)
		if result.Cause != "https-responding" && control.Cause == "https-responding" {
			result.Scope = "control-responded"
			result.controlExit = control.Exit
		} else if result.Cause == control.Cause {
			result.Scope = "both-paths"
		}
	}
	pathDiagnostics.Lock()
	defer pathDiagnostics.Unlock()
	if pathDiagnostics.target != endpoint {
		pathDiagnostics.target = endpoint
		pathDiagnostics.rows = nil
	}
	var next []pathDiagnostic
	for _, row := range pathDiagnostics.rows {
		if row.Exit != result.Exit && result.ObservedAt-row.ObservedAt <= pathDiagnosisMaxAge {
			next = append(next, row)
		}
	}
	pathDiagnostics.rows = append(next, result)
}

func recentPathDiagnostics(now int64) []pathDiagnostic {
	rows := []pathDiagnostic{}
	if !cfgBool("net.diagnoseHTTPS", false) {
		return rows
	}
	endpoint := cfg("vpn.probeUrl", "https://1.1.1.1")
	pathDiagnostics.Lock()
	defer pathDiagnostics.Unlock()
	if pathDiagnostics.target == endpoint {
		for _, row := range pathDiagnostics.rows {
			if row.ObservedAt <= now && now-row.ObservedAt <= pathDiagnosisMaxAge {
				rows = append(rows, row)
			}
		}
	}
	return rows
}
