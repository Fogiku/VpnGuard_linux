package main

import (
	"net/netip"
	"time"
)

func tcpReachabilityFailure(outcome string) bool {
	return outcome == "connect" || outcome == "connect-timeout" || outcome == "tcp-refused"
}

func comparableApplicationObservation(row, control applicationObservation) bool {
	return control.At >= row.At-60 && control.At <= row.At && control.Primary == row.Primary && control.PrimaryPath == row.PrimaryPath &&
		control.PrimaryProof != nil && row.PrimaryProof != nil &&
		control.PrimaryProof.ExpiresAt > row.At && sameRecoveryGeneration(row.PrimaryProof, control.PrimaryProof)
}

// Classify the evidence from the path. Only an authenticated HTTP 451 is
// definitive about what the endpoint reported. Transport patterns are hypotheses.
func diagnoseRecoveryApplication(row applicationObservation, observed map[string]applicationObservation) string {
	switch {
	case row.Cause == "responding":
		return "reachable"
	case row.Cause == "tls-certificate":
		return "invalid-certificate"
	case row.Cause == "http-451":
		return "http-451"
	case row.Cause == "binding" || row.Cause == "request":
		return "local-probe-error"
	case row.Control != "responding":
		return "inconclusive"
	case row.Cause == "dns-error":
		return "dns-discrepancy"
	}
	endpoint, _ := netip.ParseAddrPort(row.Endpoint)
	if endpoint.IsValid() && row.Transport == "quic" &&
		(row.Cause == "timeout" || row.Cause == "connect" || row.Cause == "tls") && row.PrimaryProof != nil {
		for _, other := range observed {
			if other.Transport == "https" && other.Cause == "responding" && other.Endpoint == row.Endpoint &&
				other.Host == row.Host && other.Primary == row.Primary && other.PrimaryPath == row.PrimaryPath &&
				other.At >= row.At-60 && other.At <= row.At && other.PrimaryProof != nil &&
				other.PrimaryProof.ExpiresAt > row.At && other.PrimaryProof.Epoch == row.PrimaryProof.Epoch &&
				other.PrimaryProof.Strategy == row.PrimaryProof.Strategy {
				return "quic-failed-tcp-responded"
			}
		}
	}
	if endpoint.IsValid() && row.Transport == "https" && (row.Cause == "tls" || row.Cause == "tls-timeout" || row.Cause == "tcp-reset" || tcpReachabilityFailure(row.Cause)) {
		otherPortFails, sameIPResponds := false, false
		for _, other := range observed {
			if !comparableApplicationObservation(row, other) || other.Transport != "https" {
				continue
			}
			alternate, _ := netip.ParseAddrPort(other.Endpoint)
			if alternate.Addr() != endpoint.Addr() {
				continue
			}
			if other.Cause == "responding" {
				sameIPResponds = true
				if alternate == endpoint && other.Host != row.Host && !tcpReachabilityFailure(row.Cause) {
					return "tls-name-selective"
				}
			}
			if alternate.Port() != endpoint.Port() && tcpReachabilityFailure(other.Cause) && other.Control == "responding" {
				otherPortFails = true
			}
		}
		if tcpReachabilityFailure(row.Cause) {
			if !sameIPResponds && otherPortFails {
				return "ip-path-suspected"
			}
			return "tcp-path-selective"
		}
	}
	switch {
	case row.Transport == "quic" && (row.Cause == "timeout" || row.Cause == "connect" || row.Cause == "tls"):
		return "quic-path-selective"
	case row.Cause == "tls":
		return "tls-path-selective"
	case row.Cause == "tls-timeout":
		return "tls-timeout"
	case row.Cause == "tcp-reset":
		return "tcp-reset-on-path"
	case (row.Transport == "udp-echo" || row.Transport == "source-a2s" || row.Transport == "stun" || row.Transport == "ntp") && (row.Cause == "connect" || row.Cause == "timeout"):
		return "udp-path-selective"
	case row.Cause == "timeout" || row.Cause == "response-timeout":
		return "application-timeout"
	default:
		return "inconclusive"
	}
}

func recoveryDiagnosisTTL(row applicationObservation, now time.Time) bool {
	return row.At <= now.Unix() && now.Unix()-row.At < int64(applicationEvidenceTTL/time.Second)
}
