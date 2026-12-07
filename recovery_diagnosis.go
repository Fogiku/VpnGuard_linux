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
		otherPortFails, sameIPResponds, otherIPResponds, alternateNameResponds := false, false, false, false
		for _, other := range observed {
			if !comparableApplicationObservation(row, other) || other.Transport != "https" {
				continue
			}
			alternate, err := netip.ParseAddrPort(other.Endpoint)
			if err != nil {
				continue
			}
			if alternate.Addr() != endpoint.Addr() {
				otherIPResponds = otherIPResponds || other.Host == row.Host && alternate.Port() == endpoint.Port() &&
					other.Cause == "responding"
				continue
			}
			if other.Cause == "responding" {
				sameIPResponds = true
				alternateNameResponds = alternateNameResponds || alternate == endpoint && other.Host != row.Host &&
					!tcpReachabilityFailure(row.Cause)
			}
			if alternate.Port() != endpoint.Port() && tcpReachabilityFailure(other.Cause) && other.Control == "responding" {
				otherPortFails = true
			}
		}
		switch {
		case alternateNameResponds:
			return "tls-name-selective"
		case tcpReachabilityFailure(row.Cause) && !sameIPResponds && otherPortFails:
			return "ip-path-suspected"
		case otherIPResponds:
			return "address-selective"
		case tcpReachabilityFailure(row.Cause) && sameIPResponds:
			return "tcp-port-selective"
		case tcpReachabilityFailure(row.Cause):
			return "tcp-path-selective"
		}
	}
	if endpoint.IsValid() && row.Transport != "https" && row.Transport != "quic" &&
		(row.Cause == "timeout" || row.Cause == "connect") {
		for _, other := range observed {
			alternate, _ := netip.ParseAddrPort(other.Endpoint)
			if comparableApplicationObservation(row, other) && other.Transport == row.Transport && other.Host == row.Host &&
				alternate.Addr() == endpoint.Addr() && alternate.Port() != endpoint.Port() && other.Cause == "responding" {
				return "udp-port-selective"
			}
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

func recoveryDiagnosisBasis(diagnosis string) string {
	switch diagnosis {
	case "reachable", "http-451", "invalid-certificate", "local-probe-error":
		return "observed"
	case "tls-name-selective", "address-selective", "quic-failed-tcp-responded", "tcp-port-selective", "udp-port-selective", "ip-path-suspected", "dns-discrepancy":
		return "matched-controls"
	case "inconclusive":
		return "insufficient"
	default:
		return "path-difference"
	}
}
