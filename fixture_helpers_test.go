package main

import (
	"net"
	"time"
)

// Compatibility helpers for older fixtures, outside the agent binary.
func recommendEgress(id string, policy ExitPolicy, available egressSnapshot, interfaces map[string]string, samples []qualityResult, target string, now time.Time) *egressRecommendation {
	return rankedEgress(id, policy, available, interfaces, samples, target, now).best()
}
func registerLocalIngress(req ingressEnrollment, requester string) error {
	return saveLANEnrollment(req, nil, requester)
}
func (e *dnsEngine) servePeer(packet []byte, apply func() error, peer net.IP) []byte {
	return e.servePeerOn(packet, apply, peer, "")
}
func confirmRouteChange(id string) error {
	return confirmRouteChangeFrom(id, "")
}
func ownedRule(line string) ([]string, bool) {
	return resourceRule(line, legacyRouteResources())
}
func ownedDefaults(out string) map[string][]string {
	return resourceDefaults(out, legacyRouteResources())
}
func Rollback() error {
	return RollbackFrom("")
}
func setRoutes(n Routes) error {
	rtMu.Lock()
	rev := routeRevision(rt)
	rtMu.Unlock()
	return setRoutesRevision(n, "", rev)
}
func buildState() map[string]any { return buildPageState("", 0, "") }
func (e *dnsEngine) lookup(name string) []string {
	ips, _ := e.lookupCoverage(name)
	return ips
}

func (e *dnsEngine) serve(packet []byte, apply func() error) []byte {
	return e.serveWithResolver(packet, apply, e.exchange, nil, e.queryGeneration())
}
