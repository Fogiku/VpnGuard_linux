package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const applicationEvidenceFile = "application-evidence.json"
const applicationEvidenceTTL = 4 * time.Minute
const applicationHold = time.Minute
const applicationProbeLimit = 16

// ApplicationPolicy uses a fixed endpoint or live answers from the gateway DNS.
type ApplicationPolicy struct {
	URL       string `json:"url"`
	IPv4      string `json:"ipv4,omitempty"`
	DPI       string `json:"dpi,omitempty"`
	Country   string `json:"country,omitempty"`
	Transport string `json:"transport,omitempty"`
}

type applicationTarget struct {
	policy ApplicationPolicy
	host   string
	addr   netip.AddrPort
}

var excludedApplicationRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func (p ApplicationPolicy) target() (applicationTarget, error) {
	u, err := url.Parse(p.URL)
	if err != nil || len(p.URL) > 1024 || u.User != nil || u.Fragment != "" ||
		!reDomain.MatchString(strings.ToLower(u.Hostname())) ||
		p.DPI != "" && (!dpiRouteLabel.MatchString(p.DPI) || p.DPI == "unknown") || p.Country != "" && !geoCountry.MatchString(p.Country) {
		return applicationTarget{}, errors.New("укажите URL с доменом и допустимую метку nDPI")
	}
	var ip netip.Addr
	if p.IPv4 != "" {
		ip, err = netip.ParseAddr(p.IPv4)
		if err != nil || !safeApplicationIPv4(ip) {
			return applicationTarget{}, errors.New("нужен публичный IPv4 или пустое поле для режима DNS")
		}
	}
	if p.Country != "" && (!ip.IsValid() || p.network() != "tcp") {
		return applicationTarget{}, errors.New("строгая геополитика приложения требует фиксированные IPv4 и TCP-порт")
	}
	scheme, port := "https", 443
	switch p.Transport {
	case "", "https", "quic":
	case "dns-udp":
		scheme, port = "dns", 53
		if !reDomain.MatchString(dnsName(strings.TrimPrefix(u.Path, "/"))) || u.RawQuery != "" || u.ForceQuery {
			return applicationTarget{}, errors.New("для DNS/UDP укажите dns://резолвер/контрольный-домен")
		}
	case "udp-echo", "source-a2s", "stun", "ntp":
		scheme = p.Transport
		port = 0
		if p.Transport == "source-a2s" {
			port = 27015
		} else if p.Transport == "stun" {
			port = 3478
		} else if p.Transport == "ntp" {
			port = 123
		}
		if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery {
			return applicationTarget{}, errors.New("для UDP укажите только имя сервера и порт")
		}
	default:
		return applicationTarget{}, errors.New("неизвестный транспорт приложения")
	}
	if u.Scheme != scheme {
		return applicationTarget{}, errors.New("схема URL не соответствует транспорту приложения")
	}
	if value := u.Port(); value != "" {
		port, err = strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return applicationTarget{}, errors.New("некорректный порт HTTPS")
		}
	}
	if port == 0 {
		return applicationTarget{}, errors.New("для UDP echo укажите явный порт")
	}
	return applicationTarget{p, dnsName(u.Hostname()), netip.AddrPortFrom(ip, uint16(port))}, nil
}

func safeApplicationIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
		!slices.ContainsFunc(excludedApplicationRanges, func(r netip.Prefix) bool { return r.Contains(ip) })
}

func (p ApplicationPolicy) network() string {
	if p.Transport == "quic" || p.Transport == "dns-udp" || p.Transport == "udp-echo" || p.Transport == "source-a2s" || p.Transport == "stun" || p.Transport == "ntp" {
		return "udp"
	}
	return "tcp"
}

func ruleApplication(r Rule) (string, bool) {
	return strings.CutPrefix(strings.TrimSpace(r.Match), "app:")
}

type applicationObservation struct {
	At                int64                     `json:"at"`
	Primary           string                    `json:"primary"`
	Reserve           string                    `json:"reserve"`
	Cause             string                    `json:"cause"`
	Control           string                    `json:"control"`
	Active            bool                      `json:"active"`
	ChangedAt         int64                     `json:"changedAt,omitempty"`
	Failures          int                       `json:"failures"`
	Recoveries        int                       `json:"recoveries"`
	Revision          string                    `json:"revision"`
	Samples           int                       `json:"samples,omitempty"`
	Successes         int                       `json:"successes,omitempty"`
	Source            string                    `json:"source,omitempty"`
	PrimaryPath       string                    `json:"primaryPath,omitempty"`
	Endpoint          string                    `json:"endpoint,omitempty"`
	Host              string                    `json:"host,omitempty"`
	Transport         string                    `json:"transport,omitempty"`
	Diagnosis         string                    `json:"diagnosis,omitempty"`
	DiagnosisBasis    string                    `json:"diagnosisBasis,omitempty"`
	StableSince       int64                     `json:"stableSince,omitempty"`
	StableProbes      int                       `json:"stableProbes,omitempty"`
	PrimaryProof      *RecoveryProof            `json:"primaryProof,omitempty"`
	ReserveProof      *RecoveryProof            `json:"reserveProof,omitempty"`
	ReserveQuality    *applicationSearchQuality `json:"reserveQuality,omitempty"`
	ReserveMeasuredAt int64                     `json:"reserveMeasuredAt,omitempty"`
}

var applicationEvidence struct {
	sync.Mutex
	Rows     map[string]applicationObservation
	dirty    bool
	lastSave time.Time
}

func flushApplicationEvidence(now time.Time, immediate bool) {
	applicationEvidence.Lock()
	defer applicationEvidence.Unlock()
	if !applicationEvidence.dirty || !immediate && now.Sub(applicationEvidence.lastSave) < 30*time.Second {
		return
	}
	applicationEvidence.lastSave = now
	if err := saveJSON(applicationEvidenceFile, applicationEvidence.Rows); err != nil {
		Log("WARN", "Наблюдения за приложениями: %v", err)
	} else {
		applicationEvidence.dirty = false
	}
}

func loadApplicationEvidence() {
	rows := make(map[string]applicationObservation)
	if loadJSON(applicationEvidenceFile, &rows) && len(rows) <= 128 {
		for key, row := range rows {
			// Stored observations remain visible, but routing needs fresh observations after restart.
			row.Active, row.Failures, row.Recoveries = false, 0, 0
			rows[key] = row
		}
		applicationEvidence.Rows = rows
	}
}

func applicationEvidenceView() map[string]applicationObservation {
	applicationEvidence.Lock()
	defer applicationEvidence.Unlock()
	rows := make(map[string]applicationObservation, len(applicationEvidence.Rows))
	for key, row := range applicationEvidence.Rows {
		rows[key] = row
	}
	return rows
}

func applicationRevision(target applicationTarget, primary, reserve string, main, control dnsEgressBinding) string {
	data := fmt.Sprintf("%q %q %q %q %q %q %q %d %d", target.policy.URL, target.policy.IPv4,
		target.policy.DPI, primary, reserve, main.iface, control.iface, main.mark, control.mark)
	if target.policy.IPv4 == "" || target.policy.Transport != "" {
		data += " " + target.addr.String() + " " + target.policy.Transport
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
}

func recordApplicationProbe(previous, row applicationObservation) applicationObservation {
	if previous.Revision == row.Revision && row.Control == "responding" &&
		sameRecoveryGeneration(previous.ReserveProof, row.ReserveProof) {
		row.ReserveQuality, row.ReserveMeasuredAt = previous.ReserveQuality, previous.ReserveMeasuredAt
	}
	if previous.Revision == row.Revision {
		row.Samples, row.Successes = previous.Samples, previous.Successes
	}
	if row.Samples >= 512 {
		row.Samples, row.Successes = row.Samples/2, row.Successes/2
	}
	row.Samples++
	if row.Control == "responding" {
		row.Successes++
	}
	if previous.Revision == row.Revision && sameRecoveryGeneration(previous.PrimaryProof, row.PrimaryProof) &&
		sameRecoveryGeneration(previous.ReserveProof, row.ReserveProof) && row.At > previous.At && row.At-previous.At < int64(applicationEvidenceTTL/time.Second) {
		row.Failures, row.Recoveries = previous.Failures, previous.Recoveries
		row.Active, row.ChangedAt = previous.Active, previous.ChangedAt
		row.StableSince, row.StableProbes = previous.StableSince, previous.StableProbes
	}
	if row.Control != "responding" {
		row.Failures, row.Recoveries, row.Active = 0, 0, false
		row.StableSince, row.StableProbes = 0, 0
		return row
	}
	if row.StableProbes == 0 {
		row.StableSince = row.At
	}
	row.StableProbes = min(512, row.StableProbes+1)
	if row.Cause == "responding" {
		row.Failures = 0
		row.Recoveries = min(2, row.Recoveries+1)
		if row.Active && row.Recoveries == 2 && row.At-row.ChangedAt >= int64(applicationHold/time.Second) {
			row.Active, row.ChangedAt = false, row.At
		}
		return row
	}
	row.Recoveries = 0
	switch row.Cause {
	case "connect", "connect-timeout", "tcp-refused", "tcp-reset", "tls", "tls-timeout", "response-timeout", "http-451", "timeout", "dns-error":
		row.Failures = min(2, row.Failures+1)
	default:
		row.Failures, row.Active = 0, false
	}
	if row.Failures == 2 && !row.Active {
		row.Active, row.ChangedAt = true, row.At
	}
	return row
}

func probeApplication(ctx context.Context, target applicationTarget, binding dnsEgressBinding) string {
	switch target.policy.Transport {
	case "quic":
		return probeQUICApplication(ctx, target, binding)
	case "dns-udp":
		return probeUDPApplication(ctx, target, binding)
	case "udp-echo", "source-a2s", "stun", "ntp":
		return probeGameUDP(ctx, target, binding)
	}
	return probeHTTPSApplication(ctx, target, binding, nil)
}

func probeHTTPSApplication(ctx context.Context, target applicationTarget, binding dnsEgressBinding, sample *applicationProbeSample) string {
	dialer, err := dnsUpstreamDialer(binding)
	if err != nil {
		return "binding"
	}
	transport := &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", target.addr.String())
		}}
	client := http.Client{Timeout: 4 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var tcpConnected, tlsConnected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectDone:      func(_, _ string, err error) { tcpConnected.Store(err == nil) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) { tlsConnected.Store(err == nil) },
	})
	req, err := applicationProbeRequest(ctx, target, sample)
	if err != nil {
		return "request"
	}
	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return applicationTCPOutcome(err, tcpConnected.Load(), tlsConnected.Load())
	}
	return finishApplicationProbe(resp, started, sample)
}

func applicationTCPOutcome(err error, tcpConnected, tlsConnected bool) string {
	var certificate *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	switch {
	case errors.As(err, &certificate) || errors.As(err, &unknownCA):
		return "tls-certificate"
	case errors.Is(err, syscall.ECONNRESET):
		return "tcp-reset"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "tcp-refused"
	case applicationNetworkOutcome(err) == "timeout":
		if !tcpConnected {
			return "connect-timeout"
		}
		if !tlsConnected {
			return "tls-timeout"
		}
		return "response-timeout"
	default:
		return applicationNetworkOutcome(err)
	}
}

type applicationProbePlan struct {
	name, primary, reserve string
	target                 applicationTarget
	priority               bool
}

func applicationPlans(model Routes) []applicationProbePlan {
	var plans []applicationProbePlan
	seen := map[string]bool{}
	add := func(rules []Rule) {
		for _, rule := range rules {
			name, app := ruleApplication(rule)
			if !app || rule.Disabled || rule.Exit == "block" {
				continue
			}
			target, err := model.Applications[name].target()
			if err != nil || target.policy.Country != "" {
				continue
			}
			primary, reserves := rule.Exit, model.Policy[rule.Exit].ReserveIDs()
			if rule.Exit == globalEgressID {
				if model.Global == nil || model.Global.Mode != "adaptive" || len(model.Global.Order) < 2 {
					continue
				}
				primary, reserves = model.Global.Order[0], model.Global.Order[1:]
			}
			for _, reserve := range reserves {
				key := applicationProbeKey(name, primary, reserve)
				if !seen[key] && len(plans) < 128 {
					seen[key] = true
					plans = append(plans, applicationProbePlan{name: name, primary: primary, reserve: reserve, target: target})
				}
			}
		}
	}
	for _, profile := range model.Profiles {
		add(profile.Rules)
	}
	for _, rules := range model.Overrides {
		add(rules)
	}
	slices.SortFunc(plans, func(a, b applicationProbePlan) int {
		return strings.Compare(applicationProbeKey(a.name, a.primary, a.reserve), applicationProbeKey(b.name, b.primary, b.reserve))
	})
	return plans
}

func liveApplicationPlans(model Routes, dns map[applicationDNSKey]applicationDNSProof, signals []applicationSignal, resources map[string]routeResource) []applicationProbePlan {
	var result []applicationProbePlan
	seen := make(map[string]bool)
	appendPlan := func(plan applicationProbePlan) {
		for _, signal := range signals {
			if signal.host == plan.target.host && signal.key.ip == plan.target.addr.Addr() && signal.key.protocol == plan.target.policy.network() &&
				signal.mark == resources[plan.primary].Mark {
				plan.priority = true
				break
			}
		}
		key := applicationTargetKey(plan.name, plan.primary, plan.reserve, plan.target)
		if !seen[key] && len(result) < 128 {
			result = append(result, plan)
			seen[key] = true
		}
	}
	for _, plan := range applicationPlans(model) {
		if plan.target.addr.IsValid() {
			appendPlan(plan)
			continue
		}
		addresses := make(map[netip.Addr]bool)
		for key, proof := range dns {
			if proof.host == plan.target.host {
				addresses[key.ip] = true
			}
		}
		ips := make([]netip.Addr, 0, len(addresses))
		for ip := range addresses {
			ips = append(ips, ip)
		}
		slices.SortFunc(ips, netip.Addr.Compare)
		for _, ip := range ips[:min(8, len(ips))] {
			dynamic := plan
			dynamic.target.addr = netip.AddrPortFrom(ip, plan.target.addr.Port())
			appendPlan(dynamic)
		}
	}
	if globalApplicationDiscovery(model.Global) {
		primary := model.Global.Order[0]
		for _, signal := range signals {
			if signal.name == "registered" || resources[primary].Mark == 0 || signal.mark != resources[primary].Mark ||
				dns[applicationDNSKey{signal.key.client, signal.key.ip}].host != signal.host {
				continue
			}
			for _, reserve := range model.Global.Order[1:] {
				appendPlan(applicationProbePlan{name: signal.name, primary: primary, reserve: reserve, target: signal.target(), priority: true})
			}
		}
	}
	return result
}

func nextApplicationPlan(plans []applicationProbePlan, previous map[string]applicationObservation, attempted map[string]int64, now int64, cursor int) applicationProbePlan {
	var selected applicationProbePlan
	oldest := int64(0)
	for i := range plans {
		plan := plans[(i+cursor)%len(plans)]
		key := applicationTargetKey(plan.name, plan.primary, plan.reserve, plan.target)
		at := max(previous[key].At, attempted[key])
		row := previous[key]
		if cursor%4 != 0 && now-at >= 12 {
			switch {
			case row.Active && row.At+int64(applicationEvidenceTTL/time.Second)-now <= 45:
				at -= 45
			case plan.priority || row.Failures == 1 || row.StableProbes > 0 && row.StableProbes < 3:
				at -= 30
			}
		}
		if i == 0 || at < oldest {
			oldest, selected = at, plan
		}
	}
	return selected
}

func applicationGeoEnabled(applications map[string]ApplicationPolicy) bool {
	for _, app := range applications {
		if app.Country != "" {
			return true
		}
	}
	return false
}

func (c adaptiveController) chooseApplicationCountry(destination, country string, policy ExitPolicy, approved map[string]geoProof) string {
	ids := append([]string{destination}, policy.ReserveIDs()...)
	if destination == globalEgressID {
		if c.global == nil || len(c.global.Order) == 0 {
			return "block"
		}
		ids = c.global.Order
		if c.global.Mode == "manual" {
			ids = ids[:1]
		}
	}
	if c.global.StrictGeo() && country != c.global.Country {
		return "block"
	}
	for _, id := range ids {
		proof, verified := approved[id]
		if verified && c.available[id].up && proof.Iface == c.interfaces[id] {
			return id
		}
	}
	return "block"
}

func applicationProbeKey(name, primary, reserve string) string {
	return name + "/" + primary + "/" + reserve
}

func collectApplicationEvidence(ctx context.Context, cursor int, attempted map[string]int64) {
	if routesStarting.Load() || !cfgBool("net.pinFlows", false) || !cfgBool("dns.enabled", true) || requireNoNetplanChange() != nil {
		return
	}
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	if len(model.Applications) == 0 && !globalApplicationDiscovery(model.Global) {
		return
	}
	budget := currentResourceBudget()
	finish, ok := beginOptionalWork(budget.HTTPSDiagnostics, budget)
	if !ok {
		return
	}
	defer finish()
	resources, err := currentRouteResources()
	if err != nil {
		return
	}
	resourceMap := make(map[string]routeResource, len(resources))
	for _, resource := range resources {
		resourceMap[resource.Owner] = resource
	}
	now := time.Now()
	var dns map[applicationDNSKey]applicationDNSProof
	if routingDNS != nil && cfgBool("dns.enabled", true) {
		dns = routingDNS.applicationDNS(now)
	}
	plans := liveApplicationPlans(model, dns, liveApplicationSignals(now), resourceMap)
	if len(plans) == 0 {
		return
	}
	previousRows := applicationEvidenceView()
	p := nextApplicationPlan(plans, previousRows, attempted, now.Unix(), cursor)
	key := applicationTargetKey(p.name, p.primary, p.reserve, p.target)
	for k, at := range attempted {
		if now.Unix()-at > int64(applicationEvidenceTTL/time.Second) {
			delete(attempted, k)
		}
	}
	attempted[key] = now.Unix()
	main, okMain := resolveRecoveryProbePath(p.primary, model, resourceMap, p.target)
	reserve, okReserve := resolveRecoveryProbePath(p.reserve, model, resourceMap, p.target)
	if !okMain || !okReserve {
		return
	}
	row, ok := measureRecoveryPair(ctx, p.target, main, reserve, previousRows[key], now)
	if !ok || ctx.Err() != nil {
		return
	}
	applicationEvidence.Lock()
	if applicationEvidence.Rows == nil {
		applicationEvidence.Rows = make(map[string]applicationObservation)
	}
	if _, found := applicationEvidence.Rows[key]; !found && len(applicationEvidence.Rows) >= 128 {
		oldest := key
		for k, observation := range applicationEvidence.Rows {
			if oldest == key || observation.At < applicationEvidence.Rows[oldest].At {
				oldest = k
			}
		}
		delete(applicationEvidence.Rows, oldest)
	}
	previous := applicationEvidence.Rows[key]
	row = recordApplicationProbe(previous, row)
	row.Diagnosis = diagnoseRecoveryApplication(row, applicationEvidence.Rows)
	row.DiagnosisBasis = recoveryDiagnosisBasis(row.Diagnosis)
	applicationEvidence.Rows[key] = row
	applicationEvidence.dirty = true
	applicationEvidence.Unlock()
	if row.Active && !previous.Active {
		requestRecoverySearch(p.primary)
	}
	if row.Active && row.StableProbes >= 3 && row.At-row.StableSince >= 30 {
		queueAutomaticRecoverySearch(p, row)
	}
	flushApplicationEvidence(time.Now(), previous.Active != row.Active)
	if previous.Active != row.Active {
		Decide("INFO", "Приложение %s: резерв %s, активен=%t, причина %s", p.name, p.reserve, row.Active, row.Cause)
	}
	if row.Active || previous.Active {
		applySoonWithHistory("обновилась проверка приложения", false)
	}
}

func startApplicationEvidence(ctx context.Context) {
	if Sim {
		return
	}
	workers.Go(func() {
		attempted := make(map[string]int64)
		ticker := time.NewTicker(6 * time.Second)
		defer ticker.Stop()
		for cursor := 0; ; cursor++ {
			select {
			case <-ctx.Done():
				flushApplicationEvidence(time.Now(), true)
				return
			case <-ticker.C:
				collectApplicationEvidence(ctx, cursor, attempted)
				flushApplicationEvidence(time.Now(), false)
			}
		}
	})
}

func (e *dnsEngine) watchApplications(applications map[string]ApplicationPolicy, automatic bool) {
	names := make(map[string]bool, len(applications))
	for _, policy := range applications {
		if target, err := policy.target(); err == nil {
			names[target.host] = true
		}
	}
	e.mu.Lock()
	e.applicationNames, e.autoApplications = names, automatic
	e.mu.Unlock()
}

type applicationMatch struct {
	guard        string
	client, exit string
	until        time.Time
	addr         netip.AddrPort
	protocol     string
}

func (c adaptiveController) confirmedApplicationReserve(name string, target applicationTarget, selected string, policy ExitPolicy,
	resources map[string]routeResource, observations map[string]applicationObservation) (string, time.Time) {
	if !c.act || c.global.StrictGeo() || target.policy.Country != "" || selected == "block" {
		return "", time.Time{}
	}
	primary, reserves := selected, policy.ReserveIDs()
	if selected == globalEgressID {
		if c.global == nil || c.global.Mode != "adaptive" || len(c.global.Order) < 2 {
			return "", time.Time{}
		}
		primary, reserves = c.global.Order[0], c.global.Order[1:]
	}
	base, _, _ := c.choose(selected, policy)
	if base != primary || c.interfaces[primary] == "" {
		return "", time.Time{}
	}
	var best string
	var bestEvidence applicationObservation
	var validUntil time.Time
	for _, reserve := range reserves {
		row := observations[applicationTargetKey(name, primary, reserve, target)]
		expiry := time.Unix(row.At, 0).Add(applicationEvidenceTTL)
		if !row.Active || !c.available[reserve].up || row.At > c.now.Unix() || !expiry.After(c.now) || c.interfaces[reserve] == "" {
			continue
		}
		main := dnsEgressBinding{iface: c.interfaces[primary], mark: resources[primary].Mark}
		control := dnsEgressBinding{iface: c.interfaces[reserve], mark: resources[reserve].Mark}
		if row.Revision != applicationRevision(target, primary, reserve, main, control) {
			continue
		}
		primaryUntil, mainValid := validateRecoveryProof(primary, target, main, row.PrimaryProof, false, c.now)
		reserveUntil, reserveValid := validateRecoveryProof(reserve, target, control, row.ReserveProof, true, c.now)
		if !mainValid || !reserveValid {
			continue
		}
		if primaryUntil.Before(expiry) {
			expiry = primaryUntil
		}
		if reserveUntil.Before(expiry) {
			expiry = reserveUntil
		}
		evidenceScore := func(r applicationObservation) float64 {
			return float64(r.Successes+1) / float64(r.Samples+2)
		}
		score, bestScore := evidenceScore(row), evidenceScore(bestEvidence)
		if row.ReserveQuality != nil && bestEvidence.ReserveQuality != nil &&
			row.ReserveMeasuredAt <= c.now.Unix() && bestEvidence.ReserveMeasuredAt <= c.now.Unix() &&
			c.now.Unix()-min(row.ReserveMeasuredAt, bestEvidence.ReserveMeasuredAt) <= 600 {
			score += 0.12 * (applicationQualityUtility(row.ReserveQuality) - 0.5)
			bestScore += 0.12 * (applicationQualityUtility(bestEvidence.ReserveQuality) - 0.5)
		}
		if best == "" || row.Samples >= 4 && score > bestScore+0.05 {
			best, validUntil, bestEvidence = reserve, expiry, row
		}
	}
	return best, validUntil
}

func applicationDPIExpiry(target applicationTarget, client string, owners map[string]string, now time.Time) time.Time {
	dpiRoutes.Lock()
	defer dpiRoutes.Unlock()
	hint := dpiRoutes.hints[dpiRouteKey{client, target.addr.Addr().String(), target.policy.network(), int(target.addr.Port())}]
	if hint.ambiguous || hint.owner == "" || hint.owner != owners[client] || hint.label != target.policy.DPI || !hint.expires.After(now) {
		return time.Time{}
	}
	return hint.expires
}

func applicationRouteMatches(c adaptiveController, name string, target applicationTarget, choice string, policy ExitPolicy,
	resources map[string]routeResource, owners map[string]string, observations map[string]applicationObservation,
	dns map[applicationDNSKey]applicationDNSProof) []applicationMatch {
	var matches []applicationMatch
	for key, proof := range dns {
		if proof.host != target.host || !proof.until.After(c.now) || target.addr.IsValid() && target.addr.Addr() != key.ip {
			continue
		}
		endpoint := target
		endpoint.addr = netip.AddrPortFrom(key.ip, target.addr.Port())
		exit, expiry := c.confirmedApplicationReserve(name, endpoint, choice, policy, resources, observations)
		guard := ""
		if exit != "" && target.policy.DPI != "" {
			dpiExpiry := applicationDPIExpiry(endpoint, key.client, owners, c.now)
			if dpiExpiry.IsZero() {
				exit = ""
			} else {
				guard = dpiSourceGuard(owners[key.client])
				if dpiExpiry.Before(expiry) {
					expiry = dpiExpiry
				}
			}
		}
		if exit == "" {
			if target.addr.IsValid() {
				continue // The pre-existing fixed-address rule is emitted separately.
			}
			exit, _, _ = c.choose(choice, policy)
			expiry = proof.until
		}
		if proof.until.Before(expiry) {
			expiry = proof.until
		}
		matches = append(matches, applicationMatch{guard: guard, client: key.client, exit: exit, until: expiry, addr: endpoint.addr, protocol: endpoint.policy.network()})
	}
	sortApplicationMatches(matches)
	return matches
}

func automaticApplicationMatches(tcp, udp adaptiveController, resources map[string]routeResource,
	observations map[string]applicationObservation, dns map[applicationDNSKey]applicationDNSProof, signals []applicationSignal) []applicationMatch {
	if !tcp.act || !globalApplicationDiscovery(tcp.global) {
		return nil
	}
	var matches []applicationMatch
	for _, signal := range signals {
		proof := dns[applicationDNSKey{signal.key.client, signal.key.ip}]
		if signal.name == "registered" || proof.host != signal.host || resources[tcp.global.Order[0]].Mark != signal.mark {
			continue
		}
		controller := tcp
		if signal.key.protocol == "udp" {
			controller = udp
		}
		target := signal.target()
		exit, expiry := controller.confirmedApplicationReserve(signal.name, target, globalEgressID, ExitPolicy{}, resources, observations)
		if exit == "" {
			continue
		}
		if signal.until.Before(expiry) {
			expiry = signal.until
		}
		if proof.until.Before(expiry) {
			expiry = proof.until
		}
		matches = append(matches, applicationMatch{client: signal.key.client, exit: exit, until: expiry, addr: target.addr, protocol: signal.key.protocol})
	}
	sortApplicationMatches(matches)
	return matches
}

func sortApplicationMatches(matches []applicationMatch) {
	slices.SortFunc(matches, func(a, b applicationMatch) int {
		if result := strings.Compare(a.client, b.client); result != 0 {
			return result
		}
		return a.addr.Compare(b.addr)
	})
}

// A qualification is supplemental evidence. It never renews a live routing
// proof or makes a reserve eligible without fresh paired observations.
func recordQualifiedReserve(job applicationSearchJob, result RecoveryApplicationSearchResult) {
	if result.pathProof == nil || result.CandidateQuality == nil || !currentOptimizerGeneration(job.generation) {
		return
	}
	now := time.Now()
	applicationEvidence.Lock()
	row := applicationEvidence.Rows[job.observation]
	eligible := recoveryDiagnosisTTL(row, now) && row.Active && row.Control == "responding" &&
		row.Reserve == job.provider && row.Endpoint == job.req.Target.Address.String() &&
		row.Host == job.req.Target.Host && sameRecoveryGeneration(row.ReserveProof, result.pathProof)
	if eligible {
		row.ReserveQuality, row.ReserveMeasuredAt = result.CandidateQuality, now.Unix()
		applicationEvidence.Rows[job.observation] = row
		applicationEvidence.dirty = true
	}
	applicationEvidence.Unlock()
	if eligible {
		applySoonWithHistory("уточнена оценка прикладного резерва", false)
	}
}
