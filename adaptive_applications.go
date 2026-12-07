package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const applicationEvidenceFile = "application-evidence.json"
const applicationEvidenceTTL = 4 * time.Minute
const applicationHold = time.Minute
const applicationProbeLimit = 16

// ApplicationPolicy describes an explicitly provisioned IPv4 HTTPS endpoint.
// A probe never resolves or follows addresses supplied by a client.
type ApplicationPolicy struct {
	URL     string `json:"url"`
	IPv4    string `json:"ipv4"`
	DPI     string `json:"dpi,omitempty"`
	Country string `json:"country,omitempty"`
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
	ip, ipErr := netip.ParseAddr(p.IPv4)
	if err != nil || len(p.URL) > 1024 || u.Scheme != "https" || u.User != nil || u.Fragment != "" ||
		!reDomain.MatchString(strings.ToLower(u.Hostname())) || ipErr != nil || !ip.Is4() ||
		!ip.IsGlobalUnicast() || ip.IsPrivate() || slices.ContainsFunc(excludedApplicationRanges, func(r netip.Prefix) bool { return r.Contains(ip) }) ||
		p.DPI != "" && (!dpiRouteLabel.MatchString(p.DPI) || p.DPI == "unknown") || p.Country != "" && !geoCountry.MatchString(p.Country) {
		return applicationTarget{}, errors.New("нужны HTTPS URL с доменом, публичный IPv4 и допустимая метка nDPI")
	}
	port := 443
	if value := u.Port(); value != "" {
		port, err = strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return applicationTarget{}, errors.New("некорректный порт HTTPS")
		}
	}
	return applicationTarget{p, dnsName(u.Hostname()), netip.AddrPortFrom(ip, uint16(port))}, nil
}

func ruleApplication(r Rule) (string, bool) {
	return strings.CutPrefix(strings.TrimSpace(r.Match), "app:")
}

type applicationObservation struct {
	At         int64  `json:"at"`
	Primary    string `json:"primary"`
	Reserve    string `json:"reserve"`
	Cause      string `json:"cause"`
	Control    string `json:"control"`
	Active     bool   `json:"active"`
	ChangedAt  int64  `json:"changedAt,omitempty"`
	Failures   int    `json:"failures"`
	Recoveries int    `json:"recoveries"`
	Revision   string `json:"revision"`
}

var applicationEvidence struct {
	sync.Mutex
	Rows map[string]applicationObservation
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
	return fmt.Sprintf("%x", sha256.Sum256([]byte(data)))
}

func recordApplicationProbe(previous, row applicationObservation) applicationObservation {
	if previous.Revision == row.Revision && row.At > previous.At && row.At-previous.At < int64(applicationEvidenceTTL/time.Second) {
		row.Failures, row.Recoveries = previous.Failures, previous.Recoveries
		row.Active, row.ChangedAt = previous.Active, previous.ChangedAt
	}
	if row.Control != "responding" {
		row.Failures, row.Recoveries, row.Active = 0, 0, false
		return row
	}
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
	case "connect", "tls", "http-451":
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
	dialer, err := dnsUpstreamDialer(binding)
	if err != nil {
		return "binding"
	}
	transport := &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", target.addr.String())
		}}
	client := http.Client{Timeout: 4 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target.policy.URL, nil)
	if err != nil {
		return "request"
	}
	resp, err := client.Do(req)
	if err != nil {
		var network *net.OpError
		if errors.As(err, &network) {
			return "connect"
		}
		if strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:") {
			return "tls"
		}
		return "timeout"
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 451:
		return "http-451"
	case resp.StatusCode >= 200 && resp.StatusCode < 400:
		return "responding"
	default:
		return "http-other"
	}
}

type applicationProbePlan struct {
	name, primary, reserve string
	target                 applicationTarget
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
			primary, reserves := rule.Exit, model.Policy[rule.Exit].reserves()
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
					plans = append(plans, applicationProbePlan{name, primary, reserve, target})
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

func applicationGeoEnabled(applications map[string]ApplicationPolicy) bool {
	for _, app := range applications {
		if app.Country != "" {
			return true
		}
	}
	return false
}

func (c adaptiveController) chooseApplicationCountry(destination, country string, policy ExitPolicy, approved map[string]geoProof) string {
	ids := append([]string{destination}, policy.reserves()...)
	if destination == globalEgressID {
		if c.global == nil || len(c.global.Order) == 0 {
			return "block"
		}
		ids = c.global.Order
		if c.global.Mode == "manual" {
			ids = ids[:1]
		}
	}
	if c.global.strictGeo() && country != c.global.Country {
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

func collectApplicationEvidence(ctx context.Context, cursor int) {
	if routesStarting.Load() || !cfgBool("net.pinFlows", false) || requireNoNetplanChange() != nil {
		return
	}
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	plans := applicationPlans(model)
	if len(plans) == 0 {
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
	p := plans[cursor%len(plans)]
	binding := func(id string) (dnsEgressBinding, bool) {
		provider := findEgress(id)
		if provider == nil || !provider.Ready() || model.Policy[id].Disabled {
			return dnsEgressBinding{}, false
		}
		exit := provider.Exit()
		if exit == nil || exit.Queue || exit.Block || !extraIfaceName.MatchString(exit.Iface) {
			return dnsEgressBinding{}, false
		}
		for _, resource := range resources {
			if resource.Owner == id {
				return dnsEgressBinding{iface: exit.Iface, mark: resource.Mark}, true
			}
		}
		return dnsEgressBinding{}, false
	}
	main, okMain := binding(p.primary)
	reserve, okReserve := binding(p.reserve)
	if !okMain || !okReserve || main.iface == reserve.iface {
		return
	}
	row := applicationObservation{Primary: p.primary, Reserve: p.reserve,
		Cause: probeApplication(ctx, p.target, main), Control: probeApplication(ctx, p.target, reserve),
		At: time.Now().Unix(), Revision: applicationRevision(p.target, p.primary, p.reserve, main, reserve)}
	if ctx.Err() != nil {
		return
	}
	key := applicationProbeKey(p.name, p.primary, p.reserve)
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
	applicationEvidence.Rows[key] = row
	err = saveJSON(applicationEvidenceFile, applicationEvidence.Rows)
	applicationEvidence.Unlock()
	if err != nil {
		Log("WARN", "Наблюдения за приложениями: %v", err)
	}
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
	go func() {
		ticker := time.NewTicker(6 * time.Second)
		defer ticker.Stop()
		for cursor := 0; ; cursor++ {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				collectApplicationEvidence(ctx, cursor)
			}
		}
	}()
}

func (e *dnsEngine) watchApplications(applications map[string]ApplicationPolicy) {
	names := make(map[string]bool, len(applications))
	for _, policy := range applications {
		if target, err := policy.target(); err == nil {
			names[target.host] = true
		}
	}
	e.mu.Lock()
	e.applicationNames = names
	e.mu.Unlock()
}

type applicationMatch struct {
	client, exit string
	until        time.Time
}

func (c adaptiveController) applicationMatches(name string, target applicationTarget, selected string, policy ExitPolicy,
	resources map[string]routeResource, owners map[string]string, observations map[string]applicationObservation) []applicationMatch {
	if !c.act || c.global.strictGeo() || target.policy.Country != "" || selected == "block" || routingDNS == nil || !cfgBool("dns.enabled", true) {
		return nil
	}
	primary, reserves := selected, policy.reserves()
	if selected == globalEgressID {
		if c.global == nil || c.global.Mode != "adaptive" || len(c.global.Order) < 2 {
			return nil
		}
		primary, reserves = c.global.Order[0], c.global.Order[1:]
	}
	base, _, _ := c.choose(selected, policy)
	if base != primary || c.interfaces[primary] == "" {
		return nil
	}
	for _, reserve := range reserves {
		row := observations[applicationProbeKey(name, primary, reserve)]
		expiry := time.Unix(row.At, 0).Add(applicationEvidenceTTL)
		if !row.Active || !c.available[reserve].up || row.At > c.now.Unix() || !expiry.After(c.now) || c.interfaces[reserve] == "" {
			continue
		}
		main := dnsEgressBinding{iface: c.interfaces[primary], mark: resources[primary].Mark}
		control := dnsEgressBinding{iface: c.interfaces[reserve], mark: resources[reserve].Mark}
		if row.Revision != applicationRevision(target, primary, reserve, main, control) {
			continue
		}
		return applicationClients(routingDNS, target, reserve, expiry, owners, c.now)
	}
	return nil
}

func applicationClients(engine *dnsEngine, target applicationTarget, reserve string, until time.Time,
	owners map[string]string, now time.Time) []applicationMatch {
	var matches []applicationMatch
	engine.mu.Lock()
	for peer, stats := range engine.peers {
		ip, err := netip.ParseAddr(peer.IP)
		if err != nil || !ip.Is4() {
			continue
		}
		for _, answer := range stats.answers {
			expires := answer.addresses[target.addr.Addr().String()]
			if answer.name != target.host || !expires.After(now) {
				continue
			}
			if expires.After(until) {
				expires = until
			}
			matches = append(matches, applicationMatch{peer.IP, reserve, expires})
		}
	}
	engine.mu.Unlock()
	if target.policy.DPI != "" {
		dpiRoutes.Lock()
		matches = slices.DeleteFunc(matches, func(m applicationMatch) bool {
			hint := dpiRoutes.hints[dpiRouteKey{m.client, target.addr.Addr().String(), "tcp", int(target.addr.Port())}]
			return hint.ambiguous || hint.owner == "" || hint.owner != owners[m.client] ||
				hint.label != target.policy.DPI || !hint.expires.After(now)
		})
		for i, m := range matches {
			expires := dpiRoutes.hints[dpiRouteKey{m.client, target.addr.Addr().String(), "tcp", int(target.addr.Port())}].expires
			if expires.Before(m.until) {
				matches[i].until = expires
			}
		}
		dpiRoutes.Unlock()
	}
	slices.SortFunc(matches, func(a, b applicationMatch) int { return strings.Compare(a.client, b.client) })
	return matches
}
