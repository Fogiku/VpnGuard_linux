// Маршруты: профили правил для групп клиентов, правила поверх профиля для отдельного клиента, резерв для каждого выхода.
// Compile превращает всё это в один сценарий nftables (метки пакетов) и команды ip (таблицы маршрутов по меткам).
// Сценарий применяется целиком одной операцией; предыдущий хранится для отката.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"vpnguard/internal/work"
)

type routeApplyStatus struct {
	Text        string
	CanRollback bool
	Flows       flowChangeReport
}

var routeApplyView atomic.Pointer[routeApplyStatus]
var appliedDNS atomic.Pointer[map[string][]string]

func init() { routeApplyView.Store(&routeApplyStatus{}) }
func publishRouteApply() {
	routeApplyView.Store(&routeApplyStatus{applyInfo, previousState != nil, lastFlowChange})
}

type Rule struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Preset   string `json:"preset,omitempty"`
	Match    string `json:"match,omitempty"` // домены, адреса, сети и порты (udp:27000-27100) через запятую
	Exit     string `json:"exit"`
	Last     bool   `json:"last,omitempty"` // «всё остальное»
	Disabled bool   `json:"disabled,omitempty"`
}
type Profile struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Rules []Rule `json:"rules"`
}
type ExitPolicy struct {
	Reserve  string   `json:"reserve"`
	IfDown   string   `json:"ifDown"` // block | direct
	Reserves []string `json:"reserves,omitempty"`
	Adaptive bool     `json:"adaptive,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
}

func (p ExitPolicy) reserves() []string {
	if len(p.Reserves) > 0 {
		return p.Reserves
	}
	if p.Reserve != "" {
		return []string{p.Reserve}
	}
	return nil
}

type Routes struct {
	Profiles     []Profile                    `json:"profiles"`
	Clients      map[string]string            `json:"clients"`   // IP клиента → профиль
	Overrides    map[string][]Rule            `json:"overrides"` // IP клиента → правила поверх профиля
	Policy       map[string]ExitPolicy        `json:"policy"`
	Global       *GlobalEgressPolicy          `json:"global,omitempty"`
	Services     map[string]routeService      `json:"services,omitempty"`
	Applications map[string]ApplicationPolicy `json:"applications,omitempty"`
	LAN          map[string]lanObject         `json:"lan,omitempty"`
}

var (
	routeApplyDeferred bool
	routesStarting     atomic.Bool
	rt                 Routes
	rtMu               sync.Mutex
	applyMu            sync.Mutex
	appliedIP          string
	applied            string
	previousState      *routeSnapshot
	applyInfo          string
	routeBatch         = work.NewBatch(700*time.Millisecond, 3*time.Second)
	wasDown            sync.Map // выходы, о сбое которых уже записано решение
)

var presets = map[string][2]string{
	"yt":    {"YouTube и Discord", "youtube.com, www.youtube.com, googlevideo.com, ytimg.com, i.ytimg.com, youtu.be, discord.com, discord.gg, discordapp.com, cdn.discordapp.com, gateway.discord.gg"},
	"bank":  {"Банки и госуслуги", "gosuslugi.ru, nalog.gov.ru, online.sberbank.ru, sberbank.ru, tbank.ru, vtb.ru, alfabank.ru"},
	"tg":    {"Telegram", "149.154.160.0/20, 91.108.4.0/22, 91.108.56.0/22, 91.108.8.0/22"},
	"games": {"Игры (UDP 27000–27100)", "udp:27000-27100"},
}

func defaultRoutes() Routes {
	if cfgBool("net.defaultLANProfile", false) {
		return Routes{Profiles: []Profile{{ID: "p1", Name: "LAN", Rules: []Rule{{ID: "r1", Title: "YouTube и Discord", Preset: "yt", Exit: "zapret"}, {ID: "r2", Title: "Всё остальное", Exit: "direct", Last: true}}}}, Clients: map[string]string{}, Overrides: map[string][]Rule{}, Policy: map[string]ExitPolicy{"zapret": {IfDown: "direct"}}}
	}
	return Routes{Profiles: []Profile{{ID: "p1", Name: "Обычный", Rules: []Rule{
		{ID: "r1", Title: "YouTube и Discord", Preset: "yt", Exit: "zapret"},
		{ID: "r2", Title: "Всё остальное", Exit: "meduza", Last: true}}}},
		Clients: map[string]string{}, Overrides: map[string][]Rule{},
		Policy: map[string]ExitPolicy{"meduza": {Reserve: "awg", IfDown: "block"}, "awg": {Reserve: "meduza", IfDown: "block"}, "zapret": {Reserve: "meduza", IfDown: "block"}}}
}
func loadRoutes() error {
	var next Routes
	raw, err := os.ReadFile(filepath.Join(DataDir, "routes.json"))
	switch {
	case os.IsNotExist(err):
		next = defaultRoutes()
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(raw, &next); err != nil {
			return fmt.Errorf("routes.json: %w", err)
		}
		if err := validateRoutes(&next); err != nil {
			return fmt.Errorf("routes.json: %w", err)
		}
	}
	if next.Clients == nil {
		next.Clients = map[string]string{}
	}
	if next.Overrides == nil {
		next.Overrides = map[string][]Rule{}
	}
	if next.Policy == nil {
		next.Policy = map[string]ExitPolicy{}
	}
	rt = next
	return nil
}

// resolveExit — куда на самом деле пойдёт трафик правила: сам выход, его резерв или действие «если всё упало».
func resolveExit(id string, pol map[string]ExitPolicy) (eff, state, why string) {
	return chooseExit(id, pol[id], func(key string) (egressStatus, bool) {
		st, ok := liveEgress(key)
		st.up = st.up && !pol[key].Disabled
		return st, ok
	})
}

// Selection needs only the configured egress identity and its current readiness.
type egressStatus struct {
	name string
	up   bool
}

type egressSnapshot map[string]egressStatus

func (s egressSnapshot) lookup(id string) (egressStatus, bool) {
	status, ok := s[id]
	if !ok {
		// A disabled primary can still have an explicit fallback in saved rules.
		if m := mod(id); m != nil && !moduleOperational(m) && m.Exit() != nil {
			return egressStatus{name: m.Name()}, true
		}
	}
	return status, ok
}

func liveEgress(id string) (egressStatus, bool) {
	m := findEgress(id)
	if m == nil || m.Exit() == nil {
		return egressStatus{}, false
	}
	return egressStatus{name: m.Name(), up: m.Ready()}, true
}

func chooseExit(id string, p ExitPolicy, lookup func(string) (egressStatus, bool)) (eff, state, why string) {
	primary, ok := lookup(id)
	if !ok {
		return "block", "bad", "выход «" + id + "» не найден → заблокировано"
	}
	if primary.up {
		return id, "ok", ""
	}
	for _, id := range p.reserves() {
		if reserve, ok := lookup(id); ok && reserve.up {
			return id, "warn", primary.name + " не отвечает → резерв " + reserve.name
		}
	}
	if p.IfDown == "direct" {
		if direct, ok := lookup("direct"); ok && direct.up {
			return "direct", "warn", primary.name + " не отвечает, резерва нет → напрямую"
		}
	}
	return "block", "bad", primary.name + " не отвечает, резерва нет → заблокировано"
}

var (
	rePort   = regexp.MustCompile(`^(tcp|udp):(\d{1,5})(-\d{1,5})?$`)
	reDomain = regexp.MustCompile(`^([a-z0-9-]+\.)+[a-z]{2,}$`)
	reID     = regexp.MustCompile(`[^a-zA-Z0-9]`)
)

// parseMatch разбирает условие правила на адреса и выражения портов. Домены превращаются в адреса через DNS.
func parseMatch(text string, resolve bool) ([]string, []string, error) {
	return resolveMatch(text, resolve, nil)
}

func resolveMatch(text string, resolve bool, missing *[]string) (addrs, ports []string, err error) {
	for _, tok := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		tok = strings.ToLower(strings.TrimSpace(tok))
		address, _ := netip.ParseAddr(tok)
		switch {
		case tok == "":
		case rePort.MatchString(tok):
			p := strings.SplitN(tok, ":", 2)
			start, end, ranged := strings.Cut(p[1], "-")
			low, _ := strconv.Atoi(start)
			high := low
			if ranged {
				high, _ = strconv.Atoi(end)
			}
			if low < 1 || high > 65535 || high < low {
				return nil, nil, fmt.Errorf("некорректный диапазон портов %s", tok)
			}
			port := strconv.Itoa(low)
			if low != high {
				port += "-" + strconv.Itoa(high)
			}
			ports = append(ports, p[0]+" dport "+port)
		case strings.Contains(tok, "/"):
			prefix, err := netip.ParsePrefix(tok)
			if err != nil || !prefix.Addr().Is4() {
				return nil, nil, fmt.Errorf("нужна IPv4-сеть: %s", tok)
			}
			addrs = append(addrs, prefix.Masked().String())
		case strings.Contains(tok, ":"):
			return nil, nil, fmt.Errorf("нужен IPv4-адрес или порт TCP/UDP: %s", tok)
		case address.Is4():
			addrs = append(addrs, tok)
		case reDomain.MatchString(tok):
			if resolve {
				before := len(addrs)
				covered := true
				if routingDNS != nil && cfgBool("dns.enabled", true) {
					ips, root := routingDNS.lookupCoverage(tok)
					covered = root
					addrs = append(addrs, ips...)
				} else {
					addrs = append(addrs, S.Resolve(tok)...)
				}
				if (len(addrs) == before || !covered) && missing != nil {
					*missing = append(*missing, tok)
				}
			}
		default:
			return nil, nil, errors.New("не понимаю «" + tok + "»: нужен домен, адрес, сеть или порт вида udp:27000-27100")
		}
	}
	sort.Strings(addrs)
	return slices.Compact(addrs), ports, nil
}
func matchText(r Rule) string {
	if p, ok := presets[r.Preset]; ok {
		if r.Preset == "yt" {
			return p[1] + ", " + strings.ReplaceAll(cfg("zapret.hosts", ""), "\n", ", ")
		}
		return p[1]
	}
	return r.Match
}
func validateRoutes(r *Routes) error {
	if err := validateServices(r.Services); err != nil {
		return err
	}
	if err := validateGlobalEgress(r.Global); err != nil {
		return err
	}
	if len(r.Applications) > 16 {
		return errors.New("допустимо до 16 прикладных политик")
	}
	endpoints := make(map[string]string)
	for name, policy := range r.Applications {
		target, err := policy.target()
		if !egressIDPattern.MatchString(name) || err != nil {
			return fmt.Errorf("некорректная прикладная политика %q: %v", name, err)
		}
		host := target.host
		if target.addr.IsValid() {
			host = target.addr.Addr().String()
		}
		key := fmt.Sprintf("%s/%d/%s", host, target.addr.Port(), policy.network())
		if other := endpoints[key]; other != "" {
			return fmt.Errorf("приложения %s и %s используют один адрес, порт и транспорт", other, name)
		}
		endpoints[key] = name
	}
	names := map[string]bool{}
	ids := map[string]bool{}
	for _, p := range r.Profiles {
		n := strings.ToLower(strings.TrimSpace(p.Name))
		if n == "" || names[n] {
			return errors.New("названия профилей должны быть непустыми и разными")
		}
		names[n] = true
		if strings.TrimSpace(p.ID) == "" || ids[p.ID] {
			return errors.New("идентификатор профиля пуст или повторяется")
		}
		ids[p.ID] = true
		if len(p.Rules) == 0 || !p.Rules[len(p.Rules)-1].Last {
			return errors.New("профиль «" + p.Name + "»: последним должно быть правило «Всё остальное»")
		}
	}
	if len(r.Profiles) == 0 {
		return errors.New("нужен хотя бы один профиль")
	}
	if err := validateLANObjects(r.LAN, ids); err != nil {
		return err
	}
	check := func(where string, rules []Rule) error {
		for _, x := range rules {
			if m := findEgress(x.Exit); x.Exit != globalEgressID && (m == nil || m.Exit() == nil) {
				return errors.New(where + ": у правила «" + x.Title + "» неизвестный выход")
			}
			if id, ok := serviceID(x); ok {
				if _, exists := r.Services[id]; !exists || x.Last || x.Preset != "" {
					return fmt.Errorf("%s: у правила «%s» неизвестное приложение или совмещены разные условия", where, x.Title)
				}
				continue
			}
			if name, app := ruleApplication(x); app {
				if _, ok := r.Applications[name]; !ok || x.Last || x.Preset != "" {
					return fmt.Errorf("%s: %s требует зарегистрированное приложение и отдельное условие", where, x.Title)
				}
				continue
			}
			if _, dpi, err := dpiRuleLabel(x); dpi {
				if err != nil {
					return fmt.Errorf("%s, правило «%s»: %w", where, x.Title, err)
				}
				continue
			}
			if _, _, err := parseMatch(matchText(x), false); err != nil {
				return errors.New(where + ", правило «" + x.Title + "»: " + err.Error())
			}
		}
		return nil
	}
	for _, p := range r.Profiles {
		if err := check("профиль «"+p.Name+"»", p.Rules); err != nil {
			return err
		}
	}
	for ip, id := range r.Clients {
		if !ids[id] {
			return fmt.Errorf("клиент %s: неизвестный профиль %q", ip, id)
		}
	}
	for ip, rules := range r.Overrides {
		if err := check("клиент "+ip, rules); err != nil {
			return err
		}
	}
	if len(applicationPlans(*r)) > applicationProbeLimit {
		return fmt.Errorf("допустимо до %d сочетаний приложение/основной выход/резерв для свежих проб", applicationProbeLimit)
	}
	for id, policy := range r.Policy {
		// Old models can retain a removed reserve. It is skipped until the
		// adapter is configured again; invalid new chains are rejected.
		if len(policy.Reserves) > 16 {
			return fmt.Errorf("%s: цепочка резервов превышает 16 выходов", id)
		}
		seen := map[string]bool{id: true, "block": true}
		for _, reserve := range policy.Reserves {
			if !egressIDPattern.MatchString(reserve) || seen[reserve] {
				return fmt.Errorf("%s: недопустимый или повторный резерв %q", id, reserve)
			}
			seen[reserve] = true
		}
		if (id == "direct" || id == "block") && policy.Disabled {
			return fmt.Errorf("%s: системный выход нельзя отключить", id)
		}
		if policy.IfDown != "" && policy.IfDown != "block" && policy.IfDown != "direct" {
			return fmt.Errorf("%s: неизвестное действие при отказе", id)
		}
	}
	return nil
}
func profileOf(ip string) string { return rt.profileOf(ip) }

func (rt Routes) profileOf(ip string) string {
	if p, ok := rt.Clients[ip]; ok {
		for _, x := range rt.Profiles {
			if x.ID == p {
				return p
			}
		}
	}
	return rt.Profiles[0].ID
}

// Compile строит сценарий nftables и команды ip по текущему состоянию выходов.
func Compile() (script string, ipCmds [][]string) {
	reg, resourceErr := resolveRouteRegistry(false)
	if resourceErr != nil {
		return "error_invalid_route_resources\n", nil
	}
	plan := compileRoutes(reg)
	return plan.nft, plan.ipCommands()
}

type compiledRoutes struct {
	order               map[string]int
	dnsConditions       map[string]string
	dnsMembers          map[string]string
	expected            map[uint32]string
	missingDNS          map[string][]string
	nft                 string
	lanPaths            string
	beforeNFT, afterNFT [][]string
}

func (p compiledRoutes) ipCommands() [][]string {
	return append(append([][]string(nil), p.beforeNFT...), p.afterNFT...)
}

func routeAddressSet(tag string) string {
	if strings.HasPrefix(tag, "lan/") {
		return fmt.Sprintf("ml_%x", sha256.Sum256([]byte(tag)))
	}
	return "m_" + reID.ReplaceAllString(tag, "_")
}

func zapretCounterChain(match, incoming string) string {
	return fmt.Sprintf(`  chain zapret {
    type filter hook postrouting priority mangle; policy accept;
%[2]s    %[1]s counter comment "zapret.out"
    %[1]s tcp dport { 80, 443 } ct direction original ct original packets 1-9 counter queue num 200 bypass comment "zapret.queue.tcp"
    %[1]s udp dport 443 ct direction original ct original packets 1-9 counter queue num 200 bypass comment "zapret.queue.udp"
  }
`, match, incoming)
}

func compileRoutes(reg routeRegistry) compiledRoutes {
	rtMu.Lock()
	model := rt // Writers publish a replacement model under applyMu.
	clients := wgMod.Clients()
	rtMu.Unlock()
	return compileRouteModel(reg, model, clients)
}

func compileRouteModel(reg routeRegistry, model Routes, clients []WgClient) compiledRoutes {
	plan := compiledRoutes{missingDNS: map[string][]string{}, expected: map[uint32]string{}}
	plan.order = make(map[string]int)
	plan.dnsConditions = make(map[string]string)
	plan.dnsMembers = make(map[string]string)
	byOwner := map[string]routeResource{}
	pinFlows := cfgBool("net.pinFlows", false)
	for _, r := range reg.active {
		if m := mod(strings.TrimSuffix(r.Owner, ".raw")); m != nil && !moduleOperational(m) {
			continue
		}
		byOwner[r.Owner] = r
	}
	wg, wan, sub := activeWGInterface(), wanIface(), wgMod.subnet()
	zones, err := configuredIngress()
	if err != nil || len(zones) != 0 && validateIngressRoles(zones, egressProviders()) != nil {
		return compiledRoutes{nft: "error_invalid_ingress\n"}
	}
	localNetworks, err := parseLocalNetworks(cfg("net.localNetworks", ""))
	if err != nil {
		return compiledRoutes{nft: "error_invalid_local_networks\n"}
	}
	lanPolicies := orderedLANPolicies(model, zones)
	var lanGuard, lanAccess, lanGeo string
	if len(lanPolicies) != 0 {
		topology := currentLANTopology(zones)
		plan.lanPaths = lanPathSignature(model, topology)
		lanGuard, lanAccess, lanGeo = lanPolicyRules(lanPolicies, model, topology)
		localNetworks = lanLocalDestinations(localNetworks, topology, lanPolicies, zones)
	}
	if model.Global.strictGeo() {
		localNetworks = slices.DeleteFunc(localNetworks, func(network string) bool {
			return !privateIngressPrefix(netip.MustParsePrefix(network))
		})
	}
	// Use the same observation for classification, pinned-flow guards and
	// table installation, even if resolving a rule's domain takes time.
	type compiledEgress struct {
		resource routeResource
		config   *Exit
		up       bool
	}
	var exits []compiledEgress
	available := make(egressSnapshot)
	interfaces := make(map[string]string)
	for _, m := range egressProviders() {
		r, assigned := byOwner[m.ID()]
		if !assigned {
			continue
		}
		e := m.Exit()
		ex := compiledEgress{resource: r}
		if e != nil {
			config := *e
			ex.config = &config
			ex.up = m.Ready() && !model.Policy[r.Owner].Disabled
			if ex.up && r.Table != "" && config.Iface != "" {
				plan.expected[r.Mark] = config.Iface
			}
			if !config.TCPOnly || model.Global.strictGeo() {
				interfaces[r.Owner] = config.Iface
			}
			available[r.Owner] = egressStatus{name: m.Name(), up: ex.up}
		}
		exits = append(exits, ex)
	}
	controller := newAdaptiveController(available, interfaces, pinFlows && (hasAdaptivePolicy(model.Policy) || model.Global.usesMetrics()))
	controller.global = model.Global
	controller.geo = geoApproved(model.Global, controller.now)
	controller.act = pinFlows
	problem, problemExit, problemSample := controller.globalHTTPSReserve()
	udpController := controller
	dpiEnabled := dpiRoutingEnabled()
	autoApps := globalApplicationDiscovery(model.Global)
	hasApps := len(model.Applications) != 0 || autoApps
	var dpiOwners map[string]string
	if dpiEnabled {
		dpiOwners = make(map[string]string, len(clients))
		for _, c := range clients {
			if !c.Off {
				dpiOwners[c.IP] = c.Pub
			}
		}
	}
	if dpiEnabled || hasApps {
		udpController.available = maps.Clone(available)
		for _, exit := range exits {
			if exit.config != nil && exit.config.TCPOnly {
				id := exit.resource.Owner
				status := udpController.available[id]
				status.up = false
				udpController.available[id] = status
			}
		}
	}
	var evidence map[string]applicationObservation
	var appDecisions map[string][]applicationMatch
	var appDNS map[applicationDNSKey]applicationDNSProof
	var autoMatches []applicationMatch
	if hasApps {
		evidence = applicationEvidenceView()
		appDecisions = make(map[string][]applicationMatch)
		if routingDNS != nil && cfgBool("dns.enabled", true) {
			appDNS = routingDNS.applicationDNS(controller.now)
			if autoApps {
				autoMatches = automaticApplicationMatches(controller, udpController, byOwner, evidence, appDNS, liveApplicationSignals(controller.now))
			}
		}
	}
	appGeo := make(map[string]map[string]geoProof)
	var appNames, appCountries []string
	for name := range model.Applications {
		appNames = append(appNames, name)
	}
	slices.Sort(appNames)
	if applicationGeoEnabled(model.Applications) {
		ids := make([]string, 0, len(byOwner))
		for id := range byOwner {
			ids = append(ids, id)
		}
		for _, name := range appNames {
			policy := model.Applications[name]
			if _, ok := appGeo[policy.Country]; policy.Country != "" && !ok {
				appGeo[policy.Country] = geoApproved(&GlobalEgressPolicy{Country: policy.Country, Mode: "geo", Order: ids}, controller.now)
				appCountries = append(appCountries, policy.Country)
			}
		}
	}
	for _, entry := range lanPolicies {
		country := entry.Object.Country
		if _, ok := appGeo[country]; country != "" && !ok {
			ids := make([]string, 0, len(byOwner))
			for id := range byOwner {
				ids = append(ids, id)
			}
			appGeo[country] = geoApproved(&GlobalEgressPolicy{Country: country, Mode: "geo", Order: ids}, controller.now)
			appCountries = append(appCountries, country)
		}
	}
	var sets, lines []string
	type ruleMatch struct {
		addresses, ports []string
		pendingDNS       bool
		missing          []string
	}
	matches := make(map[string]ruleMatch)
	dpiConditions := make(map[string][]dpiRouteMatch)
	marks := make(map[string]int)
	mark := func(id string) int {
		if value, ok := marks[id]; ok {
			return value
		}
		eff, _, _ := controller.choose(id, model.Policy[id])
		value := int(byOwner[eff].Mark)
		marks[id] = value
		return value
	}
	emit := func(src string, r Rule, tag string) {
		if r.Disabled {
			return
		}
		key := safeRuleTag(tag)
		plan.order[key] = len(plan.order)
		exitMark := mark(r.Exit)
		markRule := func(value int) string {
			pin := ""
			if pinFlows {
				pin = fmt.Sprintf("ct mark set (ct mark & 0xff00ffff) | 0x%x ", value<<16)
			}
			return fmt.Sprintf("counter meta mark set 0x%x %sreturn comment %q", value, pin, safeRuleTag(tag))
		}
		mk := markRule(exitMark)
		emitApplicationMatch := func(d applicationMatch) {
			value := byOwner[d.exit].Mark
			if value == 0 {
				value = byOwner["block"].Mark
			}
			state := ""
			if pinFlows {
				state = " ct state new"
			}
			lines = append(lines, fmt.Sprintf("    %s%s ip saddr %s ip daddr %s %s dport %d meta time < %q %s",
				src, state, d.client, d.addr.Addr(), d.protocol, d.addr.Port(), d.until.Local().Format(time.DateTime), markRule(int(value))))
		}
		if r.Last {
			if r.Exit == globalEgressID {
				for _, d := range autoMatches {
					emitApplicationMatch(d)
				}
			}
			if r.Exit == globalEgressID && problem.IsValid() {
				lines = append(lines, fmt.Sprintf("    %s ct state new ip daddr %s tcp dport %d meta time < %q %s",
					src, problem.Addr(), problem.Port(), pathDiagnosticExpiry(problemSample), markRule(int(byOwner[problemExit].Mark))))
			}
			lines = append(lines, fmt.Sprintf("    %s %s", src, mk))
			return
		}
		if name, app := ruleApplication(r); app {
			target, err := model.Applications[name].target()
			if err != nil {
				return
			}
			if country := target.policy.Country; country != "" {
				exit := controller.chooseApplicationCountry(r.Exit, country, model.Policy[r.Exit], appGeo[country])
				mk = markRule(int(byOwner[exit].Mark))
			}
			appController := controller
			if target.policy.network() == "udp" {
				appController = udpController
				exit, _, _ := appController.choose(r.Exit, model.Policy[r.Exit])
				mk = markRule(int(byOwner[exit].Mark))
			}
			key := name + "/" + r.Exit
			decisions, found := appDecisions[key]
			if !found {
				decisions = applicationRouteMatches(appController, name, target, r.Exit, model.Policy[r.Exit], byOwner, dpiOwners, evidence, appDNS)
				appDecisions[key] = decisions
			}
			for _, d := range decisions {
				emitApplicationMatch(d)
			}
			if target.addr.IsValid() {
				lines = append(lines, fmt.Sprintf("    %s ip daddr %s %s dport %d %s", src, target.addr.Addr(), target.policy.network(), target.addr.Port(), mk))
			}
			return
		}
		if label, dpi, err := dpiRuleLabel(r); dpi {
			if err != nil || !dpiEnabled {
				return
			}
			conditions, exists := dpiConditions[label]
			if !exists {
				conditions = dpiMatches(label, dpiOwners, controller.now)
				dpiConditions[label] = conditions
			}
			for _, condition := range conditions {
				matchedMark := mk
				if condition.protocol == "udp" {
					eff, _, _ := udpController.choose(r.Exit, model.Policy[r.Exit])
					matchedMark = markRule(int(byOwner[eff].Mark))
				}
				lines = append(lines, fmt.Sprintf("    %s ct state new %s %s", src, condition.expression, matchedMark))
			}
			return
		}
		text := model.condition(r)
		id, service := serviceID(r)
		cacheKey := text
		if service {
			cacheKey = "service:" + id
		}
		match, found := matches[cacheKey]
		if !found {
			if service {
				match.addresses, match.ports, match.missing = model.Services[id].resolve()
				match.pendingDNS = len(match.addresses) == 0
			} else {
				match.addresses, match.ports, _ = resolveMatch(text, true, &match.missing)
				if len(match.addresses) == 0 {
					for _, token := range strings.FieldsFunc(text, func(c rune) bool { return c == ',' || unicode.IsSpace(c) }) {
						if reDomain.MatchString(strings.ToLower(strings.TrimSpace(token))) {
							match.pendingDNS = true
							break
						}
					}
				}
			}
			matches[cacheKey] = match
		}
		if len(match.missing) > 0 {
			plan.missingDNS[key] = match.missing
			plan.dnsConditions[key] = text
			if set, ok := strings.CutPrefix(src, "ip saddr @"); ok {
				plan.dnsMembers[key] = set
			}
		}
		if match.pendingDNS {
			lines = append(lines, "    # DNS-условие пока без адресов; правило пропущено")
			return
		}
		addrs, ports := match.addresses, match.ports
		dst := ""
		if len(addrs) > 0 {
			name := routeAddressSet(tag)
			sets = append(sets, fmt.Sprintf("  set %s { type ipv4_addr; flags interval; auto-merge; elements = { %s } }", name, strings.Join(addrs, ", ")))
			dst = " ip daddr @" + name
		}
		switch {
		case len(ports) > 0:
			for _, p := range ports {
				lines = append(lines, fmt.Sprintf("    %s%s %s %s", src, dst, p, mk))
			}
		case dst != "":
			lines = append(lines, fmt.Sprintf("    %s%s %s", src, dst, mk))
		default:
			lines = append(lines, "    # правило пропущено: адреса не определились")
		}
	}
	members := map[string][]string{}
	for _, c := range append(slices.Clone(clients), lanPolicyClients(model, zones)...) {
		if c.Off {
			continue
		}
		for _, r := range model.Overrides[c.IP] {
			if !r.Last {
				emit("ip saddr "+c.IP, r, "ov_"+c.IP+"_"+r.ID)
			}
		}
		p := lanProfile(model, zones, c.IP)
		members[p] = append(members[p], c.IP)
	}
	for _, p := range model.Profiles {
		if len(members[p.ID]) == 0 {
			continue
		}
		sets = append(sets, fmt.Sprintf("  set c_%s { type ipv4_addr; elements = { %s } }", reID.ReplaceAllString(p.ID, "_"), strings.Join(members[p.ID], ", ")))
		src := "ip saddr @c_" + reID.ReplaceAllString(p.ID, "_")
		for _, r := range p.Rules {
			if !r.Last {
				emit(src, r, p.ID+"_"+r.ID)
			}
		}
		// A peer fallback replaces only the profile fallback for this source.
		for _, ip := range members[p.ID] {
			for _, r := range model.Overrides[ip] {
				if r.Last {
					emit("ip saddr "+ip, r, "ov_"+ip+"_"+r.ID)
				}
			}
		}
		for _, r := range p.Rules {
			if r.Last {
				emit(src, r, p.ID+"_"+r.ID)
			}
		}
	}
	for _, ip := range members[globalEgressID] {
		src := "ip saddr " + ip
		for _, r := range model.Overrides[ip] {
			if r.Last {
				emit(src, r, "ov_"+ip+"_"+r.ID)
			}
		}
		emit(src, Rule{Exit: globalEgressID, Last: true}, "lan_global_fallback")
	}
	for _, network := range lanPolicies {
		if network.Object.Type != "network" || network.Object.Profile == "" {
			continue
		}
		for _, p := range model.Profiles {
			if p.ID == network.Object.Profile {
				for _, rule := range p.Rules {
					emit(network.match(), rule, "lan_"+network.ID+"_"+rule.ID)
				}
			}
		}
	}
	if model.Global != nil {
		for _, network := range lanPolicies {
			if network.Object.Type == "network" {
				emit(network.match(), Rule{Exit: globalEgressID, Last: true}, "lan_global_fallback")
			}
		}
	}
	if len(zones) != 0 && len(model.Profiles) != 0 {
		for _, r := range model.Profiles[0].Rules {
			emit("iifname "+ingressInterfaces(zones), r, "lan/"+model.Profiles[0].ID+"_"+r.ID)
		}
	}
	var b strings.Builder
	b.WriteString("# VpnGuard: создано автоматически, вручную не править\ntable inet vpnguard\ndelete table inet vpnguard\ntable inet vpnguard {\n")
	b.WriteString(strings.Join(sets, "\n"))
	lanPorts := lanEthernetInterfaces(zones)
	if discovery := lanDiscoveryRules(lanPorts); discovery != "" {
		b.WriteByte('\n')
		b.WriteString(discovery)
	}
	flowRestore := ""
	localBypass := ""
	if len(localNetworks) > 0 {
		localBypass = fmt.Sprintf("    ip daddr { %s } meta mark set 0x14 return comment \"local management bypass\"\n", strings.Join(localNetworks, ", "))
	}
	if pinFlows {
		// Зарезервированы только биты 16..23 ct mark; остальные биты сохраняются.
		// Восстанавливаем маршрут только на входе от WG, а не для обратных пакетов.
		var marks []string
		for _, r := range reg.reserved {
			if r.Mark <= 0xff {
				marks = append(marks, fmt.Sprintf("0x%08x", r.Mark<<16))
			}
		}
		flowRestore = "    ct mark & 0x00ff0000 { " + strings.Join(marks, ", ") + " } meta mark set (ct mark & 0x00ff0000) >> 16 return\n"
	}
	if wg == "" && len(zones) == 0 {
		// No admitted client interface.
	} else if len(zones) == 0 {
		fmt.Fprintf(&b, "\n  chain classify {\n    type filter hook prerouting priority mangle; policy accept;\n    iifname != \"%s\" return\n%s%s%s\n  }\n", wg, localBypass, flowRestore, strings.Join(lines, "\n"))
	} else {
		b.WriteString("\n  chain classify {\n    type filter hook prerouting priority mangle; policy accept;\n")
		if wg != "" {
			fmt.Fprintf(&b, "    iifname %q goto client_policy\n", wg)
		}
		for _, zone := range zones {
			if zone.Shared {
				fmt.Fprintf(&b, "    %s ct direction original meta mark set 0 goto client_policy\n", ingressSource(zone))
			} else {
				fmt.Fprintf(&b, "    iifname %q meta mark set 0\n", zone.Interface)
				fmt.Fprintf(&b, "    %s goto client_policy\n", ingressSource(zone))
			}
		}
		lanPreflight := ""
		if len(lanPolicies) != 0 {
			lanPreflight = "    jump lan_verify\n"
			if lanAccess != "" {
				lanPreflight += "    jump lan_access\n"
			}
		}
		fmt.Fprintf(&b, "  }\n  chain client_policy {\n%s%s%s%s\n  }\n", lanPreflight, localBypass, flowRestore, strings.Join(lines, "\n"))
		if len(lanPolicies) != 0 {
			fmt.Fprintf(&b, "  chain lan_verify {\n    iifname %s fib saddr type local counter drop\n    iifname %s fib saddr . iif oif missing counter drop\n%s  }\n", ingressInterfaces(zones), ingressInterfaces(zones), lanGuard)
			b.WriteString("  chain lan_services {\n    type filter hook input priority filter; policy accept;\n    ip protocol {tcp, udp} th dport 53 jump lan_verify\n  }\n")
		}
		if lanAccess != "" {
			fmt.Fprintf(&b, "  chain lan_access {\n%s  }\n", lanAccess)
		}
	}
	if len(localNetworks) > 0 {
		fmt.Fprintf(&b, "  chain management_output {\n    type route hook output priority mangle; policy accept;\n    meta mark & 0x40000000 != 0 return\n    ip daddr { %s } meta mark set 0x14 comment \"local management bypass\"\n  }\n", strings.Join(localNetworks, ", "))
	}
	b.WriteString("  chain forward {\n    type filter hook forward priority filter; policy accept;\n")
	if len(lanPorts) != 0 {
		fmt.Fprintf(&b, "    iifname { %s } jump lan_admission\n", strings.Join(lanPorts, ", "))
	}
	if wg != "" {
		fmt.Fprintf(&b, "    iifname %q meta nfproto ipv6 counter drop\n", wg)
		fmt.Fprintf(&b, "    oifname %q meta nfproto ipv6 counter drop\n", wg)
	}
	ingress := fmt.Sprintf("%q", wg)
	if len(zones) != 0 {
		ingress = strings.Replace(ingressInterfaces(zones), "{ ", "{ "+ingress+", ", 1)
	}
	if wg == "" {
		ingress = ingressInterfaces(zones)
	}
	hasIngress := wg != "" || len(zones) > 0
	for _, name := range appNames {
		if target, err := model.Applications[name].target(); err == nil && hasIngress && target.policy.Country != "" {
			fmt.Fprintf(&b, "    iifname %s ip daddr %s tcp dport %d jump app_geo_%s\n", ingress, target.addr.Addr(), target.addr.Port(), target.policy.Country)
		}
	}
	if z, ok := byOwner["zapret"]; ok && wg != "" && cfgBool("zapret.limitWgMSS", false) && pinFlows {
		for _, direction := range []struct{ iface, port string }{{"iifname", "dport"}, {"oifname", "sport"}} {
			fmt.Fprintf(&b, "    %s %q ct mark & 0x00ff0000 == 0x%x tcp %s 443 tcp flags & syn == syn tcp option maxseg size > 1200 counter tcp option maxseg size set 1200\n", direction.iface, wg, z.Mark<<16, direction.port)
		}
	}
	if len(localNetworks) > 0 {
		fmt.Fprintf(&b, "    meta mark 0x14 ip daddr { %s } return comment \"local management bypass\"\n", strings.Join(localNetworks, ", "))
	}
	fmt.Fprintf(&b, "    meta mark 0x%x counter drop\n", byOwner["block"].Mark)
	if hasIngress && model.Global.strictGeo() {
		fmt.Fprintf(&b, "    iifname %s ct direction original jump geo_gate\n", ingress)
	}
	if lanGeo != "" {
		b.WriteString("    ct direction original jump lan_geo\n")
	}
	// A missing private-table route can fall through to main before the next health check.
	for _, exit := range exits {
		r, e := exit.resource, exit.config
		if !hasIngress || r.Table == "" {
			continue
		}
		if e == nil || e.Iface == "" {
			fmt.Fprintf(&b, "    iifname %s meta mark 0x%x counter drop\n", ingress, r.Mark)
			continue
		}
		if e.TCPOnly {
			fmt.Fprintf(&b, "    iifname %s meta mark 0x%x meta l4proto != tcp counter drop\n", ingress, r.Mark)
		}
		if r.Table == "main" {
			// Inter-client and routed LAN destinations may legitimately use another local interface.
			fmt.Fprintf(&b, "    iifname %s ct direction original ip daddr != { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } meta mark 0x%x oifname != %q counter drop\n", ingress, r.Mark, e.Iface)
		} else {
			fmt.Fprintf(&b, "    iifname %s meta mark 0x%x oifname != %q counter drop\n", ingress, r.Mark, e.Iface)
		}
	}
	if pinFlows {
		// Старый поток при отказе выхода не должен провалиться в main и обойти запрет.
		for _, exit := range exits {
			if e := exit.config; e != nil && !e.Block && !exit.up {
				fmt.Fprintf(&b, "    meta mark 0x%x counter drop comment \"pinned exit unavailable\"\n", exit.resource.Mark)
			}
		}
		for _, r := range reg.reserved {
			if _, active := byOwner[r.Owner]; !active {
				fmt.Fprintf(&b, "    meta mark 0x%x counter drop comment \"pinned exit removed\"\n", r.Mark)
			}
		}
	}
	b.WriteString("  }\n")
	if lanGeo != "" {
		fmt.Fprintf(&b, "  chain lan_geo {\n%s  }\n", lanGeo)
	}
	if len(lanPorts) != 0 {
		b.WriteString(lanAdmissionChain(zones))
	}
	for _, country := range appCountries {
		fmt.Fprintf(&b, "  chain app_geo_%s {\n", country)
		b.WriteString(geoGateRules(appGeo[country], byOwner, available, interfaces))
		b.WriteString("    counter drop comment \"app geo unverified\"\n  }\n")
	}
	if model.Global.strictGeo() {
		b.WriteString("  chain geo_gate {\n")
		b.WriteString(geoGateRules(controller.geo, byOwner, available, interfaces))
		b.WriteString("    counter drop comment \"geo unverified\"\n  }\n")
	}
	if available["zapret"].up {
		mark := byOwner["zapret"].Mark
		q := fmt.Sprintf("meta mark 0x%x oifname \"%s\"", mark, wan)
		incoming := ""
		if pinFlows && hasIngress {
			incoming = fmt.Sprintf("    iifname %q oifname %s ct direction reply ct mark & 0x00ff0000 == 0x%x counter comment \"zapret.in\"\n", wan, ingress, mark<<16)
		}
		b.WriteString(zapretCounterChain(q, incoming))
	}
	if wg != "" && cfgBool("zapret.enabled", true) && cfgBool("dns.enabled", true) && cfgBool("dns.serveWG", false) && cfgBool("dns.zapretPublic", false) {
		fmt.Fprintf(&b, "  chain wg_public_dns {\n    type nat hook prerouting priority dstnat; policy accept;\n")
		fmt.Fprintf(&b, "    iifname %q ip saddr %s.0/24 meta mark 0x%x ip daddr { 8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1 } meta l4proto { tcp, udp } th dport 53 counter redirect to :53 comment \"wg.zapret.dns\"\n  }\n", wg, sub, byOwner["zapret"].Mark)
	}
	b.WriteString(ingressAccountingRules(zones, wg))
	b.WriteString("  chain nat {\n    type nat hook postrouting priority srcnat; policy accept;\n")
	if wg != "" {
		fmt.Fprintf(&b, "    ip saddr %s.0/24 oifname != %q masquerade\n", sub, wg)
	}
	for _, zone := range zones {
		if len(localNetworks) != 0 {
			fmt.Fprintf(&b, "    %s ip daddr { %s } return\n", ingressSource(zone), strings.Join(localNetworks, ", "))
		}
		fmt.Fprintf(&b, "    %s oifname != %q meta mark != 0 masquerade\n", ingressSource(zone), zone.Interface)
		if zone.Shared {
			fmt.Fprintf(&b, "    %s oifname %q ct direction original meta mark { 0x13, 0x14 } masquerade\n", ingressSource(zone), zone.Interface)
		}
	}
	b.WriteString("  }\n}\n")
	for _, exit := range exits {
		r, e := exit.resource, exit.config
		if e == nil || e.Iface == "" || e.Block {
			continue
		}
		mk, pref := fmt.Sprintf("0x%x", r.Mark), strconv.Itoa(r.Priority)
		add := []string{"rule", "add", "fwmark", mk, "lookup", r.Table, "priority", pref}
		del := []string{"rule", "del", "from", "all", "fwmark", mk, "lookup", r.Table, "priority", pref}
		if r.Table == "main" {
			plan.afterNFT = append(plan.afterNFT, del, add)
			continue
		}
		if !exit.up {
			continue
		}
		route := []string{"route", "replace", "default", "dev", e.Iface, "table", r.Table}
		if r.Mark >= 0x20 {
			// Publish a new packet mark only after the table and its selector exist.
			plan.beforeNFT = append(plan.beforeNFT, route, add)
		} else {
			plan.afterNFT = append(plan.afterNFT, del, add, route)
		}
	}
	// nfqws2 raw packets must bypass tunnel-wide default routing too.
	if cfgBool("zapret.enabled", true) {
		plan.afterNFT = append(plan.afterNFT, []string{"rule", "del", "from", "all", "fwmark", "0x40000000/0x40000000", "lookup", "main", "priority", "1201"}, []string{"rule", "add", "fwmark", "0x40000000/0x40000000", "lookup", "main", "priority", "1201"})
	}
	script := b.String()
	// The empty chain travels with the atomic table replacement and with rollback snapshots.
	encoded, _ := json.Marshal([]any{script, plan.beforeNFT, plan.afterNFT})
	owners := make(map[string]string, len(clients))
	for _, c := range clients {
		owners[c.Pub] = c.IP
	}
	marker := fmt.Sprintf("  chain vg_policy_%x { }\n  chain %s { }\n", sha256.Sum256(encoded), wgOwnerChain(owners))
	plan.nft = strings.Replace(script, "table inet vpnguard {\n", "table inet vpnguard {\n"+marker, 1)
	return plan
}

// Apply применяет маршруты, если они изменились. Ошибка nft оставляет прежние правила в силе.
func Apply(reason string) error {
	return applyRoutes(reason, true)
}

func applyRoutes(reason string, keepLast bool) error {
	applyMu.Lock()
	defer applyMu.Unlock()
	err := routeOperation(reason, false, keepLast, func() error { return applyLocked(reason) })
	if err == nil {
		err = markWGBootGuardReady()
	}
	if err == nil {
		err = markIngressGuardReady()
	}
	if errors.Is(err, errRoutePending) {
		routeApplyDeferred = true
	} else if err != nil && !routesStarting.Load() {
		Decide("ERROR", "Маршруты: %v", err)
	}
	return err
}
func applyLocked(reason string) error {
	if routesStarting.Load() {
		return errors.New("ожидается начальная проверка всех модулей; действующие маршруты сохранены")
	}
	if routingDNS != nil {
		rtMu.Lock()
		model := rt
		applications, autoApps := rt.Applications, globalApplicationDiscovery(rt.Global)
		rtMu.Unlock()
		routingDNS.watchServices(model)
		routingDNS.watchApplications(applications, autoApps)
	}
	reg, err := resolveRouteRegistry(false)
	if err != nil {
		return fmt.Errorf("реестр сетевых ресурсов: %w", err)
	}
	plan := compileRoutes(reg)
	script := plan.nft
	ipBytes, _ := json.Marshal(plan.ipCommands())
	checkKernel := liveKernel()
	var repairIP [][]string
	if checkKernel {
		rules, routes, err := readIPv4Routing()
		if err != nil {
			return err
		}
		repairIP, err = missingRouteCommands(plan, rules, routes)
		if err != nil {
			return err
		}
	}
	ipDrift := len(repairIP) > 0
	same := script == applied && string(ipBytes) == appliedIP && !ipDrift
	if same && checkKernel {
		digest, view, err := kernelDigest(script)
		same = err == nil && appliedKernelDigest == digest
		if same {
			observedRules.Store(view)
		}
	}
	if same {
		appliedDNS.Store(&plan.missingDNS)
		setAppliedLANPaths(plan.lanPaths)
		return nil
	}
	if out, code := S.Run(20*time.Second, script, "nft", "-c", "-f", "-"); code != 0 {
		return fmt.Errorf("проверка nft: %s", strings.TrimSpace(out))
	}
	change, err := ensureRouteJournal()
	if err != nil {
		return err
	}
	before := change.Before
	var flows *policyFlowRequest
	if checkKernel && before.nft != "" {
		flows, err = capturePlanFlows(plan, change.Model)
		if err != nil {
			return err
		}
		if flows != nil {
			flows.Expected = plan.expected
		}
	}
	if err := markRouteKernelChange(); err != nil {
		return err
	}
	// snapshotRoutes validated the full selector at each additional priority.
	// Keep an existing match installed while refreshing or changing another exit.
	installed := map[string]bool{}
	for _, rule := range before.rules {
		installed[rule[1]] = true
	}
	beforeCommands := plan.beforeNFT
	if checkKernel {
		beforeCommands = repairIP
	}
	for _, c := range beforeCommands {
		if !checkKernel && c[0] == "rule" && installed[c[len(c)-1]] {
			continue
		}
		if out, code := run("ip", c...); code != 0 {
			return fmt.Errorf("подготовка дополнительного VPN: ip %v: %s", c, out)
		}
	}
	previousEpoch := zapretEpoch.Swap(nil)
	resetAt := time.Now()
	out, code := S.Run(20*time.Second, flows.protect(script), "nft", "-f", "-")
	if code == 0 {
		zapretEpoch.Store(&zapretCounterEpoch{start: resetAt})
	} else {
		zapretEpoch.Store(previousEpoch)
	}
	if code != 0 {
		Decide("ERROR", "Маршруты: nft отклонил правила (%s) → оставлены прежние. %s", reason, strings.TrimSpace(out))
		return errors.New("nft: " + strings.TrimSpace(out))
	}
	if !checkKernel && string(ipBytes) != appliedIP {
		for _, c := range plan.afterNFT {
			if out, code := run("ip", c...); code != 0 && !(len(c) > 1 && c[0] == "rule" && c[1] == "del") {
				cause := fmt.Errorf("ip %v: %s", c, out)
				return cause
			}
		}
	}
	if checkKernel {
		if err := checkLivePlan(plan); err != nil {
			return err
		}
		if flows != nil {
			if _, _, err := kernelDigest(script); err != nil {
				return err
			}
		}
		report, err := flows.finish()
		if err != nil {
			return err
		}
		if err := flows.unprotect(); err != nil {
			return err
		}
		digest, view, err := kernelDigest(script)
		if err != nil {
			return err
		}
		observedRules.Store(view)
		appliedKernelDigest, lastFlowChange = digest, report
	}
	appliedDNS.Store(&plan.missingDNS)
	appliedIP = string(ipBytes)
	applied = script
	setAppliedLANPaths(plan.lanPaths)
	previousState = before
	applyInfo = time.Now().Format("15:04:05") + " · " + reason
	if flows != nil {
		applyInfo += fmt.Sprintf(" · сброшено %d · завершились %d · решение не определено для %d", lastFlowChange.Removed, lastFlowChange.Expired, lastFlowChange.Unknown)
	}
	Log("INFO", "маршруты применены: %s", applyInfo)
	return nil
}
func RollbackFrom(requester string) error {
	applyMu.Lock()
	defer applyMu.Unlock()
	return routeOperation("ручной откат", true, false, func() error {
		activeRouteChange.Requester = requester
		last, err := readRouteChange(routeLastFile)
		if err != nil {
			return errors.New("предыдущего набора правил нет")
		}
		owners := wgMod.peerAddresses()
		if last.PeerOwners == nil || !maps.Equal(last.PeerOwners, owners) || !snapshotMatchesPeers(last.Before, owners) {
			return errors.New("состав клиентов WG изменился или не записан в снимке; этот откат недоступен")
		}
		change, err := ensureRouteJournal()
		if err != nil {
			return err
		}
		if _, restoresWAN := last.Network["net.wan"]; restoresWAN {
			if err := saveRouteNetworkKey(change, "net.wan"); err != nil {
				return err
			}
		}
		if err := markRouteKernelChange(); err != nil {
			return err
		}
		if err := last.Before.restore(); err != nil {
			return err
		}
		if err := restoreRouteConfiguration(last); err != nil {
			return err
		}
		if !last.RoutesExisted {
			if err := saveJSON("routes.json", last.Model); err != nil {
				return err
			}
		}
		applied, appliedIP = "", ""
		applyInfo = time.Now().Format("15:04:05") + " · откат, проверяется связь"
		return nil
	})
}

// applySoon собирает частые события (несколько выходов упали разом) в одно применение.
func applySoon(reason string) {
	applySoonWithHistory(reason, true)
}

func applySoonWithHistory(reason string, keepLast bool) {
	routeBatch.Request(reason, keepLast, false)
}
func startRoutes() {
	workers.Go(func() {
		routeBatch.Run(workers.Context(), func(reason string, keep bool) { _ = applyRoutes(reason, keep) })
	})
	Subscribe(func(ev, data string) {
		if routesStarting.Load() {
			return
		}
		if ev == "exit.changed" || ev == "routes.changed" {
			if ev == "exit.changed" {
				if m := findEgress(data); m != nil && m.Exit() != nil {
					rtMu.Lock()
					policy := rt.Policy
					rtMu.Unlock()
					eff, _, why := resolveExit(data, policy)
					if why != "" {
						wasDown.Store(data, true)
						Decide("WARN", "Маршруты: %s", why)
					} else if _, was := wasDown.LoadAndDelete(data); was && eff == data {
						if policy[data].Adaptive {
							Decide("INFO", "Маршруты: %s снова доступен для автовыбора", m.Name())
						} else {
							Decide("INFO", "Маршруты: %s снова работает → трафик возвращён", m.Name())
						}
					}
				}
			}
			routeBatch.Request(ev+" "+data, true, ev == "exit.changed")
		}
	})
	tick := 0
	workers.Every(time.Minute, time.Minute, func() {
		tick++
		if routeDrift() {
			_ = applyRoutes("восстановление правил ядра", false)
		} else if tick%10 == 0 {
			_ = Apply("обновление адресов доменов")
		}
	})
}
func setRoutesFrom(n Routes, requester string) error {
	return setRoutesRevision(n, requester, "")
}

func setRoutesRevision(n Routes, requester, revision string) error {
	if err := validateRoutes(&n); err != nil {
		return err
	}
	if err := validateRouteEdits(n); err != nil {
		return err
	}
	applyMu.Lock()
	defer applyMu.Unlock()
	return routeOperation("изменение маршрутов в веб-интерфейсе", true, true, func() error {
		rtMu.Lock()
		current := routeRevision(rt)
		existingLAN := rt.LAN
		rtMu.Unlock()
		if revision != "" && current != revision {
			return errors.New("Маршруты изменились. Обновите страницу и повторите изменение")
		}
		if n.LAN == nil && len(existingLAN) != 0 {
			n.LAN = existingLAN
			if err := validateRoutes(&n); err != nil {
				return err
			}
		}
		for id, before := range existingLAN {
			after, exists := n.LAN[id]
			if !exists || after.Interface != before.Interface || after.Type != before.Type || after.Via != before.Via {
				return fmt.Errorf("%s: регистрацию нужно менять в «Клиенты и сети»", id)
			}
		}
		activeRouteChange.Requester = requester
		change, err := ensureRouteJournal()
		if err != nil {
			return err
		}
		if n.Clients == nil {
			n.Clients = map[string]string{}
		}
		if n.Overrides == nil {
			n.Overrides = map[string][]Rule{}
		}
		if n.Policy == nil {
			n.Policy = map[string]ExitPolicy{}
		}
		rtMu.Lock()
		rt = n
		rtMu.Unlock()
		if routeFingerprint(change.Model) != routeFingerprint(n) {
			if err := applyLocked("изменение в веб-интерфейсе"); err != nil {
				return err
			}
		}
		return saveJSON("routes.json", n)
	})
}

// Названия не влияют на путь пакетов; их изменение не должно трогать ядро.
func routeFingerprint(r Routes) string {
	b, _ := json.Marshal(r)
	var copy Routes
	json.Unmarshal(b, &copy)
	copy.Services = copy.activeServices()
	for id, s := range copy.Services {
		s.Name = ""
		copy.Services[id] = s
	}
	for i := range copy.Profiles {
		copy.Profiles[i].Name = ""
		for j := range copy.Profiles[i].Rules {
			copy.Profiles[i].Rules[j].Title = ""
		}
	}
	for id, object := range copy.LAN {
		object.Name = ""
		copy.LAN[id] = object
	}
	for ip, rules := range copy.Overrides {
		for i := range rules {
			rules[i].Title = ""
		}
		copy.Overrides[ip] = rules
	}
	b, _ = json.Marshal(copy)
	return string(b)
}

func wgOwnerChain(owners map[string]string) string {
	data, _ := json.Marshal(owners)
	return fmt.Sprintf("vg_peers_%x", sha256.Sum256(data))
}

func snapshotMatchesPeers(s *routeSnapshot, owners map[string]string) bool {
	// Older managed tables have no peer marker. They cannot establish
	// which client owned an IP when the saved kernel policy was compiled.
	return s.nft == "" || strings.Contains(s.nft, "chain "+wgOwnerChain(owners)+" ")
}
