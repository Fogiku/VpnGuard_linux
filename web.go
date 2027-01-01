// Встроенная панель и API. По умолчанию вход нужен и на loopback. Условия исключения проверяет panelAccess.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"vpnguard/internal/panelapi"
	"vpnguard/internal/support"
)

//go:embed web
var webFS embed.FS

type ruleView struct {
	Rule
	Tags  []string `json:"tags,omitempty"`
	Eff   string   `json:"eff"`
	State string   `json:"state"`
	Why   string   `json:"why"`
}

func viewRules(rs []Rule, policy map[string]ExitPolicy, controller adaptiveController, prefixes ...string) []ruleView {
	out := make([]ruleView, 0, len(rs))
	for _, r := range rs {
		e, s, w := controller.choose(r.Exit, policy[r.Exit])
		if r.Disabled {
			e, s, w = "", "disabled", "Правило отключено"
		}
		view := ruleView{Rule: r, Eff: e, State: s, Why: w}
		for _, prefix := range prefixes {
			view.Tags = append(view.Tags, safeRuleTag(prefix+"_"+r.ID))
		}
		out = append(out, view)
	}
	return out
}

// Forecast failures from one status snapshot without changing module health.
func forecastExit(id string, policy ExitPolicy, available egressSnapshot) map[string]string {
	choose := func(primaryDown, reserveDown bool) string {
		exit, _, _ := chooseExit(id, policy, func(key string) (egressStatus, bool) {
			status, ok := available[key]
			if (primaryDown && key == id) || (reserveDown && slices.Contains(policy.ReserveIDs(), key)) {
				status.up = false
			}
			return status, ok
		})
		return exit
	}
	return map[string]string{"current": choose(false, false), "primaryDown": choose(true, false), "bothDown": choose(true, true)}
}

type panelModules struct {
	mods, exits []map[string]any
	available   egressSnapshot
	interfaces  map[string]string
	level       int
	problems    []string
}

func collectPanelModules(page string, flowOffset int, flowClient string, window *trafficWindow) panelModules {
	var mods, exits []map[string]any
	available := make(egressSnapshot)
	interfaces := make(map[string]string)
	addExit := func(id, name, color string, st Status, exit Exit, descriptor EgressDescriptor) {
		available[id] = egressStatus{name: name, up: st.Up}
		if !exit.TCPOnly {
			interfaces[id] = exit.Iface
		}
		exits = append(exits, map[string]any{"id": id, "name": name, "color": color, "up": st.Up, "level": st.Level, "state": st.State,
			"why": st.Why, "policy": id != "direct" && id != "block", "tcpOnly": exit.TCPOnly, "capabilities": exit.Capabilities(), "provider": descriptor, "interface": exit.Iface})
	}
	level, problems := 0, []string{}
	for _, m := range Mods {
		if !moduleOperational(m) {
			continue
		}
		st := m.Status()
		if st.KV == nil {
			st.KV = [][2]string{}
		}
		if st.Level > 0 && m.ID() != "direct" && !isAux(m) {
			if st.Level > level {
				level = st.Level
			}
			problems = append(problems, m.Name()+": "+st.State)
		}
		var acts []Action
		var fields []Field
		var tables []Table
		visible := hasPage(m)
		if page == "setup" && (m.ID() == "inet" || m.ID() == "wg") {
			fields = m.Fields()
		}
		if m.ID() == "inet" && slices.Contains([]string{"settings", "local-networks", "add-egress", "wg-client", "olc", "external-tun", "awg", "adaptive", "problem-traffic"}, page) ||
			page == "settings" && m.ID() == "dns" {
			fields = m.Fields()
		}
		if page == "" || page == m.ID() || page == "diag" && !visible && m.ID() != "inet" && m.ID() != "remote" ||
			(page == "ai" || page == "strategies") && m.ID() == "zapret" || page == "remote-api" && m.ID() == "remote" {
			acts = m.Actions()
			fields = m.Fields()
			if m == wgMod {
				tables = wgMod.tablesAt(window)
			} else if m == flowsMod && page == "flows" {
				tables = flowsMod.pageTables(flowOffset, 64, flowClient)
			} else {
				tables = m.Tables()
			}
		}
		fields = slices.DeleteFunc(fields, func(f Field) bool {
			if !wgEnabled() && (f.Key == "dns.serveWG" || f.Key == "dns.zapretPublic" || f.Key == "zapret.limitWgMSS") {
				return true
			}
			if f.Key == "modules.olc" {
				return true
			}
			if f.Key == "vpn.probeUrl" {
				return !familyEnabled("awg") && !familyEnabled("olc") && !cfgBool("meduza.enabled", true) &&
					!slices.ContainsFunc(adapterFamilies, func(f adapterFamilySpec) bool { return familyEnabled(f.page) })
			}
			if f.Key == "vpn.extraAmneziaWG" && !familyEnabled("awg") {
				return true
			}
			for _, family := range adapterFamilies {
				if slices.Contains(family.fields, f.Key) {
					return !familyEnabled(family.page)
				}
			}
			return false
		})
		metrics := m.Metrics()
		if !Sim && (m.ID() == "meduza" || m.ID() == "wg") {
			for _, k := range []string{"rx", "tx"} {
				delete(metrics, k)
				if v, ok := window.Rates[m.ID()+"."+k]; ok {
					metrics[k] = v
				}
			}
		}
		exit := m.Exit()
		mods = append(mods, map[string]any{"id": m.ID(), "name": m.Name(), "color": m.Color(), "status": st, "fields": fields,
			"actions": acts, "tables": tables, "role": moduleRole(m, exit), "exit": exit != nil, "metrics": metrics, "page": visible, "fieldsTop": fieldsFirst(m), "aux": isAux(m)})
		if exit != nil {
			p := moduleProvider(m)
			st.Up = st.Up && moduleDesiredReady(m.ID())
			if tunnel, ok := m.(*tunnelExit); ok {
				st.Up = tunnel.eligible(st.Up)
			}
			addExit(m.ID(), m.Name(), m.Color(), st, *exit, egressDescriptor(p))
		}
	}
	for _, p := range registeredEgress {
		if exit := p.Exit(); exit != nil {
			st := Status{Up: p.Ready(), Level: 1, State: "Недоступен"}
			if st.Up {
				st.Level, st.State = 0, "Доступен"
			}
			addExit(p.ID(), p.Name(), "#68a8d6", st, *exit, egressDescriptor(p))
		}
	}
	return panelModules{mods: mods, exits: exits, available: available, interfaces: interfaces, level: level, problems: problems}
}

// Route and client views share one model, clock and resource observation.
type panelRouting struct {
	model       Routes
	peers       []WgClient
	controller  adaptiveController
	resources   []routeResource
	resourceErr error
}

func collectPanelRouting(page string, panel panelModules) panelRouting {
	available, interfaces, exits := panel.available, panel.interfaces, panel.exits
	pinFlows := cfgBool("net.pinFlows", false)
	var samples, previousSamples []qualityResult
	if (page == "routes" || page == "global" || page == "adaptive" || pinFlows) && cfgBool("net.qualityEnabled", true) {
		samples, previousSamples = recentEgressSamples()
	}
	target, now := cfg("net.qualityIP", "1.1.1.1"), time.Now()
	resources, resourceErr := currentRouteResources()
	assigned := make(map[string]bool, len(resources))
	if resourceErr == nil {
		for _, resource := range resources {
			assigned[resource.Owner] = true
		}
		for id := range interfaces {
			if !assigned[id] {
				delete(interfaces, id)
			}
		}
	} else {
		samples, previousSamples = nil, nil
	}
	rtMu.Lock()
	model := rt
	peers := wgMod.Clients()
	rtMu.Unlock()
	for id, status := range available {
		if model.Policy[id].Disabled {
			status.up = false
			available[id] = status
		}
	}
	if model.Global.StrictGeo() {
		for _, exit := range exits {
			id := exit["id"].(string)
			if assigned[id] {
				interfaces[id] = exit["interface"].(string)
			}
		}
	}
	controller := adaptiveController{global: model.Global, geo: geoApproved(model.Global, now), available: available, interfaces: interfaces, samples: samples, previous: previousSamples, target: target, now: now, act: pinFlows}
	for _, exit := range exits {
		id := exit["id"].(string)
		policy := model.Policy[id]
		if resourceErr == nil {
			exit["assigned"] = assigned[id]
		}
		if exit["policy"].(bool) {
			forecast := forecastExit(id, policy, available)
			forecast["current"], _, _ = controller.choose(id, policy)
			exit["failover"] = forecast
			if policy.Disabled {
				exit["up"], exit["state"] = false, "Отключён в маршрутизации"
			}
			if recommendation := controller.ranking(id, policy).best(); recommendation != nil {
				exit["recommendation"] = recommendation
			}
		}
		if p := findEgress(id); p != nil {
			standby := egressStandbyState(p, available[id].up)
			if policy.Disabled {
				standby = egressStandby{State: "disabled"}
			}
			exit["standby"] = standby
		}
		exit["reserve"] = policy.Reserve
		exit["reserves"], exit["adaptive"], exit["disabled"] = policy.ReserveIDs(), policy.Adaptive, policy.Disabled
		if policy.IfDown == "" {
			policy.IfDown = "block"
		}
		exit["ifDown"] = policy.IfDown
	}
	return panelRouting{model, peers, controller, resources, resourceErr}
}
func (r panelRouting) clients(page string, window *trafficWindow, zones []IngressZone) ([]map[string]any, map[string]ingressClientTraffic, map[string]lanObservation) {
	model, peers, controller, now := r.model, r.peers, r.controller, r.controller.now
	clients := make([]map[string]any, 0)
	for _, c := range peers {
		var tx, rx any = c.Tx, c.Rx
		if !Sim {
			tx = window.value("client." + c.IP)
			rx = window.value("upload." + c.IP)
		}
		profile, source := clientProfile(model, nil, c.IP)
		clients = append(clients, map[string]any{"ip": c.IP, "name": c.Name, "on": c.On, "off": c.Off, "tx": tx, "rx": rx, "seen": c.Seen,
			"profile": profile, "profileSource": source, "overrides": viewRules(model.Overrides[c.IP], model.Policy, controller, "ov_"+c.IP)})
	}
	traffic := currentIngressTraffic(now)
	var observed map[string]lanObservation
	if len(zones) > 0 || page == "clients" {
		observed = lanPresence(zones, traffic, now.Unix())
	}
	local := lanPolicyClients(model, zones)
	known := make(map[string]bool, len(local))
	for _, c := range local {
		known[c.IP] = true
	}
	if page == "home" || page == "clients" || page == "routes" || page == "" {
		add := func(ip string) {
			if !known[ip] && ingressZoneFor(zones, ip) != "" {
				local = append(local, WgClient{IP: ip})
				known[ip] = true
			}
		}
		for _, zone := range zones {
			for _, raw := range zone.Sources {
				if p := lanPrefix(raw); p.Bits() == 32 {
					add(p.Addr().String())
				}
			}
		}
		for ip := range traffic {
			add(ip)
		}
		for _, row := range observed {
			if recentLANActivity(row.Last, now.Unix()) && row.Interface == ingressZoneFor(zones, row.IP) {
				add(row.IP)
			}
		}
	}
	slices.SortFunc(local, func(a, b WgClient) int { return strings.Compare(a.IP, b.IP) })
	for _, c := range local {
		sample := traffic[c.IP]
		iface := ingressZoneFor(zones, c.IP)
		obs := observed[iface+"/"+c.IP]
		profile, source := clientProfile(model, zones, c.IP)
		clients = append(clients, map[string]any{"ip": c.IP, "name": lanClientName(model, c.IP), "ingress": iface, "last": obs.Last, "activity": obs.activity,
			"tx": sample.DownloadBPS, "rx": sample.UploadBPS, "on": recentLANActivity(obs.Last, now.Unix()), "observed": obs.Last > 0 || sample.Download != nil || sample.Upload != nil,
			"downloadTotal": sample.Download, "uploadTotal": sample.Upload, "profile": profile, "profileSource": source,
			"overrides": viewRules(model.Overrides[c.IP], model.Policy, controller, "ov_"+c.IP)})
	}

	return clients, traffic, observed
}

func buildPageState(page string, flowOffset int, flowClient string) map[string]any {
	window := currentTraffic()
	panel := collectPanelModules(page, flowOffset, flowClient, window)
	routing := collectPanelRouting(page, panel)
	model, peers, controller := routing.model, routing.peers, routing.controller
	resources, resourceErr := routing.resources, routing.resourceErr
	now, pinFlows, exits := controller.now, controller.act, panel.exits
	info := routeApplyView.Load()
	zones, _ := configuredIngress()
	var prefixes map[string][]string
	if page == "routes" || page == "" {
		prefixes = profileRulePrefixes(model, zones)
	}
	var profs []map[string]any
	for _, p := range model.Profiles {
		profs = append(profs, map[string]any{"id": p.ID, "name": p.Name, "rules": viewRules(p.Rules, model.Policy, controller, prefixes[p.ID]...)})
	}
	clients, traffic, observed := routing.clients(page, window, zones)
	globalExit, globalState, globalReason := controller.chooseGlobal()
	problem, reserve, evidence := controller.globalHTTPSReserve()

	var pres []map[string]string
	for _, k := range []string{"yt", "bank", "tg", "games"} {
		pres = append(pres, map[string]string{"id": k, "title": presets[k][0], "match": matchText(Rule{Preset: k})})
	}
	title := []string{"Всё работает", "Есть предупреждения", "Сбой"}[panel.level]
	out := map[string]any{"version": Version, "buildID": BuildID, "sim": Sim, "routingReady": !routesStarting.Load(), "time": time.Now().Format("15:04:05"), "modules": panel.mods,
		"hero":          map[string]any{"level": panel.level, "title": title, "text": strings.Join(panel.problems, " · ")},
		"webSSHEnabled": webSSHEnabled(),
		"routes":        map[string]any{"profiles": profs, "clients": clients, "exits": exits, "egressSchemaVersion": 2, "pinFlows": pinFlows, "presets": pres, "applyInfo": info.Text, "applyStats": routeStatistics(), "flowChanges": info.Flows, "unresolvedDNS": appliedDNS.Load(), "kernelPolicy": observedRules.Load(), "canRollback": info.CanRollback, "undoReason": info.UndoReason, "pending": pendingRouteView(), "events": routeHistory()},
		"decisions":     snapshotLog(&decRing)}
	if page == "clients" || page == "add-ingress" {
		out["routes"].(map[string]any)["revision"] = routeRevision(model)
	}
	if page == "clients" {
		out["lanClients"] = viewLAN(model, zones, now, traffic, observed)
	}
	if slices.Contains([]string{"", "routes", "route-services", "global", "adaptive", "problem-traffic", "egress", "wg-client", "olc", "external-tun", "awg"}, page) {
		routePage := out["routes"].(map[string]any)
		routePage["configuration"], routePage["revision"] = model, routeRevision(model)
		if page == "routes" || page == "route-services" {
			if page == "routes" && len(model.Services) > 1 {
				routePage["sharedIPs"] = snapshotServices(model, zones, peers).overlaps()
			}
			catalog := currentCatalog()
			routePage["serviceTemplates"] = catalog.templates
			if page == "route-services" {
				routePage["dpiServices"] = dpiServiceNames
				routePage["dpiRouting"] = dpiRoutingEnabled()
				routePage["behaviorReady"] = behaviorReady()
			}
			routePage["catalogVersion"] = catalog.version
			routePage["serviceDNS"] = routingDNS != nil && cfgBool("dns.enabled", true)
		}
		routePage["globalDecision"] = map[string]any{"exit": globalExit, "state": globalState, "reason": globalReason}
		if problem.IsValid() {
			routePage["problemTraffic"] = map[string]any{"target": problem.String(), "reserve": reserve, "cause": evidence.Cause, "observedAt": evidence.ObservedAt}
		}
	}
	addPanelDetails(out, page, zones, now)
	// The updater needs all active assignments, including the fixed prefix.
	// Keep the legacy health field complete for older rollback helpers.
	if page == "health" {
		if resourceErr == nil {
			out["routeRegistry"] = map[string]any{"version": 1, "resources": resources}
		}
	} else {
		resources = slices.DeleteFunc(slices.Clone(resources), func(r routeResource) bool {
			m := mod(strings.TrimSuffix(r.Owner, ".raw"))
			return m != nil && !moduleOperational(m)
		})
	}
	out["routeResources"] = resources
	if !Sim {
		out["trafficWindow"] = window
	}
	out["zapretRecovery"] = latestReserveRecovery()
	out["dpiHistory"] = flowsMod.diagnosticDPI()
	out["flowLifecycle"] = flowsMod.lifecycle()
	out["networkTelemetry"] = networkTelemetryView()
	out["panelFeatures"] = panelFeatures()
	out["diagnosticProviderConfigured"] = configuredDiagnosticProvider() != ""
	out["dnsService"] = dnsMod.clientStatus()
	if resourceErr != nil {
		out["routeResourceError"] = resourceErr.Error()
	}
	if sim, ok := S.(*simSys); ok {
		f := sim.Faults()
		var fl []map[string]any
		for _, x := range simFaults {
			fl = append(fl, map[string]any{"id": x[0], "title": x[1], "on": f[x[0]]})
		}
		out["faults"] = fl
	}
	return out
}
func addPanelDetails(out map[string]any, page string, zones []IngressZone, now time.Time) {
	if slices.Contains([]string{"gateway", "local-networks", "ingress", "lan", "wg", "awg-server", "mon", "add-ingress"}, page) {
		view := map[string]any{"ingress": ingressDefinitions(zones)}
		if page == "gateway" {
			inventory, err := gatewayInventory(zones)
			view["interfaces"] = inventory
			if err != nil {
				view["inventoryError"] = err.Error()
			}
		}
		if page == "add-ingress" {
			choices, err := enrollmentInterfaces(zones)
			view["ingressChoices"] = choices
			if err != nil {
				view["inventoryError"] = err.Error()
			}
		}
		out["gateway"] = view
	}
	if page == "problem-traffic" {
		out["pathDiagnostics"] = recentPathDiagnostics(now.Unix())
		out["applicationEvidence"] = applicationEvidenceView()
		out["applicationRecovery"] = recoveryApplicationSearchView()
		out["applicationProfiles"] = scopedZapretProfilesView()
		out["applicationSummary"] = summarizeApplications(now)
	}
	if page == "modules" {
		out["lifecycle"] = lifecycleOverview()
	}
	if page == "setup" || page == "home" {
		receipt, installed := readBootstrapReceipt()
		complete := cfgBool("setup.completed", false)
		out["setupPending"] = installed && !complete
		if page == "setup" {
			host, _ := os.Hostname()
			out["setup"] = map[string]any{"complete": complete, "installation": receipt, "hostname": host,
				"wan": wanIface(), "wgInterface": activeWGInterface(), "components": setupComponents(receipt)}
		}
	}
	if page == "experience" {
		out["experience"] = unifiedRecoveryExperience()
	}
	if page == "recovery" || page == "adaptive" {
		out["recovery"] = map[string]any{"attempts": egressRecoveryAttempts.Load(), "selfHeal": cfgBool("net.selfHealEgress", false),
			"prewarm": cfgBool("net.autoPrewarmEgress", false), "governor": currentResourceBudget()}
	}
	if page == "strategies" || page == "adaptive" {
		out["optimizer"] = optimizerView()
	}
	if page == "adaptive" {
		out["recoveryProviders"] = recoveryProvidersView()
	}
	if page == "remote-api" {
		var paths []string
		for _, path := range remotePaths {
			if strings.HasPrefix(path, "/v1/diagnostics/") {
				paths = append(paths, path)
			}
		}
		directMode, checkURL := "", ""
		sshUpgrade := false
		if s := activeSupport.Load(); s != nil {
			directMode, checkURL = s.DirectMode(), s.CheckURL()
			sshUpgrade = s.SSHUpgradeEnabled()
		}
		var probeInterfaces []support.ProbeInterface
		var externalIPv4 string
		if !Sim && webTailMode() && !supportRunning() && !remoteOn() {
			probeInterfaces = support.ProbeInterfaces()
			externalIPv4 = support.ExternalIPv4Hint(cfg("wg.endpoint", ""))
		}
		out["coreTrial"] = trialSnapshot()
		out["externalAPI"] = map[string]any{"externalIPv4": externalIPv4, "probeInterfaces": probeInterfaces, "checkURL": checkURL, "directMode": directMode, "sshUpgrade": sshUpgrade, "tailWeb": webTailMode(), "tailBlocked": !webTailMode() && !filepath.IsAbs(supportMode()), "tailscale": tailscaleEnabled(), "enabled": remoteOn(), "paths": paths, "protected": supportMode() != "", "running": supportRunning()}
	}
	if page == "" {
		out["releases"] = releases
		out["development"] = development
	}
	if page == "" || page == "updates" {
		out["updates"] = updateHistory()
	}
	if olcVisible(inboundOlc) {
		out["olcInstall"] = olcInstallStatus()
	}

}
func webToken() string {
	if token := cfg("web.token", ""); token != "" {
		return token
	}
	// The guarded updater may be promoting an old install that never
	// generated a token. Permit only this server-generated credential under
	// the config lease, even during the pending release's health check.
	unlock, err := lockGatewayFile("config.lock")
	if err != nil {
		return ""
	}
	defer unlock()
	var token string
	err = gatewayConfig.update(func(next map[string]string) error {
		if token = next["web.token"]; token != "" {
			return nil
		}
		b := make([]byte, 18)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		token = hex.EncodeToString(b)
		next["web.token"] = token
		return saveJSON("config.json", next)
	})
	if err != nil {
		return ""
	}
	return token
}
func sessionCookie(token, expires string) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("vpnguard-session/" + expires))
	return expires + "." + hex.EncodeToString(mac.Sum(nil))
}

// panelAccess returns the denial status and retry delay, or zero when allowed.
func (g *authThrottle) panelAccess(r *http.Request) (int, int) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() && r.TLS == nil &&
		supportMode() == "" && os.Getenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH") == "1" && os.Getenv("VPNGUARD_LOCAL_AUTH") != "required" &&
		r.Header.Get("Forwarded") == "" && r.Header.Get("X-Forwarded-For") == "" {
		return 0, 0
	}
	token := webToken()
	if token == "" {
		return http.StatusUnauthorized, 0
	}
	if panelSessionValid(r, token) {
		return 0, 0
	}
	credential := r.Header.Get("X-VG-Token")
	if credential == "" {
		return http.StatusUnauthorized, 0
	}
	attempt, retry := g.begin(r.RemoteAddr, time.Now())
	if retry != 0 {
		return http.StatusTooManyRequests, retry
	}
	if subtle.ConstantTimeCompare([]byte(credential), []byte(token)) != 1 {
		return http.StatusUnauthorized, 0
	}
	g.succeeded(attempt)
	return 0, 0
}

func panelSessionValid(r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	if c, err := r.Cookie("vg"); err == nil {
		expires, _, ok := strings.Cut(c.Value, ".")
		unix, err := strconv.ParseInt(expires, 10, 64)
		if ok && err == nil && time.Now().Unix() < unix && hmac.Equal([]byte(c.Value), []byte(sessionCookie(token, expires))) {
			return true
		}
	}
	return false
}

func webHandler(addr string) http.Handler {
	listenAddr = addr
	mux := http.NewServeMux()
	var panelAuth, remoteAuth authThrottle
	var pairs pairManager
	mux.HandleFunc("/core-join", pairs.join)
	mux.HandleFunc("GET /api/ssh/terminal", serveWebSSH)
	mux.Handle("/api/support/owner", newOwnerPortal())
	mux.HandleFunc("/api/backup/verify", protectedCopy(&panelAuth, "/", true))
	mux.HandleFunc("/api/backup/export", exportConfigCopy(&panelAuth, "/"))
	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(sub))
	index, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		panic(err)
	} // index.html is embedded at build time.
	page := strings.ReplaceAll(string(index), "{{VERSION}}", Version)
	// удалённая диагностика: запросы с заголовком X-Token (корень — список отчётов), веб-интерфейс — без него
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.Header.Get("X-Token") != "" {
			remoteAuth.serveRemote(w, r)
			return
		}
		if r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			http.ServeContent(w, r, "index.html", time.Time{}, strings.NewReader(page))
			return
		}
		// Static imports have stable paths across releases.
		if strings.HasSuffix(r.URL.Path, ".js") {
			w.Header().Set("Cache-Control", "no-cache")
		}
		files.ServeHTTP(w, r)
	})
	for _, p := range remotePaths[1:] {
		mux.HandleFunc(p, remoteAuth.serveRemote)
	}
	js := panelapi.JSON
	authError := func(w http.ResponseWriter, r *http.Request, code, retry int, message string) {
		closeOnAuthRejection(w, r)
		if retry != 0 {
			authLimitHeaders(w, retry)
			message = authLimitMessage
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	// api: get — чтение, post — изменение (нужен заголовок X-VG, защита от запросов с чужих сайтов)
	apiContext := func(path string, post bool, h func(context.Context, map[string]json.RawMessage) (any, error)) {
		mux.HandleFunc("/api/"+path, func(w http.ResponseWriter, r *http.Request) {
			if code, retry := panelAuth.panelAccess(r); code != 0 {
				authError(w, r, code, retry, "нужен пароль")
				return
			}
			if path == "support/core-trial" || path == "support/direct" || path == "support/export" || path == "tailscale" || path == "flows/reset" || path == "diag/core-report" || path == "diag/core-labels" || path == "diag/core-pair" || path == "backup/check" {
				token := webToken()
				if !panelSessionValid(r, token) && (token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-VG-Token")), []byte(token)) != 1) {
					authError(w, r, http.StatusUnauthorized, 0, "нужен вход в панель")
					return
				}
			}
			panelapi.Serve(w, r, path, post, h)
		})
	}
	api := func(path string, post bool, h func(map[string]json.RawMessage) (any, error)) {
		apiContext(path, post, func(_ context.Context, body map[string]json.RawMessage) (any, error) {
			return h(body)
		})
	}
	str := func(b map[string]json.RawMessage, k string) string {
		var s string
		_ = json.Unmarshal(b[k], &s)
		return s
	}
	routeProtocol := func(body map[string]json.RawMessage) error {
		if str(body, "_routeProtocol") != "1" {
			return fmt.Errorf("обновите страницу перед изменением маршрутов: требуется автоматическая проверка связи после применения")
		}
		return nil
	}
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			authError(w, r, http.StatusUnauthorized, 0, "неверный пароль")
			return
		}
		attempt, retry := panelAuth.begin(r.RemoteAddr, time.Now())
		if retry != 0 {
			authError(w, r, http.StatusTooManyRequests, retry, authLimitMessage)
			return
		}
		const maxLoginBody = 64 << 10
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxLoginBody)
		}
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
		credential := r.FormValue("token")
		_ = controller.SetReadDeadline(time.Time{})
		token := webToken()
		if token != "" && subtle.ConstantTimeCompare([]byte(credential), []byte(token)) == 1 {
			panelAuth.succeeded(attempt)
			http.SetCookie(w, &http.Cookie{Name: "vg", Value: sessionCookie(token, strconv.FormatInt(time.Now().Add(30*24*time.Hour).Unix(), 10)), Path: "/", Secure: r.TLS != nil, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 86400 * 30})
			js(w, map[string]any{"ok": true})
			return
		}
		authError(w, r, http.StatusUnauthorized, 0, "неверный пароль")
	})
	registerOverviewAPI(api, apiContext, str, &pairs)
	registerRecoveryAPI(api, apiContext, str, routeProtocol)
	registerDiagnosticsAPI(api, apiContext, str, routeProtocol)
	apiContext("diag/core-pair", true, pairs.admin)
	registerExperimentsAPI(api, str)
	registerModuleAPI(api, str, routeProtocol)
	registerTailAPI(api, str)
	registerDirectAPI(api, str)
	apiContext("support/export", true, func(ctx context.Context, _ map[string]json.RawMessage) (any, error) {
		if !webTailMode() && !filepath.IsAbs(supportMode()) {
			return nil, errors.New("диагностика запрещена в параметрах службы")
		}
		if !allow("support.export", 6, time.Minute) {
			return nil, errors.New("повторите выгрузку отчёта через минуту")
		}
		report, err := supportReport(ctx)
		if err != nil || len(report) > 1<<20 {
			return nil, errors.New("не удалось подготовить отчёт")
		}
		return json.RawMessage(report), nil
	})
	registerNetworkAPI(api, str, routeProtocol)
	api("sim", true, func(b map[string]json.RawMessage) (any, error) {
		sim, ok := S.(*simSys)
		if !ok {
			return nil, errNoSim
		}
		var on bool
		if err := json.Unmarshal(b["on"], &on); err != nil {
			return nil, errors.New("укажите состояние имитации")
		}
		sim.SetFault(str(b, "id"), on)
		for _, m := range Mods {
			if !moduleOperational(m) {
				continue
			}
			requestRefresh(m)
		}
		return "Имитация: состояние изменено", nil
	})
	return mux
}

type contextRegistrar func(string, bool, func(context.Context, map[string]json.RawMessage) (any, error))

func registerOverviewAPI(api apiRegistrar, apiContext contextRegistrar, str apiText, pairs *pairManager) {
	api("repository/check", false, func(map[string]json.RawMessage) (any, error) {
		r, err := fetchRelease()
		if err != nil {
			return nil, err
		}
		return map[string]any{"version": r.Version, "available": newerRelease(r.Version, Version), "changes": r.Changes}, nil
	})
	api("repository/install", true, func(b map[string]json.RawMessage) (any, error) {
		return "Обновление запущено", startRepositoryUpdate(str(b, "version"), str(b, "_remoteIP"))
	})
	api("repository/confirm", true, func(b map[string]json.RawMessage) (any, error) {
		return "Обновление подтверждено", confirmRepositoryUpdate(str(b, "job"), str(b, "_remoteIP"))
	})
	api("meduzalocations", false, func(map[string]json.RawMessage) (any, error) {
		m, ok := mod("meduza").(*meduza)
		if !ok || !moduleOperational(m) {
			return nil, errNoModule
		}
		return m.locationAction()
	})
	api("ai-journal", false, func(_ map[string]json.RawMessage) (any, error) {
		return map[string]any{"entries": aiEntries(), "activity": zapretActivity(), "setup": aiSetupTable()}, nil
	})
	api("zapret-progress", false, func(_ map[string]json.RawMessage) (any, error) {
		return mod("zapret").(*zapret2).progressSnapshot(), nil
	})
	api("release-notes", false, func(map[string]json.RawMessage) (any, error) {
		return map[string]any{"version": Version, "releases": releases, "development": development}, nil
	})
	apiContext("state", false, func(ctx context.Context, body map[string]json.RawMessage) (any, error) {
		offset, _ := strconv.Atoi(str(body, "_offset"))
		state := buildPageState(str(body, "_page"), offset, str(body, "_flowClient"))
		state["clientIP"] = str(body, "_remoteIP")
		if api, ok := state["externalAPI"].(map[string]any); ok {
			if _, err := os.Stat(filepath.Join(DataDir, ownerDeviceFile)); err == nil {
				api["ownerRemembered"] = true
			}
			if addr, ok := ctx.Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && addr.IP.To4() != nil && addr.IP.IsPrivate() {
				api["panelIPv4"] = addr.IP.String()
			}
		}
		if _, role, _ := pairs.invitation(str(body, "_directIP"), time.Now()); role != "" {
			state["pairInvitation"] = role
		}
		if page := str(body, "_page"); page == "gateway" || page == "recovery" {
			state["netplan"] = map[string]any{"enabled": netplanChangesEnabled(), "change": netplanState(str(body, "_remoteIP"))}
		}
		if !Sim {
			if receipt, err := readInstallReceipt(); err == nil {
				if str(body, "_page") == "updates" {
					receipt.checkDownload(S.Run)
				}
				state["repositoryInstall"] = map[string]any{"status": receipt.Status, "version": receipt.Version, "job": receipt.Job, "message": receipt.Message, "canConfirm": receipt.Job != "" && receipt.Version == Version && receipt.Status == "installed" && receipt.Requester == state["clientIP"]}
			} else if !os.IsNotExist(err) {
				state["repositoryInstall"] = map[string]any{"status": "journal_error", "message": err.Error()}
			}
		}
		return state, nil
	})
	api("resource-processes", false, func(map[string]json.RawMessage) (any, error) { return processResources() })
	api("resources", false, func(map[string]json.RawMessage) (any, error) { return gatewayResources(), nil })
	api("egress/capabilities", false, func(map[string]json.RawMessage) (any, error) { return readEgressRegistry() })
	api("egress/experience", false, func(map[string]json.RawMessage) (any, error) {
		return map[string]any{"schemaVersion": 1, "providers": egressExperienceView()}, nil
	})
	api("dependencies", false, func(map[string]json.RawMessage) (any, error) { return readDependencyReport() })
	api("setup/complete", true, func(map[string]json.RawMessage) (any, error) {
		return "Первичная настройка отмечена как завершённая", setCfg("setup.completed", "true")
	})
	api("dependencies/overview", false, func(map[string]json.RawMessage) (any, error) {
		inventory, err := readDependencyReport()
		if err != nil {
			return nil, err
		}
		report := map[string]any{"components": inventory.Components, "simulation": inventory.Simulation}
		if integrity, err := checkDependencyIntegrity(inventory); err != nil {
			report["integrityError"] = err.Error()
		} else {
			report["integrity"] = integrity
		}
		return report, nil
	})
	api("dependencies/integrity", false, func(map[string]json.RawMessage) (any, error) { return readDependencyIntegrity() })
	api("dependencies/integrity-policy", true, func(body map[string]json.RawMessage) (any, error) {
		var values map[string]dependencyBaseline
		if err := json.Unmarshal(body["components"], &values); err != nil || values == nil {
			return nil, fmt.Errorf("ожидается карта эталонных версий и SHA-256 компонентов")
		}
		if err := validateDependencyBaseline(values); err != nil {
			return nil, err
		}
		data, err := json.Marshal(values)
		if err != nil {
			return nil, err
		}
		return "Эталонные версии и SHA-256 сохранены", setCfg(dependencyIntegrityKey, string(data))
	})
}

func registerRecoveryAPI(api apiRegistrar, apiContext contextRegistrar, str apiText, routeProtocol apiProtocol) {
	api("log", false, func(map[string]json.RawMessage) (any, error) { return snapshotAgentLog(), nil })
	api("recovery/catalog", false, func(map[string]json.RawMessage) (any, error) {
		return map[string]any{"schemaVersion": 1, "providers": recoveryProvidersView(), "experience": recoveryExperienceView()}, nil
	})
	api("recovery/experience", false, func(map[string]json.RawMessage) (any, error) {
		return unifiedRecoveryExperience(), nil
	})
	api("recovery/optimizer", false, func(map[string]json.RawMessage) (any, error) {
		return optimizerView(), nil
	})
	api("recovery/optimizer/control", true, func(b map[string]json.RawMessage) (any, error) {
		return setOptimizerMode(str(b, "action"))
	})
	api("recovery/search", false, func(map[string]json.RawMessage) (any, error) {
		return map[string]any{"schemaVersion": 1, "results": recoveryApplicationSearchView()}, nil
	})
	api("recovery/search/start", true, func(b map[string]json.RawMessage) (any, error) {
		if err := routeProtocol(b); err != nil {
			return nil, err
		}
		observation := str(b, "observation")
		plan, ok := resolveApplicationSearchPlan(observation)
		if !ok {
			return nil, fmt.Errorf("приложение или маршрут отсутствуют в действующей политике")
		}
		key, err := enqueueApplicationSearch(str(b, "provider"), plan, applicationEvidenceView()[observation], false)
		return map[string]string{"id": key}, err
	})
	apiContext("recovery/trial", true, func(ctx context.Context, b map[string]json.RawMessage) (any, error) {
		if err := routeProtocol(b); err != nil {
			return nil, err
		}
		return runRecoveryTrial(ctx, str(b, "provider"), RecoveryTrialRequest{Strategy: str(b, "strategy"), Client: str(b, "client")})
	})
	api("route-trial", true, func(b map[string]json.RawMessage) (any, error) {
		return previewRoute(str(b, "client"), str(b, "exit"))
	})
}

func registerDiagnosticsAPI(api apiRegistrar, apiContext contextRegistrar, str apiText, routeProtocol apiProtocol) {
	api("nft", false, func(map[string]json.RawMessage) (any, error) {
		s, ip := Compile()
		return map[string]any{"script": s, "ip": ip}, nil
	})
	apiContext("diag/core-report", true, collectCoreReport)
	apiContext("diag/core-labels", true, collectCoreLabels)
	apiContext("backup/check", true, checkConfigCopy)
	api("diag", false, func(map[string]json.RawMessage) (any, error) {
		diagMu.Lock()
		defer diagMu.Unlock()
		return diagRes, nil
	})
	api("history", false, func(map[string]json.RawMessage) (any, error) {
		store := telemetry
		if store == nil {
			store = &historyStore{}
		}
		return store.historyResponse(time.Now().Unix())
	})
	api("diag/explanation", false, func(map[string]json.RawMessage) (any, error) {
		return explainDiagnosticSnapshot(readDiagnosticSnapshotV1()), nil
	})
	api("diag/recommendation", true, func(map[string]json.RawMessage) (any, error) {
		return reviewDiagnostics(readDiagnosticSnapshotV1(), configuredDiagnosticProvider(), providerHTTP), nil
	})
	api("diagrun", true, func(map[string]json.RawMessage) (any, error) { return runChecks(), nil })
	api("fix", true, func(b map[string]json.RawMessage) (any, error) { return fixCheck(str(b, "id")) })
	api("rollback", true, func(body map[string]json.RawMessage) (any, error) {
		if err := routeProtocol(body); err != nil {
			return nil, err
		}
		return "Правила возвращены к предыдущему набору", RollbackFrom(str(body, "_remoteIP"))
	})
	api("routeconfirm", true, func(body map[string]json.RawMessage) (any, error) {
		return "Связь после изменения маршрутов подтверждена", confirmRouteChangeFrom(str(body, "id"), str(body, "_remoteIP"))
	})
	api("wg-client-config", true, func(b map[string]json.RawMessage) (any, error) { return wgMod.exportClient(str(b, "row")) })
	api("olcrtc-client-config", true, func(b map[string]json.RawMessage) (any, error) {
		if !olcVisible(inboundOlc) {
			return nil, errNoModule
		}
		return inboundOlc.clientConfig(str(b, "name"))
	})
}

func registerExperimentsAPI(api apiRegistrar, str apiText) {
	api("zapret-admit-reserve", true, func(b map[string]json.RawMessage) (any, error) {
		var r reserveReport
		if err := json.Unmarshal(b["report"], &r); err != nil {
			return nil, err
		}
		return mod("zapret").(*zapret2).admitReserve(r)
	})
	api("flows/inspect", true, func(b map[string]json.RawMessage) (any, error) {
		var r flowRow
		if err := json.Unmarshal(b["flow"], &r); err != nil {
			return nil, err
		}
		return flowsMod.inspect(r)
	})
	api("flows/feedback", true, func(b map[string]json.RawMessage) (any, error) {
		return flowsMod.feedback(str(b, "token"), str(b, "kind"), str(b, "label"))
	})
	api("flows/reset", true, func(b map[string]json.RawMessage) (any, error) {
		if str(b, "confirm") != "managed-ipv4" {
			return nil, errors.New("подтвердите сброс потоков клиентов")
		}
		return resetManagedFlows()
	})
	api("session-path", true, func(b map[string]json.RawMessage) (any, error) {
		var flow flowRow
		if err := json.Unmarshal(b["flow"], &flow); err != nil {
			return nil, err
		}
		return measureSession(flow, str(b, "scenario"))
	})
	api("video-path/time", false, func(map[string]json.RawMessage) (any, error) {
		return time.Now().UTC(), nil
	})
	api("video-path", true, func(b map[string]json.RawMessage) (any, error) {
		return traceVideoClient(str(b, "_remoteIP"))
	})
	api("zapret-draft-latest", false, func(map[string]json.RawMessage) (any, error) { return readLatestDraft() })
	api("zapret-draft", true, func(b map[string]json.RawMessage) (any, error) {
		return generateZapretDraft(str(b, "base"), str(b, "scenario"), str(b, "symptom"), aiModel(), "http://127.0.0.1:11434/api/chat")
	})
	api("zapret-draft-test-saved", true, func(b map[string]json.RawMessage) (any, error) { return testSavedDraft(str(b, "sha256")) })
	api("zapret-draft-trial", true, func(b map[string]json.RawMessage) (any, error) {
		var steps []string
		if err := json.Unmarshal(b["steps"], &steps); err != nil {
			return nil, err
		}
		args, err := compileDraftSteps(steps)
		if err != nil {
			return nil, err
		}
		return trialZapretArgs("ИИ-черновик", args, "http")
	})
}

func registerModuleAPI(api apiRegistrar, str apiText, routeProtocol apiProtocol) {
	api("do", true, func(b map[string]json.RawMessage) (any, error) {
		if err := requireNoNetplanChange(); err != nil && !(str(b, "module") == "remote" && str(b, "action") == "disable") {
			return nil, err
		}
		if str(b, "module") == "olcrtc-server" {
			olcControl.RLock()
			defer olcControl.RUnlock()
		}
		m := mod(str(b, "module"))
		if m == nil || !moduleOperational(m) {
			return nil, errNoModule
		}
		args := map[string]string{}
		if raw, ok := b["args"]; ok {
			if err := json.Unmarshal(raw, &args); err != nil {
				return nil, err
			}
		}
		action := str(b, "action")
		if m.ID() == "awg" && action == "stop" || m.ID() == "meduza" && action == "disconnect" {
			return "Модуль остановлен", setModuleLifecycle(m.ID(), false)
		}
		msg, err := m.Do(action, args)
		if err == nil && !(m.ID() == "whitelist-bypass" && str(b, "action") == "room") && !(m.ID() == "dns" && str(b, "action") == "compare-address") {
			Log("INFO", "веб: %s → %s: %s", m.Name(), str(b, "action"), msg)
		}
		return msg, err
	})
	api("set", true, func(b map[string]json.RawMessage) (any, error) {
		m := mod(str(b, "module"))
		if m == nil || !moduleOperational(m) {
			return nil, errNoModule
		}
		key := str(b, "key")
		for _, f := range m.Fields() { // менять можно только поля, которые модуль сам объявил
			if f.Key == key {
				if module, ok := m.(lifecycleProvider); ok {
					for _, control := range module.lifecycleControls() {
						if control.key != "" && control.key == key {
							value := str(b, "value")
							if value != "true" && value != "false" {
								return nil, errors.New("нужно логическое значение")
							}
							return "Состояние модуля сохранено", setModuleLifecycle(control.id, value == "true")
						}
					}
				}
				if m.ID() == "inet" && (key == "net.pinFlows" || key == "net.localNetworks") || m.ID() == "zapret" && key == strictQueueKey {
					if err := routeProtocol(b); err != nil {
						return nil, err
					}
					if err := setNetworkPolicyFrom(key, str(b, "value"), str(b, "_remoteIP")); err != nil {
						return nil, err
					}
					Log("INFO", "веб: настройка %s изменена", key)
					return "Сохранено, проверяется связь", nil
				}
				if err := m.Set(key, str(b, "value")); err != nil {
					return nil, err
				}
				Log("INFO", "веб: настройка %s изменена", key)
				return "Сохранено", nil
			}
		}
		return nil, errNoField
	})
}

func unifiedRecoveryExperience() map[string]any {
	return map[string]any{"schemaVersion": 1, "exits": egressExperienceView(), "strategies": strategyExperienceView(),
		"trials": recoveryExperienceView(), "applications": recoveryApplicationSearchView(), "applicationProfiles": scopedZapretProfilesView()}
}
