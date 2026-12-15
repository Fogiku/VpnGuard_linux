package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed deploy/flow_snapshot.py
var flowSnapshotScript string

// Shared by the snapshot reader, event observer and CSV validator.
// The embedded Python collector uses FLOW_LIMIT (checked in tests).
const maxFlowRows = 1024

type flowRow struct {
	GatewayProcess  string  `json:"gatewayProcess,omitempty"`
	GatewayRole     string  `json:"gatewayRole,omitempty"`
	SeenReply       *bool   `json:"seenReply,omitempty"`
	Protocol        string  `json:"protocol"`
	Source          string  `json:"source"`
	Destination     string  `json:"destination"`
	SourcePort      int     `json:"sourcePort"`
	DestinationPort int     `json:"destinationPort"`
	Mark            uint32  `json:"mark"`
	Application     string  `json:"application"`
	ConntrackID     *uint32 `json:"conntrackId"`
	Zone            uint16  `json:"zone"`
}
type flowModule struct {
	captureStarted  time.Time
	learner         behaviorLearner // under tk
	behavior        *behaviorView   // immutable, published under mu
	resources       []routeResource
	sampleInterface string
	lanTurn         bool
	lastLAN         string
	dpiHistory      []dpiSampleResult
	bindings        map[string]dpiBinding
	installMu       sync.Mutex
	installStatus   string
	base
	profileArgs  string
	unanswered   map[dpiRowKey]bool
	rows         []flowRow
	at           time.Time
	truncated    bool
	scanLimited  bool
	lastComplete time.Time
	dpi          *Table
	events       *flowEventSession
}

var flowsMod = &flowModule{}

func init()                         { Register(flowsMod) }
func (m *flowModule) ID() string    { return "flows" }
func (m *flowModule) Name() string  { return "Потоки" }
func (m *flowModule) Color() string { return "#49b8e8" }
func (m *flowModule) Aux() bool     { return true }

const continuousKey = "flows.continuous"

func (m *flowModule) Period() time.Duration {
	if !Sim && cfgBool(continuousKey, false) && cfgBool("flows.enabled", false) && cfgBool("flows.dpiEnabled", false) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if n := len(m.dpiHistory); n > 0 {
			status := m.dpiHistory[n-1].Status
			if status == "sample" || status == "empty" {
				// Yield between bounded windows. Never spin on a saturated link.
				return max(200*time.Millisecond, time.Second-time.Since(m.captureStarted))
			}
		}
	}
	return 15 * time.Second
}
func (m *flowModule) Fields() []Field {
	return []Field{
		{Key: "flows.catalog", Title: "Свой справочник приложений", Type: "textarea", Value: cfg("flows.catalog", ""), Help: "Одна запись на строку: Название | domain:example.org (включая поддомены) или Название | full:host.example.org (точное имя). Свои правила имеют приоритет над встроенным DNS-справочником."},
		{Key: "flows.enabled", Title: "Собирать снимки соединений", Type: "bool", Value: cfg("flows.enabled", "false"), Help: fmt.Sprintf("Чтение conntrack IPv4 по умолчанию раз в 15 секунд, до %d потоков TCP/UDP. Снимки хранятся в памяти. Наблюдения для приложений с включённым обучением сохраняются на диске до семи дней. Распознавание nDPI включается отдельно.", maxFlowRows)},
		{Key: "flows.eventsEnabled", Title: "Наблюдать жизненный цикл соединений", Type: "bool", Value: cfg("flows.eventsEnabled", "false"), Help: fmt.Sprintf("Нужен включённый сбор снимков. Подписка NEW/UPDATE/DESTROY, до %d поколений в памяти. Потеря heartbeat сбрасывает поколения. Наблюдение требуется для привязки меток nDPI к отдельным соединениям.", maxFlowRows)},
		{Key: "flows.dpiEnabled", Title: "Пассивное распознавание nDPI", Type: "bool", Value: cfg("flows.dpiEnabled", "false"), Help: "Короткие выборки IPv4 TCP/UDP для внешних соединений клиентов LAN и активного входящего туннеля независимо от выбранного выхода. Нужны сбор снимков, Python 3 и ndpiReader 4.2.0."},
		{Key: continuousKey, Title: "Непрерывное наблюдение nDPI", Type: "bool", Value: cfg(continuousKey, "false"), Help: "Повторять выборки до 512 пакетов по 2 секунды с короткой паузой. При перегрузке или ошибке возврат к интервалу 15 секунд."},
		{Key: behaviorKey, Title: "Обучение по поведению потоков", Type: "bool", Value: cfg(behaviorKey, "false"), Help: "Локальная оценка приложения без DNS. Нужны снимки, события conntrack и nDPI. До 32 пакетов, 10 000 примеров за 30 дней. Имена TLS и QUIC сверяются локально со справочником. Маршрутизация по ML включается отдельно для каждого приложения."},
	}
}
func (m *flowModule) Set(k, v string) error {
	if k == "flows.catalog" {
		if len(v) > 65536 {
			return fmt.Errorf("справочник превышает 64 КиБ")
		}
		if _, err := parseFlowCatalog(v); err != nil {
			return err
		}
		return setCfg(k, v)
	}
	if k != "flows.enabled" && k != "flows.eventsEnabled" && k != "flows.dpiEnabled" && k != behaviorKey && k != continuousKey {
		return errNoField
	}
	if v != "true" && v != "false" {
		return fmt.Errorf("нужно true или false")
	}
	if err := setCfg(k, v); err != nil {
		return err
	}
	m.Tick()
	return nil
}

// Alternate WG with an on-link LAN client from the previous routed flow snapshot.
func (m *flowModule) nextLAN() []string {
	m.lanTurn = !m.lanTurn
	if (wgEnabled() && m.lanTurn) || m.at.IsZero() || time.Since(m.at) > time.Minute {
		return nil
	}
	var sources []string
	seen := map[string]bool{}
	for _, row := range m.rows {
		ip, err := netip.ParseAddr(row.Source)
		if err != nil || !ip.Is4() || !ip.IsPrivate() || wgEnabled() && strings.HasPrefix(row.Source, wgMod.subnet()+".") || seen[row.Source] {
			continue
		}
		seen[row.Source] = true
		sources = append(sources, row.Source)
	}
	if len(sources) == 0 {
		return nil
	}
	sort.Strings(sources)
	index := sort.Search(len(sources), func(i int) bool { return sources[i] > m.lastLAN })
	local, err := parseLocalNetworks(cfg("net.localNetworks", ""))
	if err != nil {
		return nil
	}
	m.lastLAN = sources[index%len(sources)]
	return append([]string{m.lastLAN}, local...)
}

func (m *flowModule) Tick() {
	m.tk.Lock()
	defer m.tk.Unlock()
	m.mu.Lock()
	m.captureStarted = time.Now()
	m.mu.Unlock()
	m.syncEvents()
	var dpi *Table
	var result dpiSampleResult
	var bindings map[string]dpiBinding
	if cfgBool("flows.enabled", false) && cfgBool("flows.dpiEnabled", false) {
		budget := currentResourceBudget()
		if finish, ok := beginOptionalWork(budget.DPICapture, budget); ok {
			sample, summary, matched := sampleDPITable(activeWGInterface(), m.events, m.nextLAN()...)
			finish()
			result = summary
			result.Description = dpiStatuses[result.Status]
			bindings = matched
			dpi = &sample
		} else {
			result = dpiSampleResult{At: time.Now().Unix(), Status: "resource-budget", Description: "Выборка отложена по бюджету ресурсов."}
			dpi = &Table{Title: "Пассивное распознавание nDPI", Empty: result.Description}
		}
	}
	var view struct {
		Rows        []flowRow `json:"rows"`
		Truncated   bool      `json:"truncated"`
		ScanLimited bool      `json:"scanLimited"`
	}
	var at time.Time
	profileArgs := ""
	level, status, why := -1, "Выключен", "Снимки потоков не собираются"
	if cfgBool("flows.enabled", false) {
		if Sim {
			level, status, why = 1, "Имитация", "Реальный conntrack в имитации не читается"
		} else {
			if cfgBool("zapret.passiveDraft", false) {
				profileArgs, _ = S.ReadFile(zArgs)
			}
			output, _, code := runJSONCommand(4*time.Second, flowSnapshotScript, "python3", "-")
			if code != 0 || json.Unmarshal([]byte(output), &view) != nil || view.Rows == nil || len(view.Rows) > maxFlowRows {
				level, status, why = 1, "Нет снимка", "Не удалось прочитать conntrack; нужны Python 3 и CAP_NET_ADMIN."
				view.Rows, view.Truncated = nil, false
			} else {
				at = time.Now()
				count := len(view.Rows)
				result.SnapshotRows, result.Truncated = &count, view.Truncated
				level, status, why = 0, "Снимок соединений", "IPv4 TCP/UDP. Метка nDPI появляется при подтверждённой привязке к поколению соединения."
				if view.Truncated {
					level = 1
					if view.ScanLimited {
						why += " Достигнут предел просмотра conntrack. Снимок неполный."
					} else {
						why += fmt.Sprintf(" Более %d потоков TCP/UDP. Показаны первые %d, снимок неполный.", maxFlowRows, len(view.Rows))
					}
				}
			}
		}
	}
	var resources []routeResource
	if !at.IsZero() {
		resources, _ = currentRouteResources()
	}
	m.mu.Lock()
	m.resources = resources
	stableProfile := profileArgs != "" && profileArgs == m.profileArgs
	m.profileArgs = profileArgs
	previousRows := m.rows
	continuous := !m.truncated && !view.Truncated && !m.at.IsZero() && at.After(m.at) && at.Sub(m.at) <= time.Minute
	m.unanswered = repeatedUnanswered(previousRows, view.Rows, continuous)
	if dpi != nil && !at.IsZero() {
		result.Zapret = zapretObservation(view.Rows, m.unanswered)
	}
	m.rows, m.at, m.truncated = view.Rows, at, view.Truncated
	m.scanLimited = view.ScanLimited
	if !at.IsZero() && !view.Truncated {
		m.lastComplete = at
	}
	m.bindings, m.dpi = bindings, dpi
	m.behavior = nil
	m.sampleInterface = result.Interface
	if dpi == nil {
		m.dpiHistory = nil
	} else {
		if len(m.dpiHistory) == dpiHistoryLimit {
			m.dpiHistory = m.dpiHistory[1:]
		}
		m.dpiHistory = append(m.dpiHistory, result)
	}
	m.mu.Unlock()
	if continuous && routingDNS != nil && cfgBool("net.pinFlows", false) && cfgBool("dns.enabled", true) {
		rtMu.Lock()
		auto := globalApplicationDiscovery(rt.Global)
		configured := rt.Applications
		rtMu.Unlock()
		if auto || len(configured) != 0 {
			hosts := make(map[string]bool, len(configured))
			for _, policy := range configured {
				if target, err := policy.target(); err == nil {
					hosts[target.host] = true
				}
			}
			observeApplicationSignals(previousRows, view.Rows, true, at, routingDNS.applicationDNS(at), hosts)
		}
	}
	m.setSt(level, false, status, why)
	if !stableProfile && !at.IsZero() && cfgBool("zapret.passiveDraft", false) {
		if profileArgs == "" {
			draftWait("Ожидание действующей стратегии zapret2")
		} else {
			draftWait("Ожидание второго снимка с той же стратегией")
		}
	}
	// Binding a live nDPI observation requires the event reader to drain past the snapshot.
	rtMu.Lock()
	learning := hasServiceLearning(rt)
	dpiRoutesConfigured := configuredDPIRules(rt) || learning
	rtMu.Unlock()
	if len(bindings) > 0 && (behaviorReady() || dpiRoutesConfigured && dpiRoutingEnabled() || stableProfile && len(m.unanswered) > 0) {
		m.events.waitBoundary(workers.Context(), at, "")
	}
	m.updateBehavior(time.Now())
	if !learning {
		learnedServices.idle(time.Now())
	}
	if dpiRoutesConfigured {
		m.publishDPIRouteHints()
	}
	if stableProfile {
		m.maybeDraftFromPending(profileArgs)
	}
}

type flowCounts struct {
	At        int64 `json:"at"`
	TCP       int   `json:"tcp"`
	UDP       int   `json:"udp"`
	Truncated bool  `json:"truncated"`
}

func (m *flowModule) snapshotCounts() *flowCounts {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.at.IsZero() {
		return nil
	}
	counts := &flowCounts{At: m.at.Unix(), Truncated: m.truncated}
	for _, row := range m.rows {
		switch row.Protocol {
		case "tcp":
			counts.TCP++
		case "udp":
			counts.UDP++
		}
	}
	return counts
}

func (m *flowModule) lifecycle() *lifecycleSummary {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.events.summary()
}

func flowPinLabel(mark uint32, resources []routeResource) string {
	pin := (mark >> 16) & 0xff
	if pin == 0 {
		return "—"
	}
	for _, r := range resources {
		if r.Mark == pin {
			return r.Owner
		}
	}
	return fmt.Sprintf("0x%02x", pin)
}

func (m *flowModule) Tables() []Table { return m.pageTables(0, 0, "") }

func (m *flowModule) pageTables(offset, limit int, client string) []Table {
	return m.pageSnapshot().renderPage(offset, limit, client)
}

func (m *flowModule) pageSnapshot() *flowModule {
	m.mu.Lock()
	// Tick replaces these immutable generations wholesale. History is appended in place.
	view := &flowModule{
		rows: m.rows, behavior: m.behavior, bindings: m.bindings, at: m.at, truncated: m.truncated, events: m.events,
		sampleInterface: m.sampleInterface, resources: m.resources, unanswered: m.unanswered,
		scanLimited: m.scanLimited, lastComplete: m.lastComplete, dpi: m.dpi, installStatus: m.installStatus,
		dpiHistory: append([]dpiSampleResult(nil), m.dpiHistory...),
	}
	m.mu.Unlock()
	return view
}

func (m *flowModule) renderPage(offset, limit int, client string) []Table {
	sockets := recentSocketSnapshot(time.Now(), m.at)
	labels := m.snapshotLabels()
	hints := flowDNSHints(routingDNS, time.Now())
	wgIface := wgMod.iface()
	resources := m.resources
	indices := make([]int, 0, len(m.rows))
	var clients []string
	seen := map[string]bool{}
	for i, r := range m.rows {
		if limit > 0 && !seen[r.Source] {
			clients = append(clients, r.Source)
			seen[r.Source] = true
		}
		if client == "" || r.Source == client {
			indices = append(indices, i)
		}
	}
	sort.Strings(clients)
	end := len(indices)
	if limit > 0 && end > 0 {
		offset = min(max(0, offset), ((end-1)/limit)*limit)
		end = min(end, offset+limit)
	} else {
		offset = 0
	}
	var guesses map[dpiRouteKey]string
	if !m.truncated {
		guesses = learnedServices.flowGuesses(m.rows, indices[offset:end], m.at, time.Now())
	}
	rows := make([][]string, 0, end-offset)
	for _, i := range indices[offset:end] {
		r := m.rows[i]
		id := "нет ID"
		source := "—"
		app, observedAt := "Нет привязки", "—"
		if r.ConntrackID != nil {
			if observation, ok := labels[dpiKey(r)]; ok {
				source = "LAN · " + observation.Source
				if observation.Source == wgIface {
					source = "WG · " + observation.Source
				}
				app = observation.Flow.Application
				observedAt = observation.Last.Format(time.RFC3339Nano)
			}
			id = strconv.FormatUint(uint64(*r.ConntrackID), 10)
		}
		signal := "—"
		if r.ConntrackID != nil && m.unanswered[dpiKey(r)] {
			signal = "Нет ответа в двух снимках"
		}
		service, basis := flowApplication(app, hints[r.Destination])
		if service == "Unknown" {
			if guess := guesses[dpiRouteKey{r.Source, r.Destination, r.Protocol, r.DestinationPort}]; guess != "" {
				service, basis = guess, "Предположительно · история nDPI и точное имя из DNS клиента"
			}
		}
		if r.GatewayProcess != "" {
			service = r.GatewayProcess
			basis = "Шлюз · исходящий сокет"
			if r.GatewayRole == "destination" {
				basis = "Шлюз · принимающий сокет"
			}
			if r.GatewayRole == "listener" {
				basis = "Шлюз · локальный UDP-сервис назначения"
			}
		} else if service == "Unknown" && r.DestinationPort == 53 {
			service, basis = "DNS", "Предположительно · порт назначения 53; процесс неизвестен"
		}
		var o dpiObservation
		if r.ConntrackID != nil && r.GatewayProcess == "" {
			o = labels[dpiKey(r)]
		}
		d := describeFlow(service, basis, o, m.behavior)
		service, basis = d.service, d.basis
		if process := sockets.process(r); process != "" {
			if service == "Unknown" {
				basis = "Windows · совпадение TCP-сокета за WG"
			} else {
				basis = "Windows · совпадение TCP-сокета за WG; сервис: " + service + " · " + basis
			}
			service = process
			d.confidence = "Сокет"
			d.confirm = ""
		}
		rows = append(rows, []string{strconv.Itoa(i), r.Protocol, fmt.Sprintf("%s:%d", r.Source, r.SourcePort), fmt.Sprintf("%s:%d", r.Destination, r.DestinationPort), fmt.Sprintf("0x%08x", r.Mark), app, id, strconv.Itoa(int(r.Zone)), observedAt, flowPinLabel(r.Mark, resources), signal, service, basis, source, d.confidence, d.proof, d.token, d.confirm})
	}
	note := "DNS-подсказка использует активные записи кэша шлюза. Общий IP может обслуживать разные сервисы. Оценка по истории требует совпадения имени из DNS клиента, транспорта и порта. Она не меняет маршрут. nDPI 4.2 не сообщает вероятность в процентах. Метка nDPI относится к последней выборке и подтверждённому поколению conntrack. Unknown означает, что nDPI обработал поток и вернул Unknown. Для привязки включите наблюдение жизненного цикла и сбор nDPI. Для новых соединений подтверждённая метка учитывается в правилах nDPI при включённом закреплении потоков."
	if !m.at.IsZero() {
		note += fmt.Sprintf(" Снимок %s. Потоков TCP/UDP в снимке %d из %d возможных.", m.at.Format(time.RFC3339), len(m.rows), maxFlowRows)
		if m.truncated {
			note += " Снимок неполный."
			if m.scanLimited {
				note += " Достигнут предел просмотра conntrack."
			} else {
				note += " Превышен лимит потоков."
			}
			note += " Маршрутизация по подсказкам nDPI приостановлена."
			if !m.lastComplete.IsZero() {
				note += " Последний полный снимок " + m.lastComplete.Format(time.RFC3339) + "."
			}
		}
	}
	if m.events != nil {
		if summary := m.events.summary(); summary != nil {
			note += fmt.Sprintf(" С начала подписки открыто %d, завершено %d, отслеживается %d. Без наблюдаемого начала: UPDATE %d, DESTROY %d.", summary.Opened, summary.Completed, summary.Active, summary.UnmatchedUpdates, summary.UnmatchedDestroys)
		} else {
			note += " Нет свежих данных подписки на события."
		}
	}
	tables := []Table{{ID: "client-ipv4-flows", Title: "Соединения IPv4", Cols: []string{"ID", "Протокол", "Источник", "Назначение", "ct mark", "Метка nDPI", "Conntrack ID", "Zone", "Наблюдение nDPI", "Закрепление (биты 16–23)", "Наблюдение zapret", "Приложение", "Основание оценки", "Интерфейс выборки", "Достоверность", "Подтверждения", "Выборка", "Метка обучения"}, Rows: rows, Empty: "Нет снимка", Note: note + " Имя выхода соответствует реестру на момент снимка. Неизвестная метка показана числом. Фактический интерфейс пакета проверяется отдельно. Conntrack ID может повторно использоваться; он не доказывает непрерывность соединения между снимками."}}
	if limit > 0 {
		tables[0].Page = &tablePage{Applications: dpiServiceNames, Offset: offset, Limit: limit, Total: len(indices), Clients: clients}
	}
	if m.dpi != nil {
		tables = append(tables, *m.dpi, dpiHistoryTable(m.dpiHistory))
	}
	if m.behavior != nil {
		tables = append(tables, m.behavior.table)
	}
	if m.installStatus != "" {
		tables = append(tables, Table{Title: "Установка nDPI", Text: m.installStatus})
	}
	return tables
}

func (m *flowModule) syncEvents() {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := !Sim && cfgBool("flows.enabled", false) && cfgBool("flows.eventsEnabled", false)
	if m.events != nil {
		select {
		case <-m.events.done:
			m.events = nil
		default:
		}
	}
	if !want && m.events != nil {
		m.events.stop()
		m.events = nil
	}
	if want && m.events == nil {
		if runner, ok := S.(flowEventRunner); ok {
			m.events = startFlowEvents(runner)
		}
	}
}
