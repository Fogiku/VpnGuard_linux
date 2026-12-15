// Модуль zapret2: процесс nfqws2 в службе vpnguard-nfqws2, стратегии (наборы параметров), проверка сайтов,
// автоподбор, свои списки. На Linux nfqws2 обрабатывает и трафик клиентов — ретранслятор не нужен.
// Параметры стратегий в комплекте — примеры синтаксиса zapret2; рабочие под вашего провайдера подбираются тестом.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"vpnguard/internal/work"
)

type strategyReport struct {
	Key     string `json:",omitempty"`
	Sites   [][]string
	History [][]string
}

type zStrategy struct {
	Screen           *strategyScreen    `json:",omitempty"`
	Discord          *discordMediaProof `json:",omitempty"`
	Report           *strategyReport    `json:",omitempty"`
	Name, Args, Last string
	FailureSince     int64         `json:",omitempty"`
	FailureKey       string        `json:",omitempty"`
	Proof            *reserveProof `json:",omitempty"`
	Qualified        bool          `json:",omitempty"`
}
type checkProgress struct {
	Label       string
	Done, Total int
}

type zapret2 struct {
	mediaStarted          time.Time
	mediaPending          discordSession
	mediaSerial           uint64
	armAfter              time.Time
	reserveProgressPath   string
	progress              map[string]checkProgress
	compareBusy           bool
	compareNext           time.Time
	compareStatus         string
	poolRetryAt           time.Time
	poolDraftRetry        string
	poolDraftAttempt      string
	poolDraftResult       string
	poolDraftActive       string
	poolGenerateAfter     time.Time
	poolDraftStatus       string
	poolAdvice            string
	poolLastTrial         string
	poolSearchMetrics     string
	poolSetupBusy         bool
	poolSetupStatus       string
	screenWaiting         bool
	poolBusy              bool
	poolAdaptive          bool
	poolStatus            string
	poolNext              time.Time
	probeMu               sync.Mutex
	stopping              atomic.Bool
	checkedAt             time.Time
	videoHost, videoJS    string
	videoAt, videoAttempt time.Time
	base
	strat              []zStrategy
	running            string
	fails              int
	retryAt            time.Time
	startErr           string
	installedArgs      string
	scopedRuntimeArgs  string
	appProfiles        []zapretApplicationProfile
	lastScopedReload   time.Time
	queueStatus        string
	queuePressureUntil time.Time
	queueDropTotal     uint64
	queueSampled       bool
}

const zUnit, zArgs = "vpnguard-nfqws2", "/etc/vpnguard/nfqws2.args"

func init()                              { Register(&zapret2{}) }
func (m *zapret2) ID() string            { return "zapret" }
func (m *zapret2) Name() string          { return "zapret2" }
func (m *zapret2) Color() string         { return "#ff8a3d" }
func (m *zapret2) Order() int            { return 30 }
func (m *zapret2) Period() time.Duration { return 30 * time.Second }
func (m *zapret2) load() {
	if m.strat != nil {
		return
	}
	if !loadJSON("zapret2.json", &m.strat) || len(m.strat) == 0 {
		m.strat = builtinZapretStrategies()
	}
}

const zapretBaseArgs = zapretProfileHeader + " --payload=tls_client_hello"

const quicStepArgs = "--new --filter-udp=443 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=2"

var zapretStepArgs = map[string]string{
	"fakeddisorder": "--lua-desync=fakeddisorder:pos=midsld:tcp_md5",
	"fakedsplit":    "--lua-desync=fakedsplit:pos=midsld:tcp_md5",
	"quic_initial":  quicStepArgs,
	"fake":          "--lua-desync=fake:blob=fake_default_tls:tcp_md5",
	"multisplit":    "--lua-desync=multisplit:pos=midsld",
	"multidisorder": "--lua-desync=multidisorder:pos=1,midsld",
	"hostfakesplit": "--lua-desync=hostfakesplit:host=www.google.com",
}

func builtinZapretStrategies() []zStrategy {
	base := zapretBaseArgs + " "
	return []zStrategy{
		{Name: "fake", Args: base + zapretStepArgs["fake"]},
		{Name: "fake + multisplit", Args: base + zapretStepArgs["fake"] + " " + zapretStepArgs["multisplit"]},
		{Name: "multidisorder", Args: base + zapretStepArgs["multidisorder"]},
		{Name: "hostfakesplit", Args: base + zapretStepArgs["hostfakesplit"]},
	}
}
func (m *zapret2) targets() []string {
	value := cfg("zapret.targets", zapretDefaultTargets)
	if value == zapretLegacyTargets {
		value = zapretDefaultTargets
	}
	var targets []string
	seen := map[string]bool{}
	for _, target := range strings.Split(value, ",") {
		target = strings.TrimSpace(target)
		if target != "" && !seen[target] {
			targets = append(targets, target)
			seen[target] = true
		}
	}
	if cfgBool("zapret.videoCheck", true) {
		for _, target := range []string{"ytvideo", "ytspeed"} {
			if !seen[target] {
				targets = append(targets, target)
			}
		}
	}
	return targets
}

// Simulated service transitions complete synchronously.
func zapretWait(delay time.Duration) {
	if !Sim {
		time.Sleep(delay)
	}
}

func (m *zapret2) apply(i int) bool {
	m.appProfiles = nil
	if m.applyZapretArgs(m.strat[i].Name, m.strat[i].Args) {
		if !Sim {
			pruneZapretLists(m.strat[i].Args)
		}
		return true
	}
	return false
}

type siteCheck struct {
	passed, total int
	setupError    string
	results       map[string]bool
	report        []string
}

func (s siteCheck) summary() string {
	if s.setupError != "" {
		return s.setupError
	}
	return fmt.Sprintf("Пройдено проверок шлюза: %d из %d", s.passed, s.total)
}

func probeResourcesAvailable() string {
	rules, code := run("ip", "-4", "rule", "show", "pref", "1198")
	if code != 0 {
		return "Не удалось прочитать правила маршрутизации для проверки"
	}
	if strings.TrimSpace(rules) != "" {
		return "Приоритет 1198 занят, проверка сайтов пропущена"
	}
	tables, code := run("nft", "list", "tables")
	if code != 0 {
		return "Не удалось прочитать список таблиц nftables"
	}
	for _, line := range strings.Split(tables, "\n") {
		if strings.TrimSpace(line) == "table inet vpnguard_zapret_probe" {
			return "Таблица nftables для проверки уже занята"
		}
	}
	return ""
}

// A normal service stop must allow an active probe to release its nft table
// and policy rule before the agent exits.
func (m *zapret2) drainProbe() {
	m.stopping.Store(true)
	m.probeMu.Lock()
	defer m.probeMu.Unlock()
}

func (m *zapret2) setProgress(kind, label string, done, total int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if label == "" {
		delete(m.progress, kind)
		return
	}
	if m.progress == nil {
		m.progress = make(map[string]checkProgress)
	}
	m.progress[kind] = checkProgress{label, done, total}
}

func (m *zapret2) progressSnapshot() []checkProgress {
	m.mu.Lock()
	defer m.mu.Unlock()
	var result []checkProgress
	for _, kind := range []string{"compare", "reserve", "sites"} {
		if p, ok := m.progress[kind]; ok {
			if kind == "reserve" && m.reserveProgressPath != "" {
				if f, err := os.Open(m.reserveProgressPath); err == nil {
					b, _ := io.ReadAll(io.LimitReader(f, 2048))
					f.Close()
					var phase checkProgress
					if json.Unmarshal(b, &phase) == nil && phase.Label != "" && phase.Done >= 0 && phase.Total >= phase.Done {
						p.Label += " · " + phase.Label
						p.Done, p.Total = phase.Done, phase.Total
					}
				}
			}
			result = append(result, p)
		}
	}
	return result
}

func (m *zapret2) check() (result siteCheck) {
	m.probeMu.Lock()
	defer m.probeMu.Unlock()
	if m.stopping.Load() {
		result.setupError = "Агент останавливается"
		return
	}
	var rows [][]string
	defer func() {
		i := m.index(m.running)
		if i < 0 {
			return
		}
		m.storeReport(i, rows, result)
		if result.setupError == "" && result.total > 0 && result.passed == result.total && active(zUnit) {
			m.strat[i].failureExpired("", true, time.Now())
		}
		if err := saveJSON("zapret2.json", m.strat); err != nil {
			Log("ERROR", "zapret2: сохранение отчёта: %v", err)
		}
	}()
	targets := m.targets()
	result.total = len(targets)
	m.setProgress("sites", "Проверка сайтов · "+m.running, 0, len(targets))
	defer m.setProgress("sites", "", 0, 0)
	if len(targets) == 0 {
		result.setupError = "Список целей пуст"
		return
	}
	if reason := probeResourcesAvailable(); reason != "" {
		result.setupError = reason
		return
	}
	addressOutput, addressCode := run("ip", "-4", "-o", "addr", "show", "dev", wanIface(), "scope", "global")
	address := ""
	fields := strings.Fields(addressOutput)
	for i, field := range fields {
		if field == "inet" && i+1 < len(fields) {
			address = strings.Split(fields[i+1], "/")[0]
			break
		}
	}
	if addressCode != 0 || net.ParseIP(address) == nil {
		result.setupError = "IPv4-адрес интерфейса провайдера не найден"
		return
	}
	// Probe only our curl source ports. Client routing and other local traffic stay untouched.
	script := fmt.Sprintf("create table inet vpnguard_zapret_probe\ntable inet vpnguard_zapret_probe { chain route_probe { type route hook output priority mangle; policy accept; meta mark & 0x40000000 != 0 return; tcp sport 42000-42099 tcp dport {80,443} meta mark set 0x1e; }\n chain output { type filter hook postrouting priority mangle; policy accept; meta mark 0x1e oifname %q tcp sport 42000-42099 tcp dport { 80, 443 } ct original packets 1-9 counter queue num 200 bypass; }\n}\n", wanIface())
	if _, code := S.Run(20*time.Second, script, "nft", "-f", "-"); code != 0 {
		result.setupError = "Не удалось применить временные правила nftables для проверки"
		return
	}
	defer run("nft", "delete", "table", "inet", "vpnguard_zapret_probe")
	if _, code := run("ip", "rule", "add", "fwmark", "0x1e", "lookup", "main", "priority", "1198"); code != 0 {
		result.setupError = "Не удалось создать правило маршрутизации проверки"
		return
	}
	defer run("ip", "rule", "del", "fwmark", "0x1e", "lookup", "main", "priority", "1198")
	if cfgBool("zapret.videoCheck", true) {
		m.discoverVideo(address)
	}
	rows = make([][]string, len(targets))
	report := make([]string, len(targets))
	passed := make([]bool, len(targets))
	proofs := make([]zapretPathProof, len(targets))
	work.ForEach(workers.Context(), len(targets), 3, func(i int) {
		target := targets[i]
		if m.stopping.Load() {
			return
		}
		var detail string
		rows[i], detail, passed[i], proofs[i] = m.checkTargetDetails(address, target)
		report[i] = reportTarget(target, i) + " | " + detail
		m.mu.Lock()
		p := m.progress["sites"]
		p.Done++
		m.progress["sites"] = p
		m.mu.Unlock()
	})
	if workers.Context().Err() != nil || m.stopping.Load() {
		result.setupError = "Агент останавливается"
		return
	}
	result.report = report
	if !Sim && cfgBool("zapret.enabled", true) && active(zUnit) {
		publishZapretPathProofs(wanIface(), proofs)
	}
	result.results = make(map[string]bool, len(targets))
	for i, ok := range passed {
		result.results[targets[i]] = ok
		if ok {
			result.passed++
		}
	}
	return
}
func (m *zapret2) storeReport(i int, rows [][]string, result siteCheck) {
	if result.setupError == "" {
		m.learnResult(m.strat[i].Args, "gateway_sites", result.passed, result.total)
	}
	report := &strategyReport{Sites: rows, Key: m.poolKey(m.strat[i].Args)}
	if previous := m.strat[i].Report; previous != nil {
		report.History = previous.History[:min(15, len(previous.History))]
	}
	entry := []string{time.Now().UTC().Format(time.RFC3339), result.summary()}
	report.History = append([][]string{entry}, report.History...)
	m.strat[i].Report = report
}
func (m *zapret2) index(name string) int {
	for i, s := range m.strat {
		if s.Name == name {
			return i
		}
	}
	return -1
}

// Prefer the running profile on equal positive measurements to avoid a needless switch.
func bestCheckedProfile(scores []int, previous int) int {
	best, high := -1, 0
	for i, n := range scores {
		if n > high || (n > 0 && n == high && i == previous) {
			best, high = i, n
		}
	}
	return best
}

// Called with tk held. Explicit selection stays pinned until the operator chooses auto.
func (m *zapret2) requestComparison() (string, error) {
	if !strategyEnabled() {
		return "", errStrategyModule
	}
	if !cfgBool("zapret.enabled", true) || cfg("zapret.strategy", "") != "" {
		return "", errors.New("для подбора включите zapret2 и выберите режим «авто»")
	}
	if m.compareBusy {
		return "Сравнение уже выполняется · " + m.compareStatus, nil
	}
	m.load()
	request := "manual/" + time.Now().UTC().Format(time.RFC3339Nano)
	if err := setCfg("zapret.compareRequest", request); err != nil {
		return "", err
	}
	m.compareNext, m.retryAt = time.Time{}, time.Time{}
	if m.poolBusy || m.poolSetupBusy || m.screenWaiting {
		return "Подбор добавлен в очередь после текущего испытания", nil
	}
	m.startComparison(request, nil)
	if !m.compareBusy && (m.compareStatus == discordMissing || m.compareStatus == discordNoReserve) {
		return m.compareStatus, nil
	}
	return "Запрошено изолированное сравнение стратегий", nil
}

func (m *zapret2) want() string {
	if s := cfg("zapret.strategy", ""); s != "" {
		return s
	}
	return cfg("zapret.picked", "")
}
func (m *zapret2) Tick() {
	m.tk.Lock()
	defer m.tk.Unlock()
	if cfg("zapret.enabled", "true") != "true" {
		clearZapretPathProofs()
		if active(zUnit) {
			if err := stopManagedUnit(zUnit); err != nil {
				m.setSt(2, false, "Не остановлена", err.Error())
				return
			}
		}
		m.setSt(-1, false, "Выключен", "YouTube и Discord идут по правилу резерва")
		return
	}
	m.load()
	if m.compareBusy {
		if m.running != "" && !active(zUnit) {
			m.setSt(2, false, "Служба остановлена", "Ожидается завершение испытания")
		}
		return
	}
	mode := cfg("zapret.recoveryMode", "any")
	if !strategyEnabled() {
		mode = "observe"
	}
	if mode != "observe" && time.Now().Before(m.retryAt) {
		m.setSt(2, false, "Нет рабочей стратегии", "повторный подбор в "+m.retryAt.Format("15:04"))
		return
	}
	i := m.index(m.want())
	// Preserve a running incumbent. Never start a previously picked strategy
	// automatically if its media proofs have expired or were revoked.
	if i >= 0 && cfg("zapret.strategy", "") == "" && !m.strat[i].mediaAllowed(m.mediaNetwork(), time.Now()) {
		if !active(zUnit) || m.running != m.strat[i].Name && !m.adoptRunning(i) {
			i = -1
		}
	}
	if i < 0 {
		if (mode == "observe" && !(strategyEnabled() && strings.HasPrefix(cfg("zapret.compareRequest", ""), "manual/"))) || cfg("zapret.strategy", "") != "" {
			m.setSt(1, false, "Требуется выбор стратегии", "Выберите стратегию или запустите подбор вручную")
			return
		}
		if m.poolBusy || m.screenWaiting || m.poolSetupBusy || time.Now().Before(m.compareNext) {
			return
		}
		request := cfg("zapret.compareRequest", "")
		if request == "" && strictDiscord() && !active(zUnit) {
			network, now := m.mediaNetwork(), time.Now()
			if !slices.ContainsFunc(m.strat, func(s zStrategy) bool { return s.mediaAllowed(network, now) }) {
				m.setSt(1, false, "Нужна проверка Discord", discordMissing)
				return
			}
		}
		if request == "" && !allow("zapret.pick", cfgInt("zapret.recoveryLimit", 3), time.Hour) {
			m.setSt(1, false, "Достигнут лимит автоподбора", "Следующая попытка после освобождения часового лимита")
			return
		}
		m.startComparison(request, nil)
		return
	} else if m.adoptRunning(i) {
		// Агент перезапущен, но рабочий nfqws2 с этими параметрами уже запущен.
	} else if !active(zUnit) || m.running != m.strat[i].Name {
		if !m.apply(i) {
			m.setSt(2, false, "nfqws2 не запущен", m.startErr)
			return
		}
	}
	if !Sim {
		m.queueStatus = ""
		if zapretQueueOwner() == "" {
			m.checkedAt = time.Time{}
			m.fails = 0
			if cfgBool(strictQueueKey, false) {
				m.setSt(2, false, "Нет обработчика очереди 200", "Строгий режим. Пакеты очереди блокируются, резерв определяет политика выхода.")
			} else {
				m.setSt(1, m.Status().Up, "Обработчик очереди 200 не подтверждён", "Включён пропуск без слушателя. Доступность сайтов не подтверждает обработку.")
			}
			return
		}
		if m.nfqDiagnosticPressure(time.Now()) {
			m.queueStatus = "Очередь 200 перегружена или теряла пакеты за последнюю минуту. Дополнительные испытания отложены."
			m.fails = 0
			m.setSt(1, m.Status().Up, "Нагрузка на очередь", m.queueStatus)
			m.checkedAt = time.Time{}
			return
		}
	}
	m.reviewScopedProfiles(time.Now())
	if request := cfg("zapret.compareRequest", ""); strategyEnabled() && request != "" && cfg("zapret.strategy", "") == "" && !time.Now().Before(m.compareNext) {
		m.startComparison(request, nil)
		return
	}
	if zapretAdaptiveRecovery.Swap(false) && allow("zapret.adaptive.pool", 1, 5*time.Minute) {
		m.poolNext = time.Time{}
		m.poolAdaptive = true
	}
	requested := zapretAdaptiveCheck.Swap(false) && allow("zapret.adaptive.check", 1, 90*time.Second)
	if !requested && !m.checkedAt.IsZero() && time.Since(m.checkedAt) < time.Duration(max(1, cfgInt("zapret.healthCheckMin", 10)))*time.Minute && m.Status().State != "" {
		return
	}
	check := m.check()
	if check.setupError != "" {
		m.fails = 0
		m.setSt(1, m.Status().Up && active(zUnit), "Проверка сайтов недоступна", check.setupError)
		return
	}
	m.checkedAt = time.Now()
	if check.passed == check.total {
		m.fails = 0
		m.recordHealth(check, "Все цели доступны")
		return
	}
	if strategyEnabled() && cfgBool("zapret.reservePool", false) {
		m.recheckArms(check)
	}
	due := m.recoveryDue(mode, check)
	if !due {
		m.recordHealth(check, m.recoveryWait(mode))
		return
	}
	if m.poolBusy || m.screenWaiting || m.poolSetupBusy || cfg("zapret.compareRequest", "") != "" || time.Now().Before(m.compareNext) {
		m.recordHealth(check, "Ожидание следующего изолированного сравнения")
		return
	}
	if len(m.reserveIndices(m.index(m.running))) == 0 {
		m.recordHealth(check, "Нет подходящего резерва для переключения")
		return
	}
	if !allow("zapret.pick", cfgInt("zapret.recoveryLimit", 3), time.Hour) {
		m.recordHealth(check, "Достигнут часовой лимит автоподбора")
		return
	}
	m.recordHealth(check, "Начата проверка резерва")
	Decide("WARN", "zapret2: условие восстановления выполнено %d проверок подряд → переподбор стратегии", m.fails)
	m.fails = 0
	m.startComparison("", &check)
}

func (m *zapret2) recoveryWait(mode string) string {
	switch {
	case cfg("zapret.strategy", "") != "":
		return "Профиль выбран вручную"
	case mode == "observe":
		return "Включено только наблюдение"
	case mode == "all" && m.fails == 0:
		return "Переключение настроено на сбой всех целей"
	default:
		return fmt.Sprintf("Проверки подряд с условием сбоя: %d из %d", m.fails, cfgInt("zapret.recoveryFailures", 2))
	}
}

func (m *zapret2) recordHealth(check siteCheck, decision string) {
	n, all := check.passed, check.total
	if i := m.index(m.running); i >= 0 && n == all && all > 0 && m.strat[i].FailureSince != 0 && active(zUnit) {
		m.strat[i].failureExpired("", true, time.Now())
		if err := saveJSON("zapret2.json", m.strat); err != nil {
			Log("ERROR", "zapret2: %v", err)
		}
	}
	if n < all || !active(zUnit) {
		m.invalidateProof(m.index(m.running))
	}
	kv := [][2]string{{"Стратегия", m.running}, {"Сайты", fmt.Sprintf("%d из %d открываются", n, all)}, {"Служба", zUnit}}
	var failed []string
	for i, target := range m.targets() {
		if ok, seen := check.results[target]; seen && !ok {
			failed = append(failed, reportTarget(target, i))
		}
	}
	if len(failed) > 0 {
		kv = append(kv, [2]string{"Не прошли", strings.Join(failed, ", ")})
	}
	kv = append(kv, [2]string{"Решение автоматики", decision})
	if !m.checkedAt.IsZero() {
		next := m.checkedAt.Add(time.Duration(max(1, cfgInt("zapret.healthCheckMin", 10))) * time.Minute)
		kv = append(kv, [2]string{"Плановая проверка не раньше (UTC)", next.UTC().Format(time.RFC3339)})
	}
	if !active(zUnit) {
		m.setSt(2, false, "nfqws2 не запущен", "", kv...)
		return
	}
	if n == all {
		m.setSt(0, true, "Работает", "", kv...)
		return
	}
	if n > 0 {
		m.setSt(1, true, "Часть сайтов не открывается", "", kv...)
	} else {
		m.setSt(2, false, "Сайты не открываются", "стратегия «"+m.running+"» перестала работать", kv...)
	}
}

func (m *zapret2) recoveryDue(mode string, check siteCheck) bool {
	eligible := mode == "any" && check.passed < check.total || mode == "all" && check.passed == 0
	if !eligible || check.total == 0 || check.setupError != "" || cfg("zapret.strategy", "") != "" {
		m.fails = 0
		return false
	}
	m.fails++
	return m.fails >= cfgInt("zapret.recoveryFailures", 2)
}

func (m *zapret2) adoptRunning(i int) bool {
	if m.running != "" || i < 0 || i >= len(m.strat) || !active(zUnit) {
		return false
	}
	args, err := S.ReadFile(zArgs)
	if err != nil || strings.TrimSpace(args) != strings.TrimSpace(m.strat[i].Args) {
		return false
	}
	m.mediaStarted = time.Now()
	m.running, m.installedArgs = m.strat[i].Name, strings.TrimSpace(args)
	Log("INFO", "zapret2: работающий nfqws2 принят без перезапуска (%s)", m.running)
	return true
}
func (m *zapret2) Exit() *Exit { return &Exit{Iface: wanIface(), Table: 0, Mark: 0x13, Queue: true} }
func (m *zapret2) Fields() []Field {
	m.tk.Lock()
	defer m.tk.Unlock()
	m.load()
	o := []Opt{{"", "(авто) подбирать"}}
	for _, s := range m.strat {
		o = append(o, Opt{s.Name, s.Name})
	}
	return []Field{fb("zapret.enabled", "zapret2 включён", "bool", "true", ""),
		fb("zapret.strategy", "Стратегия", "select", "", "В режиме «авто» агент переподбирает её сам, когда сайты перестают открываться", o...),
		fb(discordStrictKey, "Требовать проверку голоса и стрима Discord", "bool", "true", "Автоподбор и резерв требуют двух проверок одного клиента за 24 часа. Без них выберите стратегию вручную и откройте «Потоки и приложения»."),
		fb("zapret.reservePool", "Поддерживать три проверенных резерва", "bool", "false", "Проверяет запасные профили в отдельной сети на WAN через DHCP или в сети vpnguard-reserve. Нужны Playwright и Chromium. Очередь подбирает разные семейства самостоятельно. Локальная модель может уточнить приоритет."),
		fb("zapret.componentNetwork", "Метка оператора испытательной сети", "text", "", "Измените при смене оператора за тем же шлюзом. Для каждой метки хранится свой пул компонентов."),
		fb("zapret.reserveDNS", "DNS временной испытательной сети", "text", "", "IPv4-адрес. Пустое поле использует DNS из DHCP. Для заранее созданной сети настройте DNS самой сети."),
		fb("zapret.reserveVideo", "ID контрольного ролика YouTube", "text", "jNQXAC9IVRw", "11 символов после watch?v=."),
		fb(strictQueueKey, "Блокировать пакеты при отсутствии обработчика очереди", "bool", "false", "Общая очередь zapret2 для всех профилей. Затрагивает первые 9 пакетов TCP 80/443 и UDP 443. После обнаружения отказа выбор выхода определяется политикой."),
		fb("zapret.limitWgMSS", "TCP MSS 1200 для HTTPS через WG → zapret", "bool", "false", "Для новых соединений при включённом сохранении маршрута. Ограничивает размер TCP-сегмента в обоих направлениях."),
		fb("zapret.passiveDraft", "ИИ-черновик по TCP или UDP/443 без ответа", "bool", "false", "Нужны снимки потоков и привязка nDPI к YouTube или Discord. Общий лимит с клиентской пробой — одна попытка в час."),
		fb("zapret.flowDraft", "Создавать ИИ-черновик по сбоям TCP Discord", "bool", "false", "Для клиентской пробы probe_discord_draft.py. Два сбоя при исправном HTTPS-контроле, не более одной генерации в час."),
		fb("zapret.recoveryMode", "Автоподбор при сбое", "select", "any", "Действует при автоматическом выборе стратегии. Проверки выполняются на шлюзе.", Opt{"observe", "Только наблюдать"}, Opt{"any", "Если недоступна хотя бы одна цель"}, Opt{"all", "Если недоступны все цели"}),
		fb("zapret.recoveryFailures", "Проверок подряд до автоподбора", "number", "2", "От 1 до 10."),
		fb("zapret.recoveryLimit", "Автоподборов за час", "number", "3", "От 1 до 10 за скользящий час работы агента. Ручной подбор доступен отдельно."),
		fb("zapret.targets", "Сайты для проверки, через запятую", "text", zapretDefaultTargets, ""),
		fb("zapret.healthCheckMin", "Проверять сайты каждые, мин", "number", "10", "Ручная проверка и подбор запускаются сразу; загрузка JS плеера расходует трафик."),
		fb("zapret.videoCheck", "Проверять видеосервер и скорость YouTube", "bool", "true", "Скорость оценивается по JS плеера, как в Windows; минимум 1,5 Мбит/с. Это не проверка воспроизведения ролика."),
		fb("zapret.hosts", "Свои домены для zapret2", "textarea", "", "По одному в строке. Попадают в список nfqws2 и в правило маршрутов «списки zapret»"),
		fb("zapret.exclude", "Исключения", "textarea", "", "Домены, которые zapret2 не должен трогать"),
		fb("zapret.retryMin", "Повтор подбора после неудачи, мин", "number", "120", "")}
}
func (m *zapret2) Set(k, v string) error {
	if k == strictQueueKey {
		return setNetworkPolicy(k, v)
	}
	m.tk.Lock()
	defer m.tk.Unlock()
	return m.setLocked(k, v)
}
func (m *zapret2) setLocked(k, v string) error {
	switch k {
	case discordStrictKey:
		if v != "true" && v != "false" {
			return errors.New("нужно логическое значение")
		}
	case "zapret.enabled":
		if v != "true" && v != "false" {
			return errors.New("нужно логическое значение")
		}
		if v == "false" {
			if m.compareBusy || m.poolBusy || !zapretTrialMu.TryLock() {
				return errors.New("дождитесь завершения испытания zapret2")
			}
			defer zapretTrialMu.Unlock()
			if err := stopManagedUnit(zUnit); err != nil {
				return err
			}
			clearZapretPathProofs()
			if err := setConfigValues(map[string]string{k: v, "zapret.compareRequest": ""}); err != nil {
				return err
			}
			m.running = ""
			m.setSt(-1, false, "Выключен", "служба остановлена")
			return nil
		}
	case "zapret.componentNetwork":
		v = strings.TrimSpace(v)
		if len(v) > 96 {
			return errors.New("метка сети слишком длинная")
		}
	case "zapret.reserveDNS":
		v = strings.TrimSpace(v)
		if v != "" {
			ip := net.ParseIP(v)
			if ip == nil || ip.To4() == nil {
				return errors.New("нужен IPv4-адрес DNS")
			}
			v = ip.To4().String()
		}
	case "zapret.reserveVideo":
		if !validReserveVideo.MatchString(v) {
			return errors.New("нужен ID YouTube из 11 символов")
		}
	case "zapret.limitWgMSS":
		if v != "true" && v != "false" {
			return errors.New("нужно логическое значение")
		}
		if v == "true" && !cfgBool("net.pinFlows", false) {
			return errors.New("сначала включите сохранение маршрута соединений")
		}
		if err := setCfg(k, v); err != nil {
			return err
		}
		applySoon("zapret: изменение TCP MSS")
		return nil
	case "zapret.recoveryMode":
		if v != "observe" && v != "any" && v != "all" {
			return errors.New("неизвестный режим автоподбора")
		}
	case "zapret.recoveryFailures", "zapret.recoveryLimit":
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10 {
			return errors.New("допустимы целые числа от 1 до 10")
		}
	}
	values := map[string]string{k: v}
	if k == "zapret.strategy" && v == "" && cfg(k, "") != "" {
		previous := m.running
		if previous == "" {
			previous = cfg(k, "")
		}
		values["zapret.picked"] = previous
		if strategyEnabled() {
			values["zapret.compareRequest"] = time.Now().UTC().Format(time.RFC3339Nano)
		}
		m.compareNext = time.Time{}
	} else if k == "zapret.strategy" || k == "zapret.recoveryMode" && v == "observe" {
		values["zapret.compareRequest"] = ""
	}
	if err := setConfigValues(values); err != nil {
		return err
	}
	m.fails = 0
	if k == "zapret.hosts" || k == "zapret.exclude" {
		path := "/etc/vpnguard/zapret-" + strings.TrimPrefix(k, "zapret.") + ".txt"
		var err error
		if _, ok := S.(realSys); ok {
			err = saveFileWithMode(path, []byte(v+"\n"), 0o644)
		} else {
			err = S.WriteFile(path, v+"\n", 0o644)
		}
		if err != nil {
			return fmt.Errorf("настройка сохранена, запись списка доменов: %w", err)
		}
		if cfgBool("zapret.enabled", true) && active(zUnit) {
			if output, code := run("systemctl", "kill", "--signal=HUP", "--kill-who=main", zUnit); code != 0 {
				return fmt.Errorf("список сохранён, ошибка обновления %s (%d): %s", zUnit, code, strings.TrimSpace(output))
			}
			clearZapretPathProofs()
		}
		Emit("routes.changed", "zapret")
	}
	m.retryAt = time.Time{}
	m.poolNext = time.Time{}
	m.checkedAt = time.Time{}
	requestRefresh(m)
	return nil
}
func (m *zapret2) Actions() []Action {
	var presets []Opt
	for _, preset := range draftBaselines() {
		presets = append(presets, Opt{preset.Name, preset.Name})
	}
	selectedModel := localModels[0].V
	configured := aiModel()
	for _, opt := range localModels {
		if opt.V == configured {
			selectedModel = configured
			break
		}
	}
	return []Action{
		{ID: "reserve-setup", Title: "Подготовить браузер для резервов", Confirm: "Установить среду Playwright, Chromium, DHCP-клиент и зависимости на шлюзе?"},
		{ID: "ai-setup", Title: "Настроить локальный ИИ", Confirm: "При необходимости будут загружены Ollama и выбранная модель. Загрузка может занять несколько гигабайт.", Args: []Field{{Key: "model", Title: "Модель", Type: "select", Value: selectedModel, Options: localModels}}},
		{ID: "ai-draft", Title: "Создать стратегию с ИИ", Args: []Field{
			{Key: "base", Title: "Исходная стратегия", Type: "select", Value: presets[0].V, Options: presets},
			{Key: "scenario", Title: "Что проверить", Type: "select", Value: "youtube", Options: []Opt{{"youtube", "Воспроизведение YouTube"}, {"discord", "Соединение Discord Gateway"}}},
			{Key: "symptom", Title: "Наблюдение на устройстве", Type: "select", Value: "unknown", Options: []Opt{{"unknown", "Пока нет измерения"}, {"failed", "Приложение не работает, HTTPS-контроль проходит"}, {"intermittent", "Приложение периодически прерывается, HTTPS-контроль проходит"}}},
		}},
		{ID: "ai-draft-latest", Title: "Открыть последний черновик ИИ"},
		{ID: "trial", Title: "Испытать запуск профиля", Args: []Field{
			{Key: "preset", Title: "Встроенный профиль", Type: "select", Value: presets[0].V, Options: presets[:len(builtinZapretStrategies())],
				Help: "Испытание проходит в отдельной сети Linux."},
			{Key: "mode", Title: "Что проверить", Type: "select", Value: "http",
				Options: []Opt{{"http", "Запуск и локальный HTTP-обмен"}, {"startup", "Только запуск"}}},
		}},
		{ID: "pick", Title: "Подобрать стратегию", Confirm: "В режиме авто проверим сайты и выбранные сетевые этапы. При отсутствии первого профиля с допуском запустится общая проверка без переключения. Начать?"},
		{ID: "check", Title: "Проверить сайты сейчас"},
		{ID: "add", Title: "Добавить стратегию", Args: []Field{{Key: "name", Title: "Название", Type: "text"}, {Key: "args", Title: "Параметры nfqws2", Type: "textarea"}}},
		{ID: "restart", Title: "Перезапустить nfqws2"}}
}
func (m *zapret2) Do(id string, a map[string]string) (string, error) {
	if id == "ai-setup" {
		return setupLocalAI(a["model"])
	}
	if id == "trial" {
		return trialZapretPreset(a["preset"], a["mode"])
	}
	m.tk.Lock()
	defer m.tk.Unlock()
	if !cfgBool("zapret.enabled", true) && id != "add" {
		return "", errors.New("сначала включите zapret2")
	}
	m.load()
	if id == "reserve-setup" && !strategyEnabled() {
		return "", errStrategyModule
	}
	if id == "reserve-setup" {
		return m.installReserveBrowser()
	}
	i := m.index(a["row"])
	switch id {
	case "pick":
		return m.requestComparison()
	case "check":
		check := m.check()
		return check.summary(), nil
	case "restart":
		if output, code := run("systemctl", "restart", zUnit); code != 0 {
			return "", fmt.Errorf("ошибка перезапуска %s (%d): %s", zUnit, code, strings.TrimSpace(output))
		}
		m.mediaStarted = time.Now()
		m.mediaPending = discordSession{}
		return "nfqws2 перезапущен", nil
	case "add":
		n, args := strings.TrimSpace(a["name"]), strings.TrimSpace(a["args"])
		if n == "" || args == "" {
			return "", errors.New("заполните название и параметры")
		}
		if m.index(n) >= 0 {
			return "", errors.New("стратегия с таким названием уже есть")
		}
		if !strings.Contains(args, "--qnum=") {
			args = "--qnum=200 " + args
		}
		next := append(slices.Clone(m.strat), zStrategy{Name: n, Args: args})
		if err := saveJSON("zapret2.json", next); err != nil {
			return "", err
		}
		m.strat = next
		return "Стратегия добавлена", nil
	case "select":
		if i < 0 {
			return "", errors.New("стратегия не найдена")
		}
		return "Выбрана стратегия «" + a["row"] + "»", m.setLocked("zapret.strategy", a["row"])
	case "reset-discord":
		if i < 0 {
			return "", errors.New("стратегия не найдена")
		}
		return "Проверки Discord сброшены", m.saveMediaLocked(i, nil)
	case "delete":
		if i < 0 || len(m.strat) < 2 {
			return "", errors.New("нельзя удалить последнюю стратегию")
		}
		next := slices.Delete(slices.Clone(m.strat), i, i+1)
		if err := saveJSON("zapret2.json", next); err != nil {
			return "", err
		}
		m.strat = next
		return "Стратегия удалена", nil
	}
	return "", errors.New("неизвестное действие")
}
func (m *zapret2) Tables() []Table {
	m.tk.Lock()
	defer m.tk.Unlock()
	m.load()
	reports := map[string]*strategyReport{}
	var rows [][]string
	slots := m.reserveIndices(m.index(m.running))
	network, now := m.mediaNetwork(), time.Now()
	for i, s := range m.strat {
		reports[s.Name] = s.Report
		st := ""
		for slot, id := range slots {
			if id == i {
				st = fmt.Sprintf("резерв %d", slot+1)
			}
		}
		if s.Name == m.running {
			st = "запущена"
		}
		working := s.workingLabel(m.poolKey(s.Args), len(m.targets()), time.Now())
		if !s.mediaAllowed(network, now) {
			working = "Нет допуска к автоподбору · Discord"
		}
		rows = append(rows, []string{s.Name, s.Args, s.Last, st, working, s.mediaSummary(network, now)})
	}
	return []Table{{Title: "Стратегии", StrategyReports: reports, Note: strings.TrimSpace(m.queueStatus + " " + m.compareStatus + " " + m.poolNote(m.index(m.running))), Cols: []string{"Название", "Параметры nfqws2", "Последний подбор", "Состояние", "Проверка", "Проверки Discord"}, Rows: rows,
		Actions: []Action{{ID: "select", Title: "Выбрать"}, {ID: "reset-discord", Title: "Сбросить проверки Discord", Danger: true, Confirm: "Отозвать подтверждение голоса и стрима для этой стратегии?"}, {ID: "delete", Title: "Удалить", Danger: true, Confirm: "Удалить стратегию?"}}}, m.draftTable(), aiSetupTable(), reserveRecoveryTable(), m.poolTestTable(), m.armTable()}
}
func (m *zapret2) Checks() []Check {
	return []Check{
		{ID: "zapret.unit", Title: "Служба nfqws2 работает", FixTitle: "Перезапустить",
			Run: func() Finding {
				return Finding{OK: cfg("zapret.enabled", "true") != "true" || active(zUnit), Text: zUnit}
			},
			Fix: func() (string, error) {
				return m.Do("restart", nil)
			}},
		{ID: "zapret.sites", Title: "Сайты открываются напрямую через zapret2", FixTitle: "Переподобрать стратегию",
			Run: func() Finding {
				m.tk.Lock()
				defer m.tk.Unlock()
				check := m.check()
				if check.setupError != "" {
					return Finding{SkipFix: true, Text: check.setupError, Report: []string{check.setupError}, Hint: "Проверьте условия запуска теста на шлюзе"}
				}
				return Finding{OK: check.passed == check.total, Text: check.summary(), Report: check.report, Hint: "Подробности по каждой цели есть в отчёте проверки"}
			},
			Fix: func() (string, error) {
				m.tk.Lock()
				defer m.tk.Unlock()
				return m.requestComparison()
			}},
	}
}

func (s zStrategy) workingLabel(key string, total int, now time.Time) string {
	if s.FailureSince == 0 {
		if p := s.Proof; p != nil && p.Key == key && p.Passed && !p.Checked.After(now) && now.Sub(p.Checked) < 24*time.Hour {
			return "Рабочая · резерв проверен"
		}
		if r := s.Report; r != nil && (r.Key == "" || r.Key == key) && len(r.History) > 0 && len(r.History[0]) == 2 && total > 0 && gatewayScore(r.History[0][1], total) == total {
			at, err := time.Parse(time.RFC3339, r.History[0][0])
			if err == nil && !at.After(now) && now.Sub(at) < 24*time.Hour {
				return "Рабочая · все цели доступны"
			}
		}
	}
	return "Нет подтверждения"
}
