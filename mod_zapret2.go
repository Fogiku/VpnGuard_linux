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
)

type strategyReport struct {
	Key     string `json:",omitempty"`
	Sites   [][]string
	History [][]string
}

type zStrategy struct {
	Report           *strategyReport `json:",omitempty"`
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
	var probes sync.WaitGroup
	slots := make(chan struct{}, 3)
	for i, target := range targets {
		probes.Add(1)
		go func(i int, target string) {
			defer probes.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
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
		}(i, target)
	}
	probes.Wait()
	if m.stopping.Load() {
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

// pick — подбор: по очереди запускает каждую стратегию и считает открывшиеся сайты.
func (m *zapret2) pick() bool {
	m.busy("подбор стратегии")
	defer m.busy("")
	m.probeMu.Lock()
	reason := probeResourcesAvailable()
	m.probeMu.Unlock()
	if reason != "" {
		m.startErr = reason
		return false
	}
	previous := m.index(m.running)
	var expired []string
	defer func() { m.pruneExpired(expired) }()
	scores := make([]int, len(m.strat))
	for i := range m.strat {
		if !m.apply(i) {
			m.invalidateProof(i)
			m.strat[i].Last = m.startErr
			continue
		}
		zapretWait(time.Duration(cfgInt("zapret.settleMs", 300)) * time.Millisecond)
		check := m.check()
		if check.setupError != "" {
			if previous >= 0 && previous != i {
				m.apply(previous)
			}
			m.startErr = check.setupError
			return false
		}
		if check.total > 0 && active(zUnit) && m.strat[i].failureExpired(m.poolKey(m.strat[i].Args), check.passed == check.total, time.Now()) {
			expired = append(expired, m.strat[i].Name)
		}
		n := check.passed
		if n < check.total {
			m.invalidateProof(i)
		}
		m.strat[i].Last = check.summary()
		scores[i] = n
	}
	if err := saveJSON("zapret2.json", m.strat); err != nil && allow("zapret.results.write", 1, time.Minute) {
		Log("ERROR", "zapret2: не удалось сохранить результаты проверки: %v", err)
	}
	best := bestCheckedProfile(scores, previous)
	if best < 0 {
		Decide("ERROR", "zapret2: ни одна стратегия не открывает сайты → выход отключён, трафик уйдёт на резерв; повтор через %d мин", cfgInt("zapret.retryMin", 120))
		m.retryAt = time.Now().Add(time.Duration(cfgInt("zapret.retryMin", 120)) * time.Minute)
		run("systemctl", "stop", zUnit)
		return false
	}
	var verified siteCheck
	for best >= 0 {
		if m.apply(best) {
			zapretWait(time.Duration(cfgInt("zapret.settleMs", 300)) * time.Millisecond)
			verified = m.check()
			if verified.setupError != "" {
				break
			}
			if verified.total > 0 && active(zUnit) && m.strat[best].failureExpired(m.poolKey(m.strat[best].Args), verified.passed == verified.total, time.Now()) {
				expired = append(expired, m.strat[best].Name)
			}
			m.strat[best].Last = verified.summary()
			scores[best] = min(scores[best], verified.passed)
			if !active(zUnit) {
				scores[best] = 0
			}
		} else {
			scores[best] = 0
			m.strat[best].Last = m.startErr
		}
		if scores[best] < len(m.targets()) {
			m.invalidateProof(best)
		}
		next := bestCheckedProfile(scores, previous)
		if next == best {
			break
		}
		best = next
	}
	if err := saveJSON("zapret2.json", m.strat); err != nil && allow("zapret.results.write", 1, time.Minute) {
		Log("ERROR", "zapret2: не удалось сохранить результаты проверки: %v", err)
	}
	if best < 0 || verified.setupError != "" {
		message := "Ни одна стратегия не подтвердила доступность при повторной проверке"
		if verified.setupError != "" {
			message = verified.setupError
		}
		if previous >= 0 && m.running != m.strat[previous].Name {
			m.apply(previous)
		}
		m.startErr = message
		return false
	}
	if err := setCfg("zapret.picked", m.strat[best].Name); err != nil {
		if previous >= 0 && previous != best {
			m.apply(previous)
		}
		m.startErr = err.Error()
		return false
	}
	m.checkedAt = time.Now()
	m.recordHealth(verified, "Профиль выбран после повторной проверки")
	Decide("INFO", "zapret2: подобрана стратегия «%s» (%s сайтов)", m.strat[best].Name, m.strat[best].Last)
	return true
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
	mode := cfg("zapret.recoveryMode", "any")
	if mode != "observe" && time.Now().Before(m.retryAt) {
		m.setSt(2, false, "Нет рабочей стратегии", "повторный подбор в "+m.retryAt.Format("15:04"))
		return
	}
	i := m.index(m.want())
	if i < 0 {
		if mode == "observe" || cfg("zapret.strategy", "") != "" {
			m.setSt(1, false, "Требуется выбор стратегии", "Выберите стратегию или запустите подбор вручную")
			return
		}
		if !allow("zapret.pick", cfgInt("zapret.recoveryLimit", 3), time.Hour) {
			m.setSt(1, false, "Достигнут лимит автоподбора", "Следующая попытка после освобождения часового лимита")
			return
		}
		if !m.pick() {
			if m.startErr != "" {
				m.setSt(2, false, "Ошибка запуска или проверки", m.startErr)
			} else {
				m.setSt(2, false, "Нет рабочей стратегии", "ни одна стратегия не открыла сайты")
			}
			return
		}
	} else if m.adoptRunning(i) {
		// Агент перезапущен, но рабочий nfqws2 с этими параметрами уже запущен.
	} else if !active(zUnit) || m.running != m.strat[i].Name {
		if !m.apply(i) {
			m.setSt(2, false, "nfqws2 не запущен", m.startErr)
			return
		}
	}
	m.reviewScopedProfiles(time.Now())
	if request := cfg("zapret.compareRequest", ""); request != "" && cfg("zapret.strategy", "") == "" {
		m.startComparison(request)
		return
	}
	if zapretAdaptiveRecovery.Swap(false) && allow("zapret.adaptive.pool", 1, 5*time.Minute) {
		m.poolNext = time.Time{}
		m.poolAdaptive = true
	}
	m.maintainPool(m.index(m.running))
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
	if cfgBool("zapret.reservePool", false) {
		m.recheckArms(check)
	}
	due := m.recoveryDue(mode, check)
	if !due {
		m.recordHealth(check, m.recoveryWait(mode))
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
	m.recoverReserve(check)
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
		fb("zapret.reservePool", "Поддерживать три проверенных резерва", "bool", "false", "Проверяет запасные профили в отдельной сети на WAN через DHCP или в сети vpnguard-reserve. Нужны Playwright и Chromium. Очередь подбирает разные семейства самостоятельно. Локальная модель может уточнить приоритет."),
		fb("zapret.componentNetwork", "Метка оператора испытательной сети", "text", "", "Измените при смене оператора за тем же шлюзом. Для каждой метки хранится свой пул компонентов."),
		fb("zapret.reserveDNS", "DNS временной испытательной сети", "text", "", "IPv4-адрес. Пустое поле использует DNS из DHCP. Для заранее созданной сети настройте DNS самой сети."),
		fb("zapret.reserveVideo", "ID контрольного ролика YouTube", "text", "jNQXAC9IVRw", "11 символов после watch?v=."),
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
	m.tk.Lock()
	defer m.tk.Unlock()
	return m.setLocked(k, v)
}
func (m *zapret2) setLocked(k, v string) error {
	switch k {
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
		values["zapret.compareRequest"] = time.Now().UTC().Format(time.RFC3339Nano)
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
		{ID: "pick", Title: "Подобрать стратегию", Confirm: "В режиме авто действующий профиль работает до выбора победителя. При ручном выборе подбор временно переключает профили. Начать?"},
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
	if id == "reserve-setup" {
		return m.installReserveBrowser()
	}
	i := m.index(a["row"])
	switch id {
	case "pick":
		if cfg("zapret.strategy", "") == "" && m.index(m.running) >= 0 {
			if err := setConfigValues(map[string]string{"zapret.picked": m.running, "zapret.compareRequest": time.Now().UTC().Format(time.RFC3339Nano)}); err != nil {
				return "", err
			}
			m.compareNext = time.Time{}
			m.startComparison(cfg("zapret.compareRequest", ""))
			return "Запрошено сравнение с сохранением действующей стратегии", nil
		}
		workers.Go(func() {
			m.tk.Lock()
			if cfgBool("zapret.enabled", true) {
				m.retryAt = time.Time{}
				m.pick()
			}
			m.tk.Unlock()
			refreshAfterJob(m)
		})
		return "Подбор запущен, результаты появятся в таблице", nil
	case "check":
		check := m.check()
		return check.summary(), nil
	case "restart":
		if output, code := run("systemctl", "restart", zUnit); code != 0 {
			return "", fmt.Errorf("ошибка перезапуска %s (%d): %s", zUnit, code, strings.TrimSpace(output))
		}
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
		rows = append(rows, []string{s.Name, s.Args, s.Last, st, working})
	}
	return []Table{{Title: "Стратегии", StrategyReports: reports, Note: strings.TrimSpace(m.compareStatus + " " + m.poolNote(m.index(m.running))), Cols: []string{"Название", "Параметры nfqws2", "Последний подбор", "Состояние", "Проверка"}, Rows: rows,
		Actions: []Action{{ID: "select", Title: "Выбрать"}, {ID: "delete", Title: "Удалить", Danger: true, Confirm: "Удалить стратегию?"}}}, m.draftTable(), aiSetupTable(), reserveRecoveryTable(), m.poolTestTable(), m.armTable()}
}
func (m *zapret2) Checks() []Check {
	return []Check{
		{ID: "zapret.unit", Title: "Служба nfqws2 работает", FixTitle: "Перезапустить",
			Run: func() Finding {
				return Finding{OK: cfg("zapret.enabled", "true") != "true" || active(zUnit), Text: zUnit}
			},
			Fix: func() (string, error) {
				run("systemctl", "restart", zUnit)
				return "служба перезапущена", nil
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
				m.retryAt = time.Time{}
				if m.pick() {
					return "подобрана стратегия «" + m.running + "»", nil
				}
				return "", errors.New("ни одна стратегия не подошла")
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
