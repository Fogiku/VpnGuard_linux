package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

const strategyModuleKey = "strategies.enabled"

var errStrategyModule = errors.New("включите «Поиск и тестирование стратегий» в управлении модулями")

func strategyEnabled() bool { return cfgBool(strategyModuleKey, true) }

// The lab shares the single isolated trial slot with the reserve and recovery
// workers. Its state and the strategy catalogue are protected by zapret2.tk.
type strategyLab struct {
	base
	cancel      context.CancelFunc
	discordMode bool
	jointPlan   screenPlan
	advice      bool
	generated   map[string]string
	rejected    map[string]zStrategy
}

func init()                        { Register(&strategyLab{}) }
func (*strategyLab) ID() string    { return "strategies" }
func (*strategyLab) Name() string  { return "Поиск и тестирование стратегий" }
func (*strategyLab) Color() string { return "#14a49b" }
func (*strategyLab) Order() int    { return 31 }
func (*strategyLab) NoPage() bool  { return true }
func (*strategyLab) Aux() bool     { return true }
func (l *strategyLab) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{l.ID(), l.Name(), l.ID(), strategyModuleKey, "", true, false}}
}

func (l *strategyLab) Set(key, value string) error {
	if value != "true" && value != "false" {
		return errNoField
	}
	z := mod("zapret").(*zapret2)
	z.tk.Lock()
	defer z.tk.Unlock()
	if key != strategyModuleKey {
		return l.setScreenField(z, key, value)
	}
	if (value == "true") == strategyEnabled() {
		return nil
	}
	if value == "false" && l.cancel == nil {
		if z.compareBusy || z.poolSetupBusy || z.poolBusy || !zapretTrialMu.TryLock() {
			return errors.New("дождитесь завершения испытания zapret2")
		}
		defer zapretTrialMu.Unlock()
	}
	if err := setConfigValues(map[string]string{key: value, "zapret.compareRequest": ""}); err != nil {
		return err
	}
	if l.cancel != nil {
		l.cancel()
	}
	if value == "true" {
		l.setSt(0, false, "Готов к проверке", "")
	} else {
		l.setSt(-1, false, "Отключён", "")
	}
	return nil
}

func (l *strategyLab) Tick() {
	z := mod("zapret").(*zapret2)
	z.tk.Lock()
	defer z.tk.Unlock()
	if !strategyEnabled() || l.cancel != nil {
		return
	}
	if !cfgBool("zapret.enabled", true) {
		l.setSt(1, false, "Ожидание zapret2", "Включите выход zapret2")
		return
	}
	if st := l.Status(); st.State == "" || st.Level < 0 || st.State == "Ожидание zapret2" {
		l.setSt(0, false, "Готов к проверке", "")
	}
	if Sim || !cfgBool("zapret.reservePool", false) || z.running == "" || z.nfqDiagnosticPressure(time.Now()) || zapretQueueOwner() == "" || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return
	}
	z.maintainPool(z.index(z.running))
}

type strategyScreen struct {
	Playback          bool `json:",omitempty"`
	Plan              screenPlan
	SiteOK, SiteTotal int
	Revision          string
	At                time.Time
	Sample            *strategySample
	Detail            string
}

func (p zStrategy) screenResult(network string, now time.Time) *strategyScreen {
	r := p.Screen
	if r == nil || !recentMedia(r.At, now) || r.Revision != p.mediaRevision(network) {
		return nil
	}
	return r
}

func screenCandidates(profiles []zStrategy, name string) []zStrategy {
	var list []zStrategy
	seen := map[string]bool{}
	for _, p := range profiles {
		if (name != "" && p.Name != name) || !eligiblePoolArgs(p.Args) || seen[p.Args] {
			continue
		}
		seen[p.Args] = true
		list = append(list, p)
	}
	return list
}

func (l *strategyLab) Actions() []Action {
	z := mod("zapret").(*zapret2)
	z.tk.Lock()
	defer z.tk.Unlock()
	if l.cancel != nil {
		return []Action{{ID: "cancel", Title: "Остановить сетевую проверку"}}
	}
	z.load()
	options := []Opt{{"", "Все совместимые кандидаты"}}
	for _, p := range screenCandidates(z.strat, "") {
		options = append(options, Opt{p.Name, p.Name})
	}
	return []Action{{ID: "screen", Title: "Общая проверка кандидатов",
		Confirm: currentScreenPlan().estimate() + " Рабочий маршрут не изменится.",
		Args:    []Field{{Key: "candidate", Title: "Кандидат", Type: "select", Options: options}, {Key: "force", Title: "Повторить свежие замеры и продолжить при общей ошибке HTTP/3", Type: "bool", Value: "false"}}}, discordSearchAction(), jointAction()}
}

func (l *strategyLab) Do(id string, args map[string]string) (string, error) {
	z := mod("zapret").(*zapret2)
	z.tk.Lock()
	defer z.tk.Unlock()
	if !strategyEnabled() {
		return "", errStrategyModule
	}
	if id == "cancel" {
		if l.cancel != nil {
			l.cancel()
			l.setSt(1, false, "Остановка проверки", "Ожидание очистки испытательной сети")
		}
		return "Запрошена остановка проверки", nil
	}
	if id != "screen" && id != "discord-search" && id != "joint" {
		return "", errors.New("неизвестное действие")
	}
	if !cfgBool("zapret.enabled", true) {
		return "", errors.New("сначала включите zapret2")
	}
	if id == "joint" {
		if l.cancel != nil {
			return "Уже выполняется проверка · " + l.Status().State, nil
		}
		mode := "joint"
		if args["playback"] != "false" {
			mode = "joint-browser"
		}
		l.advice = args["advice"] == "true"
		return l.queueSearch(z, "", args["force"] == "true", mode)
	}
	if id == "discord-search" {
		other := args["other"]
		if other != "saved" && !slices.Contains(tlsOptions, other) {
			return "", errors.New("выберите основу поиска")
		}
		return l.queueSearch(z, "", args["force"] == "true", other)
	}
	return l.enqueueLocked(z, args["candidate"], args["force"] == "true")
}

// Admission and reservation are separate. A waiting request has priority
// over new pool jobs but never owns or releases another worker's slot.
func (l *strategyLab) enqueueLocked(z *zapret2, name string, force bool) (string, error) {
	return l.queueSearch(z, name, force, "")
}

func (l *strategyLab) queueSearch(z *zapret2, name string, force bool, other string) (string, error) {
	if Sim {
		return "", errors.New("сетевая проверка доступна на шлюзе Linux")
	}
	if l.cancel != nil {
		return "Уже выполняется проверка · " + l.Status().State, nil
	}
	if z.stopping.Load() {
		return "", errors.New("агент останавливается")
	}
	if err := requireNoNetplanChange(); err != nil {
		return "", err
	}
	if err := requireNoRelease(); err != nil {
		return "", err
	}
	z.load()
	plan := currentScreenPlan()
	profiles := screenCandidates(z.strat, name)
	var generated map[string]string
	joint := other == "joint" || other == "joint-browser"
	l.jointPlan = 0
	if joint {
		plan = discordSearchPlan | screenJoint
		if other == "joint-browser" {
			plan |= screenPlayback
		}
		l.jointPlan = plan
		generated = map[string]string{}
	} else if other != "" {
		plan = discordSearchPlan
		profiles, generated = discordCandidates(z.strat, other)
	}
	if plan == 0 {
		return "", errors.New("выберите этапы общей проверки")
	}
	if plan&screenSites != 0 && len(screenTargets(plan)) == 0 {
		return "", errors.New("укажите сайты в настройках zapret2")
	}
	if !joint && len(profiles) == 0 {
		return "", errors.New("нет совместимых кандидатов для изолированной проверки")
	}
	ctx, cancel := context.WithCancel(workers.Context())
	l.cancel = cancel
	l.discordMode, l.generated = other != "" && !joint, generated
	z.screenWaiting = true
	network := z.mediaNetwork()
	size := fmt.Sprint(len(profiles))
	if joint {
		size = "до 6"
	}
	l.setSt(0, false, "Запрос в очереди", "Профилей · "+size)
	if !workers.Go(func() {
		defer cancel()
		if !l.awaitSlot(ctx, z, network, plan) {
			return
		}
		l.screen(ctx, z, profiles, network, plan, force, runStrategyScreen)
	}) {
		cancel()
		l.cancel = nil
		z.screenWaiting = false
		l.setSt(1, false, "Проверка отменена", "Агент останавливается")
		return "", errors.New("агент останавливается")
	}
	return fmt.Sprintf("%s · в очереди профилей %s", l.searchTitle(), size), nil
}

func (l *strategyLab) searchTitle() string {
	if l.jointPlan != 0 {
		return "Совместный поиск"
	}
	if l.discordMode {
		return "Поиск для Discord"
	}
	return "Общая проверка"
}

func (l *strategyLab) matchesPlan(plan screenPlan) bool {
	if l.jointPlan != 0 {
		return plan == l.jointPlan
	}
	if l.discordMode {
		return plan == discordSearchPlan
	}
	return plan == currentScreenPlan()
}

func (l *strategyLab) awaitSlot(ctx context.Context, z *zapret2, network string, plan screenPlan) bool {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		z.tk.Lock()
		if ctx.Err() != nil || z.stopping.Load() || !strategyEnabled() || !cfgBool("zapret.enabled", true) || network != z.mediaNetwork() || !l.matchesPlan(plan) || requireNoNetplanChange() != nil || requireNoRelease() != nil {
			l.cancel = nil
			z.screenWaiting = false
			l.setSt(1, false, "Запрос снят с очереди", "Отмена или изменение условий проверки")
			z.tk.Unlock()
			return false
		}
		var why string
		switch {
		case z.compareBusy:
			why = "Идёт сравнение стратегий"
		case z.poolSetupBusy:
			why = "Подготавливается браузер"
		case z.poolBusy:
			why = "Идёт проверка резерва или приложения"
		case !zapretTrialMu.TryLock():
			why = "Идёт испытание профиля"
		default:
			z.screenWaiting = false
			z.poolBusy = true
			z.tk.Unlock()
			return true
		}
		l.setSt(0, false, l.searchTitle()+" в очереди", why+". Запуск после её завершения.")
		z.tk.Unlock()
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func runStrategyScreen(ctx context.Context, p zStrategy, plan screenPlan) isolatedResult {
	if plan&screenSites != 0 {
		return candidateProbe(ctx, p.Args, screenTargets(plan), cfg("zapret.reserveVideo", "jNQXAC9IVRw"), "", plan)
	}
	parent, err := os.Readlink("/proc/self/ns/net")
	exe, exeErr := os.Executable()
	if err != nil || exeErr != nil {
		return isolatedResult{Detail: "Не удалось определить окружение агента"}
	}
	job := map[string]any{"parent": parent, "exe": exe, "args": strings.Fields(p.Args), "networkScreen": true, "compare": true, "video": "jNQXAC9IVRw"}
	plan.bind(job)
	return runIsolatedReserveJobContext(ctx, job, 150*time.Second)
}

func (l *strategyLab) screen(ctx context.Context, z *zapret2, profiles []zStrategy, network string, plan screenPlan, force bool, probe func(context.Context, zStrategy, screenPlan) isolatedResult) {
	defer func() {
		z.tk.Lock()
		defer z.tk.Unlock()
		z.poolBusy = false
		l.cancel = nil
		zapretTrialMu.Unlock()
		if cfg("zapret.compareRequest", "") != "" {
			requestRefresh(z)
		}
	}()
	if l.jointPlan != 0 {
		l.jointRun(ctx, z, network, plan, force, probe)
		return
	}
	if !force && len(profiles) > 1 && plan&loadBits != 0 && readSearchHistory(network, time.Now()).loadPause(plan, time.Now()) {
		l.setSt(1, false, "Пауза HTTP/3", loadPauseNote)
		return
	}
	passed, cached := 0, 0
	for n, p := range profiles {
		z.tk.Lock()
		i := z.index(p.Name)
		if !l.validSearch(ctx, z, p, network, plan) {
			z.tk.Unlock()
			l.setSt(1, false, "Проверка остановлена", "Изменились условия или запрошена остановка")
			return
		}
		if !force && i >= 0 && z.strat[i].cachedScreen(network, plan, time.Now()) {
			passed++
			cached++
			z.tk.Unlock()
			continue
		}
		l.setSt(0, false, fmt.Sprintf("%s · %d из %d", l.searchTitle(), n+1, len(profiles)), p.Name)
		z.tk.Unlock()
		result := probe(ctx, p, plan)
		z.tk.Lock()
		err := l.storeScreen(ctx, z, p, network, plan, result)
		if err == nil {
			source, why := "lab", "Проверка выбранных этапов без изменения маршрута"
			if l.discordMode {
				source, why = "discord", "Контроль Discord и сайтов при неизменных параметрах профиля"
			}
			err = rememberSearch(network, observeSearch(p, source, plan, result, screenTargets(plan), why, time.Now()), "")
		}
		if index := z.index(p.Name); err == nil && index >= 0 && z.strat[index].Screen.good() {
			passed++
		}
		z.tk.Unlock()
		if err != nil {
			if ctx.Err() != nil {
				l.setSt(0, false, "Проверка отменена", "Завершённые замеры сохранены")
				return
			}
			l.setSt(1, false, "Проверка остановлена", err.Error())
			return
		}
		if len(profiles) > 1 && z.controlLoad(ctx, network, plan, func(ctx context.Context, p screenPlan) isolatedResult {
			l.setSt(0, false, "Контроль HTTP/3", "Три профиля без успешных загрузок. Проверяется Cloudflare без обработки.")
			return directLoad(ctx, p)
		}) && !force {
			l.setSt(1, false, "Пауза HTTP/3", loadPauseNote)
			return
		}

	}
	l.setSt(0, false, l.searchTitle()+" · завершено", fmt.Sprintf("Выбранные этапы прошли %d из %d. Повторно использовано замеров · %d. Голос и стрим подтверждаются отдельно.", passed, len(profiles), cached))
}

func (l *strategyLab) matchesCandidate(z *zapret2, p zStrategy, i int) bool {
	if i >= 0 {
		return z.strat[i].Args == p.Args
	}
	return p.Args != "" && l.generated[p.Name] == p.Args && (l.discordMode && serviceNames[p.Args] == p.Name || l.jointPlan != 0 && jointNames[p.Args] == p.Name)
}

func (l *strategyLab) validSearch(ctx context.Context, z *zapret2, p zStrategy, network string, plan screenPlan) bool {
	i := z.index(p.Name)
	return !(ctx.Err() != nil || !strategyEnabled() || !cfgBool("zapret.enabled", true) || z.stopping.Load() || !l.matchesPlan(plan) || !l.matchesCandidate(z, p, i) || network != z.mediaNetwork() || requireNoNetplanChange() != nil || requireNoRelease() != nil)
}

func (l *strategyLab) storeScreen(ctx context.Context, z *zapret2, p zStrategy, network string, plan screenPlan, result isolatedResult) error {
	i := z.index(p.Name)
	if !l.validSearch(ctx, z, p, network, plan) {
		return errors.New("результат отменён или изменились условия проверки")
	}
	report := newScreenReport(p, network, plan, result, screenTargets(plan))
	next := slices.Clone(z.strat)
	if i < 0 {
		if !report.good() {
			if l.rejected == nil {
				l.rejected = map[string]zStrategy{}
			}
			p.Screen = report
			l.rejected[p.Name] = p
			return nil
		}
		if slices.ContainsFunc(next, func(s zStrategy) bool { return s.Args == p.Args }) {
			return errors.New("вариант уже сохранён под другим именем")
		}
		i = len(next)
		next = append(next, zStrategy{Name: p.Name, Args: p.Args})
	}
	next[i].Screen = report
	if err := saveJSON("zapret2.json", next); err != nil {
		return err
	}
	delete(l.rejected, p.Name)
	z.strat = next
	return nil
}

// Only count current nDPI observations with an unambiguous flow generation.
// A pin denotes the intended egress, not the quality of a voice or video call.
func discordTrafficNote(view *flowModule) string {
	if !cfgBool("flows.dpiEnabled", false) || view.truncated || view.at.IsZero() || time.Since(view.at) > time.Minute || view.events == nil {
		return "Для наблюдения включите снимки, события соединений и nDPI в разделе «Потоки и приложения»."
	}
	labels := view.snapshotLabels()
	var pinned, other, unknown, replied int
	for _, row := range view.rows {
		if row.ConntrackID == nil || row.Protocol != "udp" || row.GatewayProcess != "" {
			continue
		}
		label := labels[dpiKey(row)]
		if dpiServiceName(label.Flow.Application) != "Discord" || label.handshakeApp != "" && label.handshakeApp != "Discord" {
			continue
		}
		switch pin := flowPinLabel(row.Mark, view.resources); pin {
		case "zapret":
			pinned++
		case "—":
			unknown++
		default:
			if strings.HasPrefix(pin, "0x") {
				unknown++
			} else {
				other++
			}
		}
		if row.SeenReply != nil && *row.SeenReply {
			replied++
		}
	}
	return fmt.Sprintf("nDPI · UDP Discord в текущем снимке %d, с ответом %d. Закреплено за zapret2 %d, за другим выходом %d, без известной метки %d.", pinned+other+unknown, replied, pinned, other, unknown)
}

func (l *strategyLab) Tables() []Table {
	note := discordTrafficNote(flowsMod.pageSnapshot())
	z := mod("zapret").(*zapret2)
	z.tk.Lock()
	defer z.tk.Unlock()
	z.load()
	network, now := z.mediaNetwork(), time.Now()
	table := Table{Title: "Предварительные результаты", Cols: []string{"Стратегия", "Итог", "Discord без входа", "Замер UTC", "Сеть"}, Empty: "Проверки ещё не запускались или результаты старше 24 часов."}
	selected := currentScreenPlan()
	profiles := slices.Clone(z.strat)
	for _, p := range l.rejected {
		if z.index(p.Name) < 0 {
			profiles = append(profiles, p)
		}
	}
	table.Note = strings.TrimSpace(screenSummary(profiles, network, now) + " " + note)
	for _, p := range profiles {
		r := p.screenResult(network, now)
		if r == nil || r.Plan == 0 {
			continue
		}
		state := "Нет замера"
		if (r.Plan&screenNetwork == 0 || r.Sample != nil) && (r.Plan&screenSites == 0 || r.SiteTotal > 0) {
			state = "Не пройдена"
			if r.good() {
				state = "Готова к ручной проверке"
			}
		}
		if r.Plan&screenJoint != 0 {
			state += " · совместный"
		} else if r.Plan == discordSearchPlan {
			state += " · Discord"
		} else if r.Plan != selected {
			state += " · другой состав"
		}
		table.Rows = append(table.Rows, []string{p.Name, state, r.discordLabel(), r.At.Format("02.01 15:04"), r.Detail})
	}
	slices.SortStableFunc(table.Rows, func(a, b []string) int {
		if a[1] != b[1] {
			return strings.Compare(a[1], b[1])
		}
		return strings.Compare(a[0], b[0])
	})
	return append([]Table{table}, analysisTables(readSearchHistory(network, now))...)
}
