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
	cancel context.CancelFunc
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
		Args:    []Field{{Key: "candidate", Title: "Кандидат", Type: "select", Options: options}, {Key: "force", Title: "Повторить успешные замеры за последние 10 минут", Type: "bool", Value: "false"}}}}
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
	if id != "screen" {
		return "", errors.New("неизвестное действие")
	}
	if !cfgBool("zapret.enabled", true) {
		return "", errors.New("сначала включите zapret2")
	}
	return l.enqueueLocked(z, args["candidate"], args["force"] == "true")
}

// Admission and reservation are separate. A waiting request has priority
// over new pool jobs but never owns or releases another worker's slot.
func (l *strategyLab) enqueueLocked(z *zapret2, name string, force bool) (string, error) {
	if Sim {
		return "", errors.New("сетевая проверка доступна на шлюзе Linux")
	}
	if l.cancel != nil {
		return "Уже запрошена общая проверка · " + l.Status().State, nil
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
	if plan == 0 {
		return "", errors.New("выберите этапы общей проверки")
	}
	if plan&screenSites != 0 && len(z.targets()) == 0 {
		return "", errors.New("укажите сайты в настройках zapret2")
	}
	profiles := screenCandidates(z.strat, name)
	if len(profiles) == 0 {
		return "", errors.New("нет совместимых кандидатов для изолированной проверки")
	}
	ctx, cancel := context.WithCancel(workers.Context())
	l.cancel = cancel
	z.screenWaiting = true
	network := z.mediaNetwork()
	l.setSt(0, false, "Запрос в очереди", "Профилей · "+fmt.Sprint(len(profiles)))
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
	return fmt.Sprintf("Общая проверка добавлена в очередь · профилей %d", len(profiles)), nil
}

func (l *strategyLab) awaitSlot(ctx context.Context, z *zapret2, network string, plan screenPlan) bool {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		z.tk.Lock()
		if ctx.Err() != nil || z.stopping.Load() || !strategyEnabled() || !cfgBool("zapret.enabled", true) || network != z.mediaNetwork() || plan != currentScreenPlan() || requireNoNetplanChange() != nil || requireNoRelease() != nil {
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
		l.setSt(0, false, "Общая проверка в очереди", why+". Запуск после её завершения.")
		z.tk.Unlock()
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func runStrategyScreen(ctx context.Context, p zStrategy, plan screenPlan) isolatedResult {
	if plan&screenSites != 0 {
		return candidateProbe(ctx, p.Args, (&zapret2{}).targets(), cfg("zapret.reserveVideo", "jNQXAC9IVRw"), "", plan)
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
	passed, cached := 0, 0
	for n, p := range profiles {
		z.tk.Lock()
		i := z.index(p.Name)
		if ctx.Err() != nil || !strategyEnabled() || !cfgBool("zapret.enabled", true) || z.stopping.Load() || i < 0 || z.strat[i].Args != p.Args || network != z.mediaNetwork() || requireNoNetplanChange() != nil || requireNoRelease() != nil {
			z.tk.Unlock()
			l.setSt(1, false, "Проверка остановлена", "Изменились условия или запрошена остановка")
			return
		}
		if !force && z.strat[i].cachedScreen(network, plan, time.Now()) {
			passed++
			cached++
			z.tk.Unlock()
			continue
		}
		l.setSt(0, false, fmt.Sprintf("Проверка %d из %d", n+1, len(profiles)), p.Name)
		z.tk.Unlock()
		result := probe(ctx, p, plan)
		z.tk.Lock()
		err := z.storeScreen(ctx, p, network, plan, result)
		if err == nil && z.strat[z.index(p.Name)].Screen.good() {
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

	}
	l.setSt(0, false, "Общая проверка завершена", fmt.Sprintf("Выбранные этапы прошли %d из %d. Повторно использовано замеров · %d. Голос и стрим подтверждаются отдельно.", passed, len(profiles), cached))
}

func (z *zapret2) storeScreen(ctx context.Context, p zStrategy, network string, plan screenPlan, result isolatedResult) error {
	i := z.index(p.Name)
	if ctx.Err() != nil || !strategyEnabled() || !cfgBool("zapret.enabled", true) || z.stopping.Load() || plan != currentScreenPlan() || i < 0 || z.strat[i].Args != p.Args || network != z.mediaNetwork() || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return errors.New("результат отменён или изменились условия проверки")
	}
	report := newScreenReport(p, network, plan, result, z.targets())
	next := slices.Clone(z.strat)
	next[i].Screen = report
	if err := saveJSON("zapret2.json", next); err != nil {
		return err
	}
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
	table := Table{Title: "Предварительные результаты", Note: note, Cols: []string{"Стратегия", "Итог", "Замер UTC", "Сеть"}, Empty: "Проверки ещё не запускались или результаты старше 24 часов."}
	selected := currentScreenPlan()
	for _, p := range z.strat {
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
		if r.Plan != selected {
			state += " · другой состав"
		}
		table.Rows = append(table.Rows, []string{p.Name, state, r.At.Format("02.01 15:04"), r.Detail})
	}
	slices.SortStableFunc(table.Rows, func(a, b []string) int { return strings.Compare(a[1], b[1]) })
	return []Table{table}
}
