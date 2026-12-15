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
	if key != strategyModuleKey || value != "true" && value != "false" {
		return errNoField
	}
	z := mod("zapret").(*zapret2)
	z.tk.Lock()
	defer z.tk.Unlock()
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
	Revision string
	At       time.Time
	Sample   *strategySample
	Detail   string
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
	return []Action{{ID: "screen", Title: "Проверить кандидатов без входа в Discord",
		Confirm: "По одной минуте на профиль и около 4 МБ данных Cloudflare плюс служебный трафик. Рабочий маршрут не изменится.",
		Args:    []Field{{Key: "candidate", Title: "Кандидат", Type: "select", Options: options}}}}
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
	if Sim {
		return "", errors.New("сетевая проверка доступна на шлюзе Linux")
	}
	if err := requireNoNetplanChange(); err != nil {
		return "", err
	}
	if err := requireNoRelease(); err != nil {
		return "", err
	}
	z.load()
	profiles := screenCandidates(z.strat, args["candidate"])
	if len(profiles) == 0 {
		return "", errors.New("нет совместимых кандидатов для изолированной проверки")
	}
	if l.cancel != nil || z.poolBusy || z.compareBusy || z.poolSetupBusy || z.stopping.Load() || !zapretTrialMu.TryLock() {
		return "", errZapretTrialBusy
	}
	ctx, cancel := context.WithCancel(workers.Context())
	l.cancel = cancel
	z.poolBusy = true
	network := z.mediaNetwork()
	l.setSt(0, false, "Подготовка испытательной сети", "")
	if !workers.Go(func() { defer cancel(); l.screen(ctx, z, profiles, network, runStrategyScreen) }) {
		cancel()
		z.poolBusy = false
		l.cancel = nil
		zapretTrialMu.Unlock()
		l.setSt(1, false, "Проверка отменена", "Агент останавливается")
		return "", errors.New("агент останавливается")
	}
	return fmt.Sprintf("Начата проверка профилей · %d", len(profiles)), nil
}

func runStrategyScreen(ctx context.Context, p zStrategy) isolatedResult {
	parent, err := os.Readlink("/proc/self/ns/net")
	exe, exeErr := os.Executable()
	if err != nil || exeErr != nil {
		return isolatedResult{Detail: "Не удалось определить окружение агента"}
	}
	job := map[string]any{"parent": parent, "exe": exe, "args": strings.Fields(p.Args), "networkScreen": true, "compare": true, "video": "jNQXAC9IVRw"}
	return runIsolatedReserveJobContext(ctx, job, 150*time.Second)
}

func (l *strategyLab) screen(ctx context.Context, z *zapret2, profiles []zStrategy, network string, probe func(context.Context, zStrategy) isolatedResult) {
	defer func() {
		z.tk.Lock()
		defer z.tk.Unlock()
		z.poolBusy = false
		l.cancel = nil
		zapretTrialMu.Unlock()
	}()
	passed := 0
	for n, p := range profiles {
		z.tk.Lock()
		if ctx.Err() != nil || !strategyEnabled() || !cfgBool("zapret.enabled", true) || z.stopping.Load() || !slices.ContainsFunc(z.strat, func(s zStrategy) bool { return s.Name == p.Name && s.Args == p.Args }) || network != z.mediaNetwork() || requireNoNetplanChange() != nil || requireNoRelease() != nil {
			z.tk.Unlock()
			l.setSt(1, false, "Проверка остановлена", "Изменились условия или запрошена остановка")
			return
		}
		l.setSt(0, false, fmt.Sprintf("Проверка %d из %d", n+1, len(profiles)), p.Name)
		z.tk.Unlock()
		result := probe(ctx, p)
		z.tk.Lock()
		err := z.storeScreen(ctx, p, network, result)
		z.tk.Unlock()
		if err != nil {
			l.setSt(1, false, "Проверка остановлена", err.Error())
			return
		}
		if result.Measured && result.Passed && result.Screen != nil && result.Screen.good() {
			passed++
		}
	}
	l.setSt(0, false, "Сетевая проверка завершена", fmt.Sprintf("Предварительно прошли %d из %d. Подтвердите голос и стрим отдельно.", passed, len(profiles)))
}

func (z *zapret2) storeScreen(ctx context.Context, p zStrategy, network string, result isolatedResult) error {
	i := z.index(p.Name)
	if ctx.Err() != nil || !strategyEnabled() || !cfgBool("zapret.enabled", true) || z.stopping.Load() || i < 0 || z.strat[i].Args != p.Args || network != z.mediaNetwork() || requireNoNetplanChange() != nil || requireNoRelease() != nil {
		return errors.New("результат отменён или изменились условия проверки")
	}
	report := &strategyScreen{Revision: p.mediaRevision(network), At: time.Now().UTC(), Detail: result.Detail}
	if result.Measured && result.Screen != nil && result.Screen.Windows == labWindows && result.Passed == result.Screen.good() {
		report.Sample = result.Screen
		report.Detail = result.Screen.description()
	} else if report.Detail == "" {
		report.Detail = "Нет полного измерения"
	}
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
	for _, p := range z.strat {
		r := p.screenResult(network, now)
		if r == nil {
			continue
		}
		state := "Нет замера"
		if r.Sample != nil {
			state = "Не пройдена"
			if r.Sample.good() {
				state = "Готова к ручной проверке"
			}
		}
		table.Rows = append(table.Rows, []string{p.Name, state, r.At.Format("02.01 15:04"), r.Detail})
	}
	slices.SortStableFunc(table.Rows, func(a, b []string) int { return strings.Compare(a[1], b[1]) })
	return []Table{table}
}
