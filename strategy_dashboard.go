package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

type strategyOption struct {
	key, label         string
	initial, low, high int
}

var controllerOptions = []strategyOption{
	{"zapret.reservePool", "Автоматизация стратегий", 1, 0, 0},
	{"strategies.search", "Автоматический поиск", 1, 0, 0},
	{"strategies.recheck", "Проверка резерва", 1, 0, 0},
	{"strategies.refill", "Пополнение резерва", 1, 0, 0},
	{"strategies.monitor", "Анализ изменений сети", 1, 0, 0},
	{"strategies.details", "Подробная диагностика", 1, 0, 0},
	{"strategies.rtcAdvice", "Диагностика повторных сбоев и совет локальной Ollama при равных вариантах RTC", 1, 0, 0},
	{"strategies.count", "Цель по резервам", 3, 1, 10},
	{"strategies.hours", "Проверка каждые N часов", 24, 1, 24},
	{"strategies.retries", "Количество повторов", 3, 1, 6},
	{"strategies.minutes", "Интервал повторов, мин", 10, 1, 120},
	{candidateBudgetKey, "Новых кандидатов в час", maxHourlyCandidates, 1, maxHourlyCandidates},
}

func controllerFields() []Field {
	var fields []Field
	for _, o := range controllerOptions {
		if o.high == 0 {
			fields = append(fields, fb(o.key, o.label, "bool", "true", ""))
			continue
		}
		fields = append(fields, fb(o.key, o.label, "number", strconv.Itoa(o.initial), fmt.Sprintf("От %d до %d", o.low, o.high)))
	}
	return fields
}
func (m *zapret2) configureController(key, value string) (bool, error) {
	for _, o := range controllerOptions {
		if o.key != key {
			continue
		}
		if o.high > 0 {
			n, err := strconv.Atoi(value)
			if err != nil || n < o.low || n > o.high {
				return true, fmt.Errorf("допустимо от %d до %d", o.low, o.high)
			}
		} else if value != "true" && value != "false" {
			return true, errNoField
		}
		if err := setCfg(key, value); err != nil {
			return true, err
		}
		if value == "false" && key == "strategies.details" && m.controller.book != nil {
			b := m.controller.book
			b.Baseline = nil
			for _, r := range b.Rows {
				r.Traces = nil
			}
			if err := b.save(); err != nil {
				return true, err
			}
		}
		if value == "false" && key == "strategies.rtcAdvice" {
			if m.controller.cancelAdvice != nil {
				m.controller.cancelAdvice()
			}
			m.controller.advice = rtcAdvice{}
			m.controller.awaitingAdvice = ""
		} else if value == "false" && key != "strategies.details" {
			m.controller.stop()
		}
		m.poolNext = time.Time{}
		return true, nil
	}
	return false, nil
}
func strategyTime(at time.Time) string {
	if at.IsZero() {
		return "—"
	}
	return at.UTC().Format("02.01 15:04 UTC")
}
func (m *zapret2) controllerTables(now time.Time) []Table {
	c := &m.controller
	rtc := rtcConfig()
	state := "Включена"
	if !automationEnabled() {
		state = "Выключена"
	} else if Sim {
		state = "Симулятор"
	} else if !optimizerAllowsAutomatic() {
		state = "Приостановлена"
	}
	task := c.task
	if task == "" {
		task = m.poolStatus
	} else {
		task += " · " + now.Sub(c.started).Round(time.Second).String() + " · " + c.reason
	}
	status := Table{ID: "controller", Title: "Автоматизация", Cols: []string{"Показатель", "Значение"}, Rows: [][]string{
		{"Автоматизация", state}, {"Сейчас", task}, {"Действующая стратегия", m.running}, {"Доступно резервов", fmt.Sprintf("%d из %d", len(m.poolSlots(m.index(m.running), now)), reserveTarget())},
		{"Очередь новых вариантов", strconv.Itoa(c.depth)}, {"Последняя проверка", m.poolLastTrial}}}
	life := Table{ID: "lifecycle", Title: "Состояние стратегий", Cols: []string{"ID", "Стратегия", "Статус", "Источник", "Создана", "Последний успех", "Последний отказ", "Успехи / отказы", "Повторы", "Проверено", "Далее", "Результат", "Параметры nfqws2", "Инструменты", "Область подтверждения"}, Empty: "Пока нет испытаний"}
	diag := Table{ID: "measurements", Title: "Последние измерения", Cols: []string{"Профиль", "Время", "Этап", "Результат", "Код и фаза", "Адрес", "DNS / TCP / TLS, мс", "SNI · TLS", "Протокол", "HTTP", "Первый байт / всего, мс", "Байт"}, Empty: "Нет измерений"}
	events := Table{ID: "events", Title: "Журнал переходов", Cols: []string{"Время", "Стратегия", "Было", "Стало", "Причина"}, Empty: "Нет событий"}
	trace := func(name string, traces []serviceTrace) {
		for _, d := range traces {
			diag.Rows = append(diag.Rows, []string{name, strategyTime(d.At), d.Stage, d.Status, strings.TrimSpace(d.Code + " " + d.Phase), fmt.Sprintf("%s %s %s %d", d.Host, d.IP, d.Address, d.Port), fmt.Sprintf("%d / %d / %d", d.DNSms, d.TCPms, d.TLSms), d.SNI + " " + d.TLS, d.Protocol, strconv.Itoa(d.HTTP), fmt.Sprintf("%d / %d", d.FirstByteMs, d.DurationMs), strconv.FormatInt(d.Bytes, 10)})
		}
	}
	if b := c.book; b != nil {
		if b.Pause.After(now) {
			status.Rows = append(status.Rows, []string{"Пауза после неполной проверки или ошибки", b.Pause.UTC().Format("15:04:05 UTC")})
		}
		if cfgBool("strategies.details", true) {
			trace("Без обработки", b.Baseline)
		}
		var next time.Time
		tested, verified, problematic := 0, 0, 0
		ordered := b.ordered()
		for _, r := range ordered {
			if !r.Next.IsZero() && (next.IsZero() || r.Next.Before(next)) {
				next = r.Next
			}
			if !r.Last.IsZero() {
				tested++
			}
			if r.Status == verifiedState || r.Status == activeState || r.Status == reserveState {
				if !r.Success.After(now) && now.Sub(r.Success) < verificationPeriod() && (!rtc.mandatory() || r.RTCVerified && r.RTCScope == rtc.scope()) {
					verified++
				}
			}
			if r.Status == problemState {
				problematic++
			}
			source := r.Source
			if r.Parent != "" {
				source += " · от " + r.Parent
			}
			label := r.Status
			if rtc.mandatory() && (!r.RTCVerified || r.RTCScope != rtc.scope()) && (label == verifiedState || label == reserveState) {
				label = "PARTIALLY_VERIFIED"
			}
			life.Rows = append(life.Rows, []string{draftHash(r.Args)[:12], r.Name, label, source, strategyTime(r.Created), strategyTime(r.Success), strategyTime(r.LastFailure), fmt.Sprintf("%d / %d", r.Passes, r.Failures), strconv.Itoa(r.Retries), strategyTime(r.Last), strategyTime(r.Next), r.Result + " " + r.Detail, r.Args, r.Tools, r.coverage(rtc)})

		}
		if cfgBool("strategies.details", true) {
			slices.SortStableFunc(ordered, func(a, b *strategyRecord) int { return b.Last.Compare(a.Last) })
			for _, r := range ordered {
				if len(diag.Rows) >= 250 {
					diag.Note = "Отображены последние измерения. Полная история переходов доступна в журнале."
					break
				}
				trace(r.Name, r.Traces)
			}
		}
		status.Rows = append(status.Rows, []string{"Проверено / подтверждено / проблемных", fmt.Sprintf("%d / %d / %d", tested, verified, problematic)}, []string{"Плановая проверка", strategyTime(next)}, []string{"Следующий контроль сети", strategyTime(b.NextBaseline)}, []string{"Базовый замер", b.Control}, []string{"Изменения сети", b.Pending}, []string{"blockcheck2", b.Discovery}, []string{"Прямой доступ", strings.Join(b.Direct, ", ")}, []string{"Инструменты", b.Tools}, []string{"Потрачено из часового лимита", fmt.Sprintf("%d / %d", b.Used, hourlyCandidateBudget())})
		for i := len(b.Events) - 1; i >= 0 && len(events.Rows) < 100; i-- {
			e := b.Events[i]
			events.Rows = append(events.Rows, []string{strategyTime(e.At), e.Name, e.From, e.To, e.Why})
		}
	}
	return append([]Table{status, life, diag, events}, m.rtcTables(now)...)
}
