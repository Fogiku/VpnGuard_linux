package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

const strategyJournalLimit = 160

type strategyEvent struct {
	At                                time.Time
	DurationMS                        int64
	Kind, ID, Method, Outcome, Detail string
}

func strategyClock(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format("02.01 15:04:05 UTC")
}

func (b *strategyLedger) appendEvent(e strategyEvent) {
	b.Journal = append(b.Journal, e)
	if len(b.Journal) > strategyJournalLimit {
		b.Journal = b.Journal[len(b.Journal)-strategyJournalLimit:]
	}
}

// A periodic tick must not create another disk write for the same wait.
func (b *strategyLedger) recordWait(at time.Time, why string) bool {
	if b.WaitSince.IsZero() {
		b.WaitSince = at
	}
	if n := len(b.Journal); n > 0 {
		prev := b.Journal[n-1]
		if prev.Kind == "Ожидание" && prev.Detail == why {
			return false
		}
	}
	b.appendEvent(strategyEvent{At: at.UTC(), Kind: "Ожидание", Detail: why})
	return true
}
func (b *strategyLedger) recoverJournal() {
	for i := range b.Journal {
		if e := &b.Journal[i]; e.Outcome == testingState {
			e.Outcome, e.Detail = testSkipped, "Перезапуск до получения результата"
		}
	}
}

func (b *strategyLedger) startTrial(task strategyTask, at time.Time) {
	b.endWait(at)
	e := strategyEvent{At: at.UTC(), Kind: task.kind, Outcome: testingState}
	if r := task.record; r != nil {
		e.ID, e.Method = draftHash(r.Args)[:12], strategySteps(r.Args)
		if task.kind == "Проверка" {
			e.Kind = "Новый кандидат"
		}
		e.Detail = r.Source
	}
	b.appendEvent(e)
}

func (b *strategyLedger) finishTrial(task strategyTask, at time.Time, valid bool, report isolatedResult, q qualification) {
	e := &b.Journal[len(b.Journal)-1]
	e.DurationMS = max(0, at.Sub(e.At).Milliseconds())
	var details []string
	switch {
	case !valid:
		e.Outcome, e.Detail = testSkipped, "Отмена или изменение условий"
		return
	case task.record != nil:
		r := task.record
		e.Outcome = r.Result
		details = append(details, r.Source, fmt.Sprintf("веб ×%d · RTC ×%d", len(q.samples), len(q.rtc)))
		for i, sample := range q.samples {
			if sample.BrowserIssue != "" && sample.Stages["yt_playback"] == "" && sample.BrowserIssue != "gateway_failed" {
				details = append(details, fmt.Sprintf("Проверка %d/2 · %s", i+1, sample.BrowserDetail))
			}
		}
		if n := len(r.History); n > 0 {
			checks := r.History[n-1].Stages
			for _, stage := range searchStages {
				if checks[stage] == "fail" {
					details = append(details, stageLabels[stage])
				}
			}
		}
		if n := len(q.rtc); n > 0 {
			last := q.rtc[n-1]
			if n <= len(b.RTC) && b.RTC[len(b.RTC)-1].ID == last.ID {
				current := b.RTC[len(b.RTC)-1]
				if n == 1 && current.Decision != "" {
					details = append(details, current.Decision)
				}
				details = append(details, b.rtcDiagnosis(current, at))
			}
			if last.Code != "" {
				details = append(details, last.safeFailure())
				if last.endpointRejected() {
					details = append(details, "Адрес отклонён до UDP. Остальная очередь доступна")
				}
			}
		}
		if task.kind == "Проверка" && b.Used > 0 && (r.Result == testError || (r.Result == testUnclear && len(q.rtc) > 0 && q.rtc[len(q.rtc)-1].testerError())) {
			b.Used--
			details = append(details, "Ошибка проверки · лимит возвращён")
		}
		if !r.Next.IsZero() && r.Result != testPass {
			details = append(details, "Повтор профиля с "+strategyClock(r.Next))
		}
	case report.RTC != nil:
		e.Outcome = report.RTC.Status
		details = append(details, report.RTC.safeFailure())
	case task.kind == "blockcheck2" && report.Measured:
		e.Outcome = "Завершено"
		details = append(details, fmt.Sprintf("Групп с вариантами · %d", len(report.Suggestions)))
	case task.kind == "Диагностика" && !b.Pause.After(at):
		e.Outcome = "Завершено"
	default:
		e.Outcome = testUnclear
		details = append(details, "Нет достоверного замера")
	}
	if b.Pause.After(at) {
		details = append(details, "Пауза поиска до "+strategyClock(b.Pause))
	}
	e.Detail = strings.Join(details, " · ")
	b.trackTrial(*e, at, q, report.RTC)
}

func (b *strategyLedger) journalTable(h searchHistory, now time.Time) Table {
	table := Table{ID: "strategy-journal", Title: "Журнал поиска стратегий", Cols: []string{"Начало UTC", "Задача", "ID профиля", "Метод", "Длительность", "Итог", "Подробности"}, Empty: "В этой сети ещё нет записей", Note: "Последние 160 записей. Одинаковый ID означает одинаковые параметры. Перепроверки и предварительные замеры показаны отдельно."}
	var entries []strategyEvent
	if b != nil {
		entries = slices.Clone(b.Journal)
	}
	for _, o := range h {
		if o.Source == "joint" || o.Source == "lab" || o.Source == "discord" {
			entries = append(entries, strategyEvent{At: o.At.Add(-time.Duration(o.DurationMS) * time.Millisecond), Kind: "Предварительная", ID: o.ProfileID, Method: o.Method, Outcome: o.Verdict, Detail: o.failures(), DurationMS: o.DurationMS})
		}
	}
	slices.Reverse(entries)
	slices.SortStableFunc(entries, func(a, b strategyEvent) int { return b.At.Compare(a.At) })
	for _, e := range entries[:min(len(entries), strategyJournalLimit)] {
		duration := "—"
		if e.DurationMS > 0 {
			duration = (time.Duration(e.DurationMS) * time.Millisecond).String()
		}
		if e.Outcome == testingState {
			duration = now.Sub(e.At).Round(time.Second).String()
		}
		table.Rows = append(table.Rows, []string{strategyClock(e.At), e.Kind, e.ID, e.Method, duration, e.Outcome, e.Detail})
	}
	return table
}

func (b *strategyLedger) candidateTable() Table {
	t := Table{ID: "automatic-candidates", Title: "Автоматические кандидаты", Cols: []string{"Добавлен UTC", "ID профиля", "Кандидат", "Источник", "Состояние", "Последняя попытка", "Итог"}, Empty: "Новых профилей в этой сети ещё нет", Note: "Последние 50 профилей, включая отклонённые. В резерв попадают только подтверждённые варианты."}
	if b == nil {
		return t
	}
	var rows []*strategyRecord
	for _, r := range b.Rows {
		if r.Source != "Сохранённая" {
			rows = append(rows, r)
		}
	}
	slices.SortFunc(rows, func(a, b *strategyRecord) int {
		if n := b.Created.Compare(a.Created); n != 0 {
			return n
		}
		return strings.Compare(a.Name, b.Name)
	})
	for _, r := range rows[:min(50, len(rows))] {
		t.Rows = append(t.Rows, []string{strategyClock(r.Created), draftHash(r.Args)[:12], r.Name, r.Source, r.Status, strategyClock(r.Last), r.Result})
	}
	return t
}
