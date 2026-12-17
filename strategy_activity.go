package main

import (
	"fmt"
	"slices"
	"strconv"
	"time"
)

// Independent of the 160-row display limit. Keep only the times, compact
// profile identifier and counters needed for a rolling day of statistics.
type trialActivity struct {
	End, MS                   int64
	ID                        string `json:",omitempty"`
	Wait, New, Error, Unclear bool   `json:",omitempty"`
	Connections, Sessions     int    `json:",omitempty"`
}

const activityLimit = 12000

func (b *strategyLedger) addActivity(a trialActivity) {
	day := a.End - (24 * time.Hour).Milliseconds()
	b.Activity = slices.DeleteFunc(b.Activity, func(v trialActivity) bool { return v.End <= day })
	b.Activity = append(b.Activity, a)
	if len(b.Activity) > activityLimit {
		b.Activity = b.Activity[len(b.Activity)-activityLimit:]
	}
}

func (b *strategyLedger) endWait(at time.Time) {
	if !b.WaitSince.IsZero() && at.After(b.WaitSince) {
		b.addActivity(trialActivity{Wait: true, End: at.UnixMilli(), MS: at.Sub(b.WaitSince).Milliseconds()})
	}
	b.WaitSince = time.Time{}
}

func (r rtcReport) testerError() bool {
	switch r.Code {
	case "INCOMPLETE_REPORT", "TEST_ENVIRONMENT_ERROR", "NFQUEUE_NOT_MATCHED", "PROFILE_NOT_MATCHED":
		return r.ObservedCode != "DISCORD_RATE_LIMIT"
	}
	return false
}

func (b *strategyLedger) trackTrial(e strategyEvent, at time.Time, q qualification, baseline *rtcReport) {
	a := trialActivity{End: at.UnixMilli(), MS: e.DurationMS, ID: e.ID, New: e.Kind == "Новый кандидат", Unclear: e.Outcome == testUnclear, Error: e.Outcome == testError}
	if baseline != nil {
		a.Error = baseline.testerError()
	}
	if scope := rtcConfig().scope(); b.ProgressScope != scope || b.ProgressEpoch != b.Epoch {
		b.ProgressScope, b.ProgressEpoch, b.BestStage, b.Improved = scope, b.Epoch, 0, time.Time{}
	}
	for _, r := range q.rtc {
		if r.ConnectedMS > 0 {
			a.Connections++
		}
		if r.verdict() == testPass {
			a.Sessions++
		}
		if r.testerError() {
			a.Error = true
		}

		// A stage measures progress, never proof of two-way audio or admission.
		if reached := r.progressIndex(); reached > b.BestStage && !r.testerError() {
			b.BestStage, b.Improved = reached, at
		}
	}
	if e.Outcome == testPass && e.ID != "" && e.Kind == "Новый кандидат" {
		b.Improved = at
	}
	b.addActivity(a)
	if b.Pause.After(at) {
		b.WaitSince = at
	}
}

func (b *strategyLedger) activityTable(now time.Time) Table {
	t := Table{ID: "strategy-activity", Title: "Эффективность автоматического поиска", Cols: []string{"Показатель", "Последний час", "Последние сутки"},
		Note: "По текущей сети с начала учёта. Повторы ID включают плановые перепроверки. Сеансы RTC считаются только для кандидатов. Время испытаний включает диагностику и базовые замеры."}
	for _, name := range []string{"Новые кандидаты", "Перепроверки", "Уникальные ID", "Повторы ID", "Ошибки проверки и среды", "Без определённого результата", "Время испытаний", "Явное ожидание", "Установлено подключений RTC", "Успешные сеансы RTC"} {
		t.Rows = append(t.Rows, []string{name})
	}
	if b == nil {
		t.Rows = nil
		t.Empty = "Статистика появится после запуска поиска"
		return t
	}
	for _, window := range []time.Duration{time.Hour, 24 * time.Hour} {
		start, end := now.Add(-window).UnixMilli(), now.UnixMilli()
		ids := map[string]bool{}
		var fresh, again, errors, unknown, connected, success int
		var active, wait int64
		for _, a := range b.Activity {
			if a.End <= start || a.End > end {
				continue
			}
			duration := min(a.MS, a.End-start)
			if a.Wait {
				wait += duration
				continue
			}
			active += duration
			if a.ID != "" {
				ids[a.ID] = true
				if a.New {
					fresh++
				} else {
					again++
				}
			}
			if a.Error {
				errors++
			}
			if a.Unclear {
				unknown++
			}
			connected += a.Connections
			success += a.Sessions
		}
		if !b.WaitSince.IsZero() {
			wait += max(0, end-max(start, b.WaitSince.UnixMilli()))
		}
		if n := len(b.Journal); n > 0 && b.Journal[n-1].Outcome == testingState {
			active += max(0, end-max(start, b.Journal[n-1].At.UnixMilli()))
		}
		for i, num := range []int{fresh, again, len(ids), fresh + again - len(ids), errors, unknown, 0, 0, connected, success} {
			value := strconv.Itoa(num)
			if i == 6 || i == 7 {
				ms := active
				if i == 7 {
					ms = wait
				}
				value = (time.Duration(ms) * time.Millisecond).Round(time.Second).String()
			}
			t.Rows[i] = append(t.Rows[i], value)
		}
	}
	if !b.Improved.IsZero() && b.ProgressEpoch == b.Epoch && b.ProgressScope == rtcConfig().scope() {
		t.Note += fmt.Sprintf(" С последнего продвижения по этапам RTC или успеха нового профиля прошло %s.", max(0, now.Sub(b.Improved)).Round(time.Second))
	}
	if len(b.Activity) == activityLimit {
		t.Note += " Достигнут предел хранения, данные могут быть неполными."
	}
	return t
}
