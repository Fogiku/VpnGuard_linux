// Диагностика и мониторинг. Проверки собираются со всех модулей; у каждой есть понятная причина и, где возможно,
// кнопка исправления. История метрик хранится час с шагом 5 секунд.
package main

import (
	"errors"
	"sync"
	"time"
	"vpnguard/internal/work"
)

type CheckRes struct {
	Report   []string `json:"report,omitempty"`
	ID       string   `json:"id"`
	Module   string   `json:"module"`
	Title    string   `json:"title"`
	FixTitle string   `json:"fixTitle,omitempty"`
	OK       bool     `json:"ok"`
	Text     string   `json:"text"`
	Hint     string   `json:"hint,omitempty"`
	At       string   `json:"at"`
}

var (
	diagMu  sync.Mutex
	diagRes []CheckRes
)

var checks work.Flight[[]CheckRes]

func runChecks() []CheckRes { return checks.Do(collectChecks) }
func collectChecks() []CheckRes {
	var out []CheckRes
	for _, m := range Mods {
		if !moduleOperational(m) || !moduleDesiredReady(m.ID()) {
			continue
		}
		if m.Status().Level == -1 {
			continue
		}
		for _, c := range m.Checks() {
			if workers.Context().Err() != nil {
				return out
			}
			f := c.Run()
			r := CheckRes{ID: c.ID, Module: m.Name(), Title: c.Title, OK: f.OK, Text: f.Text, Report: f.Report, At: time.Now().Format("15:04:05")}
			if !f.OK {
				r.Hint = f.Hint
				if c.Fix != nil && !f.SkipFix {
					r.FixTitle = c.FixTitle
				}
			}
			out = append(out, r)
		}
	}
	diagMu.Lock()
	diagRes = out
	diagMu.Unlock()
	return out
}
func fixCheck(id string) (string, error) {
	for _, m := range Mods {
		if !moduleOperational(m) || !moduleDesiredReady(m.ID()) {
			continue
		}
		for _, c := range m.Checks() {
			if c.ID == id {
				if c.Fix == nil {
					return "", errors.New("эта проблема не исправляется автоматически")
				}
				msg, err := c.Fix()
				if err == nil {
					Decide("INFO", "Диагностика: «%s» → %s", c.Title, msg)
					requestRefresh(m)
				}
				return msg, err
			}
		}
	}
	return "", errors.New("проверка не найдена")
}
func startDiag() {
	zapretEpoch.CompareAndSwap(nil, &zapretCounterEpoch{})
	startNetworkTelemetry()
	workers.Every(4*time.Second, time.Minute, func() { runChecks() })
	var sampler zapretHistorySampler
	ticks := 0
	workers.Every(5*time.Second, 5*time.Second, func() {
		collectHistory(&sampler)
		ticks++
		if ticks%6 == 0 {
			_ = telemetry.flush(time.Now().Unix())
		}
	})
}
