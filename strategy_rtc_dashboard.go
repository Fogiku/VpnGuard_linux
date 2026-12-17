package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

func (m *zapret2) rtcTables(now time.Time) []Table {
	c := rtcConfig()
	state, auth, scope := "DISABLED", "NOT_TESTED", "RTC NOT_TESTED"
	if c.Enabled {
		state = "Включён"
		if c.validate() != nil || !botPresent() {
			state = "Ошибка настройки"
		}
		scope = "Дополнительная проверка"
		if c.Required {
			scope = "Обязателен для допуска"
		}
	}
	task := m.controller.task
	if m.controller.checkRTC {
		task = "Проверка настроек в очереди"
	}
	if task == "" {
		task = m.poolStatus
	}
	summary := Table{ID: "rtc", Title: "Discord RTC · экспериментальный плагин", Cols: []string{"Показатель", "Состояние"}, Rows: [][]string{
		{"Плагин", state}, {"Допуск", scope}, {"Текущая задача", task}, {"Двусторонний звук и демонстрация экрана", "NOT_TESTED"}},
		Note: "Для проверки нужен один официальный бот в пустом голосовом канале. SOLO_PENDING означает подготовку DAVE без второго участника. Изменение адреса сервера или тайм-аут сами по себе не доказывают фильтрацию."}
	history := Table{ID: "rtc-history", Title: "История Discord RTC", Cols: []string{"UTC", "Стратегия", "Тип", "Результат", "Этап отказа", "Voice Gateway", "UDP", "IP", "Отправлено / ответов", "NFQUEUE · профиль", "DAVE", "Стабильность / всего, мс", "Сравнение с базовым замером"}, Empty: "Нет сеансов в этой сети"}
	details := Table{ID: "rtc-details", Title: "Этапы последних сеансов", Cols: []string{"Запуск", "Стратегия", "Этап", "Результат", "мс", "Сведения"}, Empty: "Нет измерений RTC"}
	decisions := Table{ID: "rtc-decisions", Title: "Почему выбран кандидат", Cols: []string{"Время", "Исходный профиль", "Кандидат", "Причина и изменение", "Первый этап", "Веб-проверок", "Итог испытания"}, Empty: "Пока нет направленных испытаний", Note: "Одна строка на испытание. Успех отдельной сессии ещё не даёт допуска."}
	if b := m.controller.book; b != nil {
		for udp := 1; udp < len(rtcUDP); udp++ {
			if until := b.discoveryDelay(c, udp, now); until.After(now) {
				summary.Rows = append(summary.Rows, []string{fmt.Sprintf("Повторные сбои U%d", udp), "Новые варианты U" + strconv.Itoa(udp) + " отложены до " + strategyClock(until) + " · остальные доступны"})
			}
		}
		skipped := 0
		diagnosisShown := false
		ok, bad := 0, 0
		var last time.Time
		for _, row := range b.Rows {
			if row.RTCVerified && c.Enabled && row.RTCScope == c.scope() && row.Result == testPass && now.Sub(row.Success) < verificationPeriod() {
				ok++
			}
			if row.RTCResult == testFail && row.RTCScope == c.scope() {
				bad++
			}
		}
		for i := len(b.RTC) - 1; i >= 0; i-- {
			r := b.RTC[i]
			if r.Scope == c.scope() && c.Enabled {
				if !diagnosisShown && r.Kind != "baseline" && r.Epoch == b.Epoch {
					summary.Rows = append(summary.Rows, []string{"Последняя проверка кандидата", r.Name + " · " + r.Status + " " + r.safeFailure()}, []string{"Результат анализа", b.rtcDiagnosis(r, now)})
					diagnosisShown = true
				}
				if r.Early && r.WebRuns == 0 && r.Status != testPass {
					skipped += 2
				}
				if r.Trial != "" && r.Decision != "" && len(decisions.Rows) < 30 {
					start := "Веб"
					if r.Early {
						start = "RTC"
					}
					decisions.Rows = append(decisions.Rows, []string{strategyTime(r.At), r.Parent, r.Name, r.Decision, start, strconv.Itoa(r.WebRuns), r.Trial})
				}
				if last.IsZero() && r.Status == testPass {
					last = r.At
				}
				if auth == "NOT_TESTED" {
					auth = "Не подтверждена"
					for _, s := range r.Steps {
						if s.Name == "authorization" && s.Status == testPass {
							auth = testPass
						}
					}
					if r.Code == "BOT_AUTH_FAILED" {
						auth = r.Code
					}
				}
			}
			comparison := "—"
			base := b.RTCBase
			if r.Kind != "baseline" && r.Scope == base.Scope && !base.At.After(r.At) {
				comparison = base.Status + " " + base.Code + " → " + r.Status + " " + r.Code
				if r.IP == "" || base.Host != r.Host || base.IP != r.IP || base.Port != r.Port {
					comparison += " · цели различаются или неизвестны"
				}
			}
			voice, udp, family := r.Host, "—", "—"
			if r.Routed {
				voice += " · с путём маршрутизации"
			}
			if r.IP != "" && r.Port != 0 {
				udp, family = fmt.Sprintf("%s · %d", r.IP, r.Port), strconv.Itoa(r.Family)
			}
			history.Rows = append(history.Rows, []string{strategyClock(r.At), r.Name, r.Kind, r.Status + " " + r.diagnosis(), r.Failed, voice, udp, family, fmt.Sprintf("%d / %d", r.Sent, r.Received), r.Queue + " · " + r.Profile + fmt.Sprintf(" · Lua ×%d", r.LuaCalls), r.DAVE, fmt.Sprintf("%d / %d", r.StableMS, r.TotalMS), comparison})
			if len(b.RTC)-i > 5 {
				continue
			}
			for _, s := range r.Steps {
				note := ""
				switch s.Name {
				case "gateway_dns", "voice_dns", "gateway_tcp", "voice_tcp", "gateway_tls", "voice_tls":
					t := r.Gateway
					if strings.HasPrefix(s.Name, "voice_") {
						t = r.Voice
					}
					if t.Host != "" {
						note = fmt.Sprintf("%s · %s:%d · %s %s", t.Host, t.IP, t.Port, t.TLS, strings.Join(t.Answers, ", "))
					}
				case "voice_server":
					if r.endpointRejected() {
						note = "Формат адреса отклонён до подключения к голосовому серверу. UDP не проверялся"
					} else if r.Routed {
						note = "Числовой путь передан Voice Gateway"
					}
				case "udp_discovery":
					note = fmt.Sprintf("NFQUEUE %d · ответ %d Б", r.Packets, r.Bytes)
				case "session_description":
					note = r.Mode
				case "stability":
					note = fmt.Sprintf("ACK Gateway %d · Voice %d · переподключений %d", r.GatewayACK, r.VoiceACK, r.Reconnects)
				case "cleanup":
					note = r.Tools
				}
				if (s.Name == "stability" || s.Name == "udp_discovery" && r.Failed == s.Name) && s.Status != testSkipped && r.drops() != "" {
					note += " · за сеанс · " + r.drops()
				}
				if r.Failed == s.Name {
					if r.Hypothesis != "" {
						note += " · Гипотеза Ollama · " + r.Hypothesis
					}
					note = strings.TrimSpace(note + " " + r.diagnosis() + " " + r.TLSFailure)
					if r.Close != 0 {
						note += fmt.Sprintf(" · WS %d", r.Close)
					}
				}
				details.Rows = append(details.Rows, []string{r.ID[:min(8, len(r.ID))], r.Name, s.Name, s.Status, strconv.Itoa(s.MS), note})
			}
		}
		summary.Rows = append(summary.Rows, []string{"Пропущено запусков Chromium после раннего отказа RTC в этой истории", strconv.Itoa(skipped)})
		summary.Rows = append(summary.Rows, []string{"Авторизация", auth}, []string{"Подтверждено RTC / с отказом", fmt.Sprintf("%d / %d", ok, bad)}, []string{"Последний успех", strategyTime(last)}, []string{"Следующий базовый замер", strategyTime(b.RTCNext)}, []string{"Базовый замер", b.RTCBase.Status + " " + b.RTCBase.Code})
	}
	return []Table{summary, decisions, history, details}
}
