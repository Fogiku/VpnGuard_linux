package main

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Only canonical methods and fixed stage labels enter the experiment log.
// URLs, addresses, client identities and the worker's free-form output stay out.
type searchObservation struct {
	ProfileID                               string       `json:",omitempty"`
	DurationMS                              int64        `json:",omitempty"`
	RTC                                     *rtcEvidence `json:",omitempty"`
	ZeroLoad                                bool         `json:",omitempty"`
	At                                      time.Time
	Method, Source                          string
	Plan                                    screenPlan
	Checks                                  map[string]string
	Stats                                   string `json:",omitempty"`
	Focus, Verdict, Reason, Compared, Delta string
}

type searchHistory []searchObservation

var searchStages = []string{"yt_tcp", "yt_quic", "yt_home", "yt_cdn", "yt_player", "yt_short", "yt_playback", "dc_rtc", "dc_site", "dc_gateway_http", "dc_cdn_http", "dc_gateway", "dc_api", "dc_cdn", "sites", "stun", "h3_light", "h3_video", "control"}
var stageLabels = map[string]string{
	"dc_rtc": "Discord · RTC",
	"yt_tcp": "YouTube · TCP 30 с", "yt_quic": "YouTube · QUIC 30 с", "yt_home": "YouTube · сайт", "yt_cdn": "YouTube · CDN", "yt_player": "YouTube · плеер", "yt_short": "YouTube · старт", "yt_playback": "YouTube · 90 с",
	"dc_site": "Discord · сайт", "dc_gateway_http": "Discord · сайт Gateway", "dc_cdn_http": "Discord · сайт CDN", "dc_gateway": "Discord · Gateway", "dc_api": "Discord · API", "dc_cdn": "Discord · CDN",
	"sites": "Другие сайты", "stun": "STUN", "h3_light": "HTTP/3 · малая нагрузка", "h3_video": "HTTP/3 · видео", "control": "Контроль HTTPS",
}

func searchFile(network string) string { return "strategy-search-" + draftHash(network)[:24] + ".json" }

func readSearchHistory(network string, now time.Time) searchHistory {
	var h searchHistory
	if !loadJSON(searchFile(network), &h) {
		return nil
	}
	return slices.DeleteFunc(h, func(o searchObservation) bool {
		return o.Verdict == "client" || !recentMedia(o.At, now)
	})
}

func (h searchHistory) lastMatch(method, source string, plan screenPlan) *searchObservation {
	for i := len(h) - 1; i >= 0; i-- {
		if h[i].Method == method && h[i].Source == source && h[i].Plan == plan {
			return &h[i]
		}
	}
	return nil
}

func siteStage(target string) string {
	switch target {
	case "ytvideo":
		return "yt_cdn"
	case "ytspeed":
		return "yt_player"
	}
	u, err := url.Parse(target)
	if err != nil {
		return "sites"
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	for _, rule := range []struct{ domain, stage string }{
		{"googlevideo.com", "yt_cdn"}, {"ytimg.com", "yt_player"}, {"youtube.com", "yt_home"},
		{"gateway.discord.gg", "dc_gateway_http"}, {"cdn.discordapp.com", "dc_cdn_http"}, {"discord.com", "dc_site"}, {"discord.gg", "dc_site"}, {"discordapp.com", "dc_site"}, {"discordapp.net", "dc_site"}, {"discord.media", "dc_site"},
	} {
		if host == rule.domain || strings.HasSuffix(host, "."+rule.domain) {
			return rule.stage
		}
	}
	return "sites"
}

func (o *searchObservation) mark(stage string, ok bool) {
	if ok {
		if o.Checks[stage] == "" {
			o.Checks[stage] = "ok"
		}
	} else {
		o.Checks[stage] = "fail"
	}
}

func (o *searchObservation) classify() {
	groups := map[string]bool{}
	for _, stage := range searchStages {
		if o.Checks[stage] != "fail" {
			continue
		}
		switch {
		case stage == "yt_tcp" || stage == "yt_quic" || stage == "yt_cdn" || stage == "yt_short" || stage == "yt_playback":
			groups["video"] = true
		case stage == "yt_player" || stage == "yt_home":
			groups["player"] = true
		case stage == "dc_rtc":
			groups["rtc"] = true
		case strings.HasPrefix(stage, "dc_"):
			groups["discord"] = true
		default:
			groups["control"] = true
		}
	}
	if len(groups) == 1 {
		for g := range groups {
			o.Focus = g
		}
	} else if len(groups) > 1 {
		o.Focus = "mixed"
	}
}

// Only fixed categories leave the probe. Raw text can contain configured URLs.
func diagnosticCause(text string) string {
	for _, reason := range []string{"DNS", "TLS", "тайм-аут", "ошибка соединения", "меньше 64 КБ", "лимит", "очеред", "Chromium", "Xvfb", "нет HTTP", "не удалось определить адрес"} {
		if strings.Contains(strings.ToLower(text), strings.ToLower(reason)) {
			return reason
		}
	}
	return ""
}

func observeSearch(p zStrategy, source string, plan screenPlan, r isolatedResult, targets []string, why string, now time.Time) searchObservation {
	o := searchObservation{ProfileID: draftHash(p.Args)[:12], Method: strategySteps(p.Args), At: now.UTC(), Source: source, Plan: plan, Checks: map[string]string{}, Reason: why, Verdict: "unknown"}
	var symptoms []string
	outcomes := r.Outcomes
	if source == "reserve" {
		outcomes = r.SiteOutcomes
	}
	if len(outcomes) == len(targets) && (r.Measured || source == "reserve") {
		for i, ok := range outcomes {
			stage := siteStage(targets[i])
			o.mark(stage, ok)
			if !ok && i < len(r.Reasons) {
				if cause := diagnosticCause(r.Reasons[i]); cause != "" {
					symptoms = append(symptoms, stageLabels[stage]+" · "+cause)
				}
			}
		}
	}
	for _, stage := range searchStages {
		if stage == "yt_playback" && plan&screenPlayback != 0 && r.Stages[stage] == "ok" && (r.PlaybackMS < 90000 || r.MediaBytes <= 0) {
			continue
		}
		if v := r.Stages[stage]; v == "ok" || v == "fail" {
			o.mark(stage, v == "ok")
		}
	}
	net := plan & screenNetwork
	if s := r.Screen; s != nil && net != 0 && s.Plan == net && s.Windows == net.windows() {
		o.ZeroLoad = net&loadBits != 0 && s.Light == 0 && s.Video == 0
		if net&screenGateway != 0 {
			o.mark("dc_gateway", s.Hello)
		}
		if net&screenWeb != 0 {
			o.mark("dc_api", s.API)
			o.mark("dc_cdn", s.CDN)
		}
		var stats []string
		if cause := diagnosticCause(s.GatewayIssue); cause != "" {
			stats = append(stats, "Gateway · "+cause)
		}
		if net&screenSTUN != 0 {
			o.mark("stun", s.stunOK())
			if s.Controls != nil {
				stats = append(stats, s.controlSummary())
			}
			stats = append(stats, fmt.Sprintf("STUN %d/%d · RTT %.1f ms · jitter %.1f ms", s.Replies, s.Windows, s.RTT, s.Jitter))
		}
		if net&screenLight != 0 {
			o.mark("h3_light", s.Light == 6)
			stats = append(stats, fmt.Sprintf("H3 light %d/6", s.Light))
		}
		if net&screenVideo != 0 {
			o.mark("h3_video", s.Video == 6)
			stats = append(stats, fmt.Sprintf("H3 video %d/6", s.Video))
		}
		symptoms = append(symptoms, stats...)
		if issue := diagnosticCause(s.LoadIssue); issue != "" {
			symptoms = append(symptoms, "HTTP/3 · "+issue)
		}
		if issue := diagnosticCause(s.WebIssue); issue != "" {
			symptoms = append(symptoms, "Discord · "+issue)
		}
	}
	if !r.Measured || plan&screenPlayback != 0 && r.Stages["yt_playback"] == "" {
		if cause := diagnosticCause(r.BrowserDetail + " " + r.Detail); cause != "" {
			symptoms = append(symptoms, cause)
		}
	}
	o.Stats = strings.Join(symptoms, " · ")
	o.classify()
	if r.Measured {
		o.Verdict = "observed"
		if source == "reserve" {
			if r.Passed {
				o.Verdict = "pass"
			} else if r.Focus != "" && r.Paired {
				o.Verdict = "paired"
				o.Focus = r.Focus
			}
		} else if newScreenReport(p, "", plan, r, targets).good() {
			o.Verdict = "pass"
		}
	}
	if plan&screenPlayback != 0 && r.Stages["yt_playback"] == "" && o.Focus == "" {
		o.Verdict = "unknown"
	}
	if r.Common {
		o.Verdict = "shared"
	}
	return o
}

func compareSearch(a, b searchObservation) string {
	if a.Plan != b.Plan || a.Source != b.Source {
		return ""
	}
	var delta []string
	common := false
	for _, stage := range searchStages {
		before, after := a.Checks[stage], b.Checks[stage]
		if before != "" && after != "" {
			common = true
		}
		if before == "" || after == "" || before == after {
			continue
		}
		sign := "+ "
		if after != "ok" {
			sign = "− "
		}
		delta = append(delta, sign+stageLabels[stage])
	}
	if !common {
		return "Нет общих измеренных этапов"
	}
	if len(delta) == 0 {
		return "Без изменений на общих этапах"
	}
	return strings.Join(delta, " · ")
}

// Called with zapret2.tk held. A measurement is never a route or media proof.
func rememberSearch(network string, o searchObservation, reference string) error {
	if o.Method == "" {
		return nil
	}
	h := readSearchHistory(network, o.At)
	if reference == "" {
		reference = o.Method
	}
	if prev := h.lastMatch(reference, o.Source, o.Plan); prev != nil {
		o.Compared = prev.Method
		o.Delta = compareSearch(*prev, o)
	}
	h = append(h, o)
	if len(h) > 128 {
		h = h[len(h)-128:]
	}
	return saveJSON(searchFile(network), h)
}

func (o searchObservation) failures() string {
	var stages []string
	for _, s := range searchStages {
		if o.Checks[s] == "fail" {
			stages = append(stages, stageLabels[s])
		}
	}
	if len(stages) == 0 {
		return "—"
	}
	return strings.Join(stages, ", ")
}

func (h searchHistory) forModel() []searchObservation {
	// A small number of recent trials keeps the model's context bounded.
	var out []searchObservation
	for i := len(h) - 1; i >= 0 && len(out) < 5; i-- {
		o := h[i]
		o.Reason = "" // Never feed previous model text back as an instruction.
		out = append(out, o)
	}
	return out
}

func searchFeedback(network string) []searchObservation {
	return readSearchHistory(network, time.Now()).forModel()
}

func analysisTables(h searchHistory) []Table {
	diag := Table{ID: "search-diagnosis", Title: "Диагностика сервисов", Cols: []string{"Этап", "Успех / сбой", "Последний замер", "Метод", "UTC"}, Empty: "Запустите проверку нового кандидата. Здесь появятся результаты отдельных этапов.", Note: "Учитываются замеры этой сети за 24 часа. Пропущенные этапы не получают оценку. STUN проверяет Cloudflare и Google. HTTP/3 проверяет Cloudflare. Подключение RTC проверяет дополнительный плагин. Звук и стрим не проверяются."}
	hist := Table{ID: "search-history", Title: "История испытаний", Cols: []string{"UTC", "Режим", "Метод", "Результат", "Сбои", "Метрики"}, Empty: "Нет испытаний за сутки."}
	changes := Table{ID: "search-changes", Title: "Сравнение результатов", Cols: []string{"UTC", "Базовый метод", "Проверенный метод", "Изменения"}, Empty: "Нет двух сопоставимых замеров."}
	why := Table{ID: "search-reasons", Title: "Цель испытания", Cols: []string{"UTC", "Метод", "Почему выбран", "Оценка"}, Empty: "Ещё нет решений.", Note: "Сравнение показывает наблюдаемые различия. Подтверждение на повторе требует успешного контрольного профиля и двух сбоев у кандидата."}
	for _, stage := range searchStages {
		var last searchObservation
		yes, no := 0, 0
		for _, o := range h {
			switch o.Checks[stage] {
			case "ok":
				yes++
			case "fail":
				no++
			default:
				continue
			}
			last = o
		}
		if yes+no == 0 {
			continue
		}
		state := "Успех"
		if last.Checks[stage] == "fail" {
			state = "Сбой"
		}
		diag.Rows = append(diag.Rows, []string{stageLabels[stage], fmt.Sprintf("%d / %d", yes, no), state, last.Method, armStamp(last.At)})
	}
	modes := map[string]string{"draft": "ИИ-черновик", "joint": "Совместный", "lab": "Общий", "discord": "Discord", "reserve": "Резерв", "compare": "Сравнение", "direct": "Контроль", "component": "Компонент"}
	outcomes := map[string]string{"paired": "Отказ подтверждён повтором", "observed": "Наблюдение", "pass": "Пройдено", "unknown": "Недостаточно данных", "shared": "Общий сбой", "paused": "Пауза"}
	for i := len(h) - 1; i >= 0; i-- {
		o := h[i]
		stamp := armStamp(o.At)
		hist.Rows = append(hist.Rows, []string{stamp, modes[o.Source], o.Method, outcomes[o.Verdict], o.failures(), o.Stats})
		if o.Delta != "" {
			changes.Rows = append(changes.Rows, []string{stamp, o.Compared, o.Method, o.Delta})
		}
		if o.Reason != "" {
			why.Rows = append(why.Rows, []string{stamp, o.Method, o.Reason, outcomes[o.Verdict]})
		}
	}
	return []Table{diag, why, changes, hist}
}

// A historical success can move a candidate forward, never qualify it.
// Unknown/shared measurements cannot increase the candidate's failure count.
func (h searchHistory) priority(p zStrategy, focus string, now time.Time) (int, string) {
	method := strategySteps(p.Args)
	for i := len(h) - 1; i >= 0; i-- {
		o := h[i]
		if method != o.Method || now.Sub(o.At) > 30*time.Minute || o.Source == "component" || o.Source == "direct" {
			continue
		}
		if o.Verdict == "shared" || o.Verdict == "unknown" || o.Source == "passive" {
			continue
		}
		if o.Verdict == "pass" && o.Checks["dc_gateway"] == "ok" && serviceResult(o, 0) == "ok" && serviceResult(o, 2) == "ok" {
			return 4, "Оба сервиса прошли предварительные этапы. Проверка полноценного резерва в браузере"
		}
		if o.Verdict == "paired" {
			return -2, "Повтор после подтверждённого сбоя · " + o.failures()
		}
		if o.Source != "compare" && (o.Focus == "video" || o.Focus == "player" || o.Focus == "discord") {
			return -1, "Нужна повторная проверка · " + o.failures()
		}
	}
	if focus == "discord" && strings.HasPrefix(method, discordFamily) {
		return 3, "Проверить другой метод Discord с прежней настройкой YouTube"
	}
	if focus == "video" && strings.HasPrefix(method, videoFamily) {
		return 3, "Проверить другой метод CDN YouTube с прежней настройкой Discord"
	}
	if focus != "" {
		return 1, "Сравнить с предыдущим отказом на контрольном профиле"
	}
	if _, ok := readRecipe(p.Args); ok {
		return 1, "Проверить совместимость компонентов в одном профиле"
	}
	return 0, "Собрать базовый замер сайтов, YouTube и Discord для нового семейства"
}

// Include a one-change follow-up from the most recent service-specific failure
// in the reserve queue, even when the previous variant was not saved.
func (h searchHistory) alternatives() []zStrategy {
	for i := len(h) - 1; i >= 0; i-- {
		o := h[i]
		if o.Source != "joint" && o.Source != "reserve" && o.Source != "compare" {
			continue
		}
		if o.Verdict == "unknown" || o.Verdict == "shared" {
			continue
		}
		if _, ok := readJoint(o.Method); !ok {
			continue
		}
		if o.Verdict == "pass" {
			return nil
		}
		if o.Focus != "video" && o.Focus != "player" && o.Focus != "discord" {
			continue
		}
		tried := map[string]bool{}
		for _, prev := range h {
			if prev.Source == o.Source && prev.Plan == o.Plan {
				tried[prev.Method] = true
			}
		}
		var profiles []zStrategy
		for _, choice := range h.jointNext(o.Plan, tried, &o) {
			profiles = append(profiles, choice.profile)
		}
		return profiles
	}
	return nil
}
