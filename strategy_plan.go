package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A plan is captured at admission and passed to the unprivileged probe.
// Admission uses a fixed mandatory plan independent of optional diagnostics.
type screenPlan uint8

const (
	screenGateway screenPlan = 1 << iota
	screenSTUN
	screenLight
	screenVideo
	screenSites
	screenWeb
	screenJoint
	screenPlayback
	screenNetwork     = screenGateway | screenSTUN | screenLight | screenVideo | screenWeb
	discordSearchPlan = screenSites | screenGateway | screenWeb | screenSTUN
	screenAll         = screenNetwork | screenSites
	screenAutoKey     = "strategies.autoNetwork"
)

type screenPart struct {
	bit        screenPlan
	key, label string
}

var screenParts = []screenPart{
	{screenSites, "strategies.sites", "Сайты из настроек zapret2"},
	{screenGateway, "strategies.gateway", "Discord Gateway · Hello"},
	{screenSTUN, "strategies.stun", "STUN · потери, задержка и джиттер"},
	{screenLight, "strategies.light", "HTTP/3 · малая нагрузка"},
	{screenVideo, "strategies.video", "HTTP/3 · видеонагрузка"},
	{screenWeb, "strategies.discordWeb", "Discord · API и файл CDN"},
}

func currentScreenPlan() screenPlan {
	var plan screenPlan
	for _, part := range screenParts {
		if cfgBool(part.key, part.bit&(screenWeb|screenGateway|screenSites) != 0) {
			plan |= part.bit
		}
	}
	return plan
}
func searchPlan() screenPlan {
	return currentScreenPlan() | (discordSearchPlan &^ screenSTUN) | screenJoint
}
func comparisonPlan(request string) screenPlan { return scheduledNetwork() }
func scheduledNetwork() screenPlan {
	if Sim && !cfgBool(screenAutoKey, true) {
		return 0
	}
	return screenGateway | screenWeb
}
func (p screenPlan) windows() int {
	switch p & (screenLight | screenVideo) {
	case screenLight, screenVideo:
		return labWindows / 2
	case screenLight | screenVideo:
		return labWindows
	}
	if p&screenSTUN != 0 {
		return labWindows
	}
	return 0
}
func (p screenPlan) estimate() string {
	var mb float64
	if p&screenLight != 0 {
		mb += 0.24
	}
	if p&screenVideo != 0 {
		mb += 3.75
	}
	parts := []string{}
	if p&screenSites != 0 {
		parts = append(parts, "проверка сайтов")
	}
	if p&screenGateway != 0 {
		parts = append(parts, "подключение к Gateway")
	}
	if p&screenWeb != 0 {
		parts = append(parts, "Discord API и CDN")
	}
	if p.windows() != 0 {
		parts = append(parts, fmt.Sprintf("замер %d с", 5*p.windows()))
	}
	if mb > 0 {
		parts = append(parts, fmt.Sprintf("%.2f МБ HTTP/3", mb))
	}
	return "На профиль · " + strings.Join(parts, " · ") + ". Время подготовки сети и служебный трафик учитываются отдельно."
}
func (l *strategyLab) Fields() []Field {
	var fields []Field
	for _, part := range screenParts {
		fields = append(fields, fb(part.key, part.label, "bool", strconv.FormatBool(part.bit&(screenWeb|screenGateway|screenSites) != 0), ""))
	}
	return append(fields, controllerFields()...)
}
func (l *strategyLab) setScreenField(z *zapret2, key, value string) error {
	if value != "true" && value != "false" {
		return errNoField
	}
	plan := currentScreenPlan()
	if key == screenAutoKey {
		return errNoField
	}
	i := slices.IndexFunc(screenParts, func(p screenPart) bool { return p.key == key })
	if i < 0 {
		return errNoField
	}
	bit := screenParts[i].bit
	if value == "true" {
		plan |= bit
	} else {
		plan &^= bit
	}
	if plan == 0 {
		return errors.New("оставьте хотя бы один этап проверки")
	}
	if l.cancel != nil {
		return errors.New("дождитесь окончания проверки или отмените запрос перед изменением состава")
	}
	if err := setCfg(key, value); err != nil {
		return err
	}
	z.poolNext = time.Time{}
	return nil
}

func (r *strategyScreen) good() bool {
	if r == nil || r.Plan == 0 {
		return false
	}
	if r.Plan&^screenAll != 0 && r.Plan&(screenJoint|screenSites|screenGateway) != screenJoint|screenSites|screenGateway {
		return false
	}
	if r.Plan&screenPlayback != 0 && !r.Playback {
		return false
	}
	if r.Plan&screenSites != 0 && (r.SiteTotal == 0 || r.SiteOK != r.SiteTotal) {
		return false
	}
	net := r.Plan & screenNetwork
	return net == 0 || r.Sample != nil && r.Sample.Plan == net && r.Sample.good()
}
func (p zStrategy) cachedScreen(network string, plan screenPlan, now time.Time) bool {
	r := p.screenResult(network, now)
	return r != nil && r.Plan == plan && r.good() && now.Sub(r.At) < 10*time.Minute
}
func (p zStrategy) recentNetwork(network string, plan screenPlan, now time.Time) bool {
	r := p.screenResult(network, now)
	return plan != 0 && r != nil && r.Sample != nil && r.Sample.Plan == plan && r.Sample.good() && now.Sub(r.At) < 10*time.Minute
}
func newScreenReport(p zStrategy, network string, plan screenPlan, result isolatedResult, targets []string) *strategyScreen {
	r := &strategyScreen{Revision: p.mediaRevision(network), At: time.Now().UTC(), Plan: plan}
	var lines []string
	if plan&screenSites != 0 {
		check, ok := isolatedSiteCheck(result, targets)
		if ok {
			r.SiteOK, r.SiteTotal = check.passed, check.total
			lines = append(lines, fmt.Sprintf("Сайты %d/%d", check.passed, check.total))
			for i, ok := range result.Outcomes {
				if !ok {
					lines = append(lines, "Недоступна цель "+reportTarget(targets[i], i))
					break
				}
			}
		} else {
			lines = append(lines, "Нет замера сайтов")
		}
	}
	if net := plan & screenNetwork; net != 0 {
		if s := result.Screen; s != nil && s.Plan == net && s.Windows == net.windows() && result.Measured {
			r.Sample = s
			lines = append(lines, s.description())
		} else {
			lines = append(lines, "Нет полного сетевого замера")
		}
	}
	if plan&screenPlayback != 0 {
		r.Playback = result.Stages["yt_playback"] == "ok" && result.Stages["control"] == "ok" && result.Stages["dc_gateway"] == "ok" && result.PlaybackMS >= 90000 && result.MediaBytes > 0
		switch {
		case result.BrowserDetail != "":
			lines = append(lines, result.BrowserDetail)
		case r.Playback:
			lines = append(lines, fmt.Sprintf("YouTube · просмотр %g с при пороге 90 с · CDN %d Б", float64(result.PlaybackMS)/1000, result.MediaBytes))
		case result.Stages["yt_playback"] == "fail":
			lines = append(lines, "YouTube · просмотр не подтверждён")
		case r.SiteOK == r.SiteTotal && r.SiteTotal > 0 && r.Sample != nil && r.Sample.good():
			lines = append(lines, "Нет отчёта о просмотре YouTube")
		default:
			lines = append(lines, "Просмотр YouTube пропущен")
		}
	}
	if (r.Sample == nil && plan&screenNetwork != 0 || r.SiteTotal == 0 && plan&screenSites != 0) && result.Detail != "" {
		lines = append(lines, result.Detail)
	}
	r.Detail = strings.Join(lines, " · ")
	return r
}

func (p screenPlan) bind(job map[string]any) {
	if p&screenPlayback != 0 {
		job["playback"] = true
	}
	if net := p & screenNetwork; net != 0 {
		job["networkPlan"] = strconv.Itoa(int(net))
	}
}
