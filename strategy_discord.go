package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Keep experiments bounded to one choice of the non-Discord TLS method.
// Only newly generated entries need provisional storage. A saved entry
// deleted during the trial must never be recreated by its result.
func discordCandidates(saved []zStrategy, other string) ([]zStrategy, map[string]string) {
	if other == "saved" {
		return screenCandidates(saved, ""), nil
	}
	var list []zStrategy
	generated := map[string]string{}
	for _, p := range serviceProfiles {
		if !strings.HasPrefix(p.Name, discordFamily) || !strings.HasSuffix(p.Name, otherTLS+other) {
			continue
		}
		if i := slices.IndexFunc(saved, func(s zStrategy) bool { return s.Args == p.Args }); i >= 0 {
			list = append(list, saved[i])
		} else if !slices.ContainsFunc(saved, func(s zStrategy) bool { return s.Name == p.Name }) {
			list = append(list, p)
			generated[p.Name] = p.Args
		}
	}
	return list, generated
}

func discordSearchAction() Action {
	var choices []Opt
	for _, option := range tlsOptions {
		choices = append(choices, Opt{option, "YouTube и остальной HTTPS · " + option})
	}
	choices = append(choices, Opt{"saved", "Только сохранённые стратегии"})
	return Action{ID: "discord-search", Title: "Поиск для Discord",
		Confirm: "Проверим сайты, Discord API, CDN, Gateway и STUN. По 60 секунд на профиль плюс подготовка и сайты. Успешные новые варианты добавятся в список без переключения маршрута.",
		Args: []Field{{Key: "other", Title: "Основа поиска", Type: "select", Value: tlsOptions[0], Options: choices},
			{Key: "force", Title: "Повторить успешные замеры за последние 10 минут", Type: "bool", Value: "false"}}}
}

// Only the order of subsequent trials depends on this signal. The site,
// reserve and media gates must be evaluated independently.
func (r *strategyScreen) discordRank() int {
	s := r.Sample
	if s == nil || s.Plan != r.Plan&screenNetwork || s.Plan&screenGateway == 0 {
		return 0
	}
	if !s.Hello || s.Plan&screenWeb != 0 && (!s.API || !s.CDN || s.WebIssue != "") {
		return -1
	}
	if r.Plan&discordSearchPlan == discordSearchPlan && r.gatewayAndSTUNReady() && s.API && s.CDN && s.WebIssue == "" {
		return 2
	}
	return 0
}

func (r *strategyScreen) gatewayAndSTUNReady() bool {
	if r.Plan&(screenGateway|screenSTUN) != screenGateway|screenSTUN || r.Sample == nil || r.Sample.Plan != r.Plan&screenNetwork {
		return false
	}
	if r.Plan&screenSites != 0 && (r.SiteTotal <= 0 || r.SiteOK != r.SiteTotal) {
		return false
	}
	s := *r.Sample
	// Read the actual STUN window count, including single-rate tests.
	return s.Windows == s.Plan.windows() && s.Hello && s.stunOK()
}

func (r *strategyScreen) discordLabel() string {
	if r.Sample == nil || r.Plan&screenGateway == 0 {
		return "Нет замера Gateway"
	}
	if !r.Sample.Hello {
		return "Нет Hello"
	}
	if r.Plan&screenWeb == 0 {
		return "Hello · API и CDN не проверены"
	}
	if !r.Sample.API || !r.Sample.CDN || r.Sample.WebIssue != "" {
		return "Сбой API или CDN"
	}
	return "Hello, API и CDN ✓"
}

func screenSummary(profiles []zStrategy, network string, now time.Time) string {
	var checked, ready, loads, empty int
	for _, p := range profiles {
		r := p.screenResult(network, now)
		if r == nil || r.Sample == nil || r.Sample.Plan != r.Plan&screenNetwork {
			continue
		}
		if r.Plan&(screenGateway|screenSTUN|screenSites) == screenGateway|screenSTUN|screenSites && r.SiteTotal > 0 {
			checked++
			if r.gatewayAndSTUNReady() {
				ready++
			}
		}
		if r.Plan&(screenLight|screenVideo) == screenLight|screenVideo && r.Sample.Windows == labWindows {
			loads++
			if r.Sample.Light == 0 && r.Sample.Video == 0 {
				empty++
			}
		}
	}
	var notes []string
	if checked > 0 {
		notes = append(notes, fmt.Sprintf("Сайты, Gateway и STUN прошли %d из %d профилей. Голос и стрим проверяются отдельно.", ready, checked))
	}
	if loads >= 2 && empty == loads {
		notes = append(notes, fmt.Sprintf("У всех %d профилей с обеими нагрузками HTTP/3 по 0/6. Проверьте доступность speed.cloudflare.com по UDP 443 или запустите «Поиск для Discord». Это отдельный тест Cloudflare.", loads))
	}
	return strings.Join(notes, " ")
}
