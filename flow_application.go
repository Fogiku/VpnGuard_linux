package main

import (
	_ "embed"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

var flowServiceDomains = map[string][]string{
	"Discord":  {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", "discordcdn.com"},
	"YouTube":  {"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "youtubei.googleapis.com", "youtube-nocookie.com"},
	"ChatGPT":  {"chatgpt.com", "oaistatic.com", "oaiusercontent.com"},
	"Steam":    {"steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com"},
	"Telegram": {"telegram.org", "t.me"},
	"Twitch":   {"twitch.tv", "ttvnw.net", "jtvnw.net"},
}

//go:embed catalogs/services.txt
var publicFlowRules string

type flowCatalog map[string]string

var flowDomainLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func parseFlowCatalog(text string) (flowCatalog, error) {
	rules := flowCatalog{}
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		app, rule, ok := strings.Cut(line, "|")
		app, rule = strings.TrimSpace(app), strings.TrimSpace(rule)
		kind, host, tagged := strings.Cut(rule, ":")
		if !tagged {
			kind, host = "domain", rule
		}
		host = dnsName(host)
		_, ipErr := netip.ParseAddr(host)
		valid := ok && len(app) > 0 && len(app) <= 80 && len(host) <= 253 && strings.Contains(host, ".") && ipErr != nil && (kind == "domain" || kind == "full")
		for _, label := range strings.Split(host, ".") {
			valid = valid && flowDomainLabel.MatchString(label)
		}
		key := kind + ":" + host
		if !valid || rules[key] != "" && rules[key] != app {
			return nil, fmt.Errorf("строка %d: проверьте название, домен и повторяющиеся правила", i+1)
		}
		rules[key] = app
	}
	return rules, nil
}

var builtinFlowRules = func() flowCatalog {
	rules, err := parseFlowCatalog(publicFlowRules)
	if err != nil {
		panic(err)
	}
	for app, domains := range flowServiceDomains {
		for _, d := range domains {
			rules["domain:"+d] = app
		}
	}
	return rules
}()

func (rules flowCatalog) service(name string) (app string) {
	visitDomains(name, true, func(k string) bool {
		if !strings.HasPrefix(k, "full:") {
			k = "domain:" + k
		}
		app = rules[k]
		return app != ""
	})
	return app
}

// A cached address can be shared by unrelated services. Suppress a hint if
// any other live name for the address disagrees, including an unclassified name.
func flowDNSHints(e *dnsEngine, now time.Time) map[string]string {
	if e == nil {
		return nil
	}
	custom := currentCatalog().custom
	e.mu.Lock()
	tracked, observed := snapshotDNSRecords(e.entries), snapshotDNSRecords(e.flowNames)
	e.mu.Unlock()
	hints := map[string]string{}
	observe := func(name string, entry dnsRecord) {
		service := custom.service(name)
		if service == "" {
			service = builtinFlowRules.service(name)
		}
		for ip, expires := range entry.addresses {
			if !expires.After(now) {
				continue
			}
			if previous, exists := hints[ip]; exists && previous != service {
				hints[ip] = ""
			} else {
				hints[ip] = service
			}
		}
	}
	for _, entry := range tracked {
		observe(entry.host, entry)
	}
	for _, entry := range observed {
		observe(entry.host, entry)
	}
	return hints
}

// Keep the classification used by the panel, sample counters and routing identical.
// Generic transport labels and DNS guesses never count as a service identity.
// Exact intersection of bundled application templates and ndpiReader 4.2.0 -h.
var dpiServiceNames = []string{
	"Discord", "Dropbox", "GitHub", "Netflix", "Reddit", "Signal", "Slack",
	"Spotify", "Steam", "Telegram", "Twitch", "WhatsApp", "YouTube", "Zoom",
}

func dpiServiceName(label string) string {
	if _, suffix, compound := strings.Cut(label, "."); compound {
		label = suffix
	}
	switch strings.ToLower(label) {
	case "youtubeupload":
		return "YouTube"
	case "signalvoip":
		return "Signal"
	case "whatsappcall", "whatsappfiles":
		return "WhatsApp"
	}
	for _, name := range dpiServiceNames {
		if strings.EqualFold(label, name) {
			return name
		}
	}
	return ""
}

func flowApplication(label, hint string) (string, string) {
	if name := dpiServiceName(label); name != "" {
		return name, "nDPI · метка сервиса"
	}
	parts := strings.Split(strings.ToLower(label), ".")
	service := parts[len(parts)-1]
	switch service {
	case "", "нет привязки", "unknown", "tls", "quic", "http", "https", "google":
		if hint != "" {
			return hint, "Предположительно · DNS шлюза"
		}
		return "Unknown", "Недостаточно данных"
	default:
		return label, "nDPI · метка протокола"
	}
}
