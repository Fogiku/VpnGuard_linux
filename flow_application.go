package main

import (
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

func flowDNSService(name string) string {
	for app, roots := range flowServiceDomains {
		for _, root := range roots {
			if dnsMatches(name, root) {
				return app
			}
		}
	}
	return ""
}

// A cached address can be shared by unrelated services. Suppress a hint if
// any other live name for the address disagrees, including an unclassified name.
func flowDNSHints(e *dnsEngine, now time.Time) map[string]string {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	hints := map[string]string{}
	for name, entry := range e.entries {
		service := flowDNSService(name)
		for ip, expires := range entry.Addresses {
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
	return hints
}

func flowApplication(label, hint string) (string, string) {
	parts := strings.Split(strings.ToLower(label), ".")
	service := parts[len(parts)-1]
	switch service {
	case "youtube", "youtubeupload":
		return "YouTube", "nDPI · метка сервиса"
	case "discord":
		return "Discord", "nDPI · метка сервиса"
	case "", "нет привязки", "unknown", "tls", "quic", "http", "https", "google":
		if hint != "" {
			return hint, "Предположительно · DNS шлюза"
		}
		return "Unknown", "Недостаточно данных"
	default:
		return label, "nDPI · метка протокола"
	}
}
