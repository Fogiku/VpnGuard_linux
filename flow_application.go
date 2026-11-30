package main

import (
	"strings"
	"time"
)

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
		service := ""
		for _, root := range []string{"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"} {
			if dnsMatches(name, root) {
				service = "YouTube"
				if strings.HasPrefix(root, "discord") {
					service = "Discord"
				}
				break
			}
		}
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
