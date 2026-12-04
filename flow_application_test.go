package main

import (
	"testing"
	"time"
)

func TestFlowDNSHintsAndClassification(t *testing.T) {
	now := time.Now()
	dns := newDNSEngine(nil)
	for host, ips := range map[string][]string{"video.googlevideo.com": {"8.8.8.1", "8.8.8.2", "8.8.8.3"}, "other.example": {"8.8.8.2"}, "discord.media": {"8.8.8.3", "8.8.8.4"}, "discord.gg.invalid": {"8.8.8.5"}} {
		entry := dnsEntry{Addresses: map[string]time.Time{}}
		for _, ip := range ips {
			entry.Addresses[ip] = now.Add(time.Minute)
		}
		dns.entries[host] = entry
	}
	h := flowDNSHints(dns, now)
	for ip, want := range map[string]string{"8.8.8.1": "YouTube", "8.8.8.2": "", "8.8.8.3": "", "8.8.8.4": "Discord", "8.8.8.5": ""} {
		if h[ip] != want {
			t.Fatal(ip, h[ip])
		}
	}
	if len(flowDNSHints(dns, now.Add(time.Minute))) != 0 {
		t.Fatal("expired hint")
	}
	for _, tc := range []struct{ label, hint, want string }{{"TLS.YouTube", "Discord", "YouTube"}, {"QUIC", "Discord", "Discord"}, {"Нет привязки", "", "Unknown"}, {"Unknown", "", "Unknown"}, {"UDP.Discord", "", "Discord"}} {
		if got, _ := flowApplication(tc.label, tc.hint); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestFlowCatalogRules(t *testing.T) {
	rules, err := parseFlowCatalog("Music | domain:music.example\nPlayer | full:cdn.music.example")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"cdn.music.example": "Player", "x.cdn.music.example": "Music", "badmusic.example": "", "music.example": "Music"} {
		if got := rules.service(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	for _, line := range []string{"X | 1.2.3.4", "X | *.com", "X | domain:bad..org", "X | a.test\nY | a.test"} {
		if _, err := parseFlowCatalog(line); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
	if builtinFlowRules.service("audio-ak-spotify-com.akamaized.net") != "Spotify" || builtinFlowRules.service("other.akamaized.net") != "" {
		t.Fatal("shared CDN name matching")
	}
}
