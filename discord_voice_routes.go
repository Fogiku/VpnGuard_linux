package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const discordVoiceToken = "service:discord-voice"

// Linux connlabels use bit numbers. Only this label on original WG IPv4
// connections is owned by the voice classifier. All other labels and mark bits survive.
const discordVoiceLabel = 127

// Keep the stale-flow guard after removing the last selector on this boot.
// Other installations keep their original conntrack policy until they opt in.
func voiceLabelIdentity() string {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(boot)) + "/" + ns
}
func ownsVoiceLabel() bool {
	id := voiceLabelIdentity()
	if id == "" {
		return false
	}
	b, err := os.ReadFile(filepath.Join(DataDir, "discord-voice-label"))
	return err == nil && string(b) == id
}
func recordVoiceLabel() error {
	if ownsVoiceLabel() {
		return nil
	}
	id := voiceLabelIdentity()
	if id == "" {
		return fmt.Errorf("Discord Voice: не удалось определить сетевое пространство ядра")
	}
	return os.WriteFile(filepath.Join(DataDir, "discord-voice-label"), []byte(id), 0600)
}

type voiceSelection struct{ exit, tag string }

type discordRouting struct {
	peers        map[string]voiceSelection
	policy       []string
	exits        map[int]bool
	serviceExits map[int]bool
}

func discordRule(r Rule) bool {
	tokens := strings.FieldsFunc(strings.ToLower(matchText(r)), func(ch rune) bool { return ch == ',' || ch == ' ' || ch == '\n' })
	voice := false
	for _, token := range tokens {
		if rePort.MatchString(token) {
			return false
		} // retain explicit port restrictions
		if token == discordVoiceToken {
			voice = true
		}
	}
	return voice && !r.Last
}

func newDiscordRouting(model Routes, clients []WgClient) *discordRouting {
	d := &discordRouting{peers: map[string]voiceSelection{}, exits: map[int]bool{}, serviceExits: map[int]bool{}}
	for _, p := range model.Profiles {
		for _, c := range clients {
			if c.Off || model.profileOf(c.IP) != p.ID {
				continue
			}
			for scope, group := range [][]Rule{model.Overrides[c.IP], p.Rules} {
				for _, rule := range group {
					if discordRule(rule) {
						tag := p.ID + "_" + rule.ID
						if scope == 0 {
							tag = "ov_" + c.IP + "_" + rule.ID
						}
						d.peers[c.IP] = voiceSelection{rule.Exit, tag}
						break
					}
				}
				if _, ok := d.peers[c.IP]; ok {
					break
				}
			}
		}
	}
	return d
}

func (d *discordRouting) enabled() bool          { return len(d.peers) != 0 }
func (d *discordRouting) usesExit(mark int) bool { return d.serviceExits[mark] }

func (d *discordRouting) add(condition string, mark int, tag string) {
	if !d.enabled() {
		return
	}
	d.exits[mark] = true
	d.policy = append(d.policy, fmt.Sprintf("    %s counter goto voice_exit_%x comment %q", condition, mark, tag))
}

// Learn only a WG peer's pending voice handshake. The durable identity is the
// conntrack tuple, never an IP shared between clients or a global UDP port range.
func (d *discordRouting) objects() string {
	if !d.enabled() {
		return ""
	}
	peers := make([]string, 0, len(d.peers))
	for ip := range d.peers {
		peers = append(peers, ip)
	}
	sort.Strings(peers)
	hosts, _, _ := parseMatch("discord.media", true)
	var out strings.Builder
	fmt.Fprintf(&out, "\n  set voice_clients { type ipv4_addr; elements = { %s } }\n", strings.Join(peers, ", "))
	out.WriteString("  set voice_control_ips { type ipv4_addr; flags interval; auto-merge;")
	if len(hosts) > 0 {
		fmt.Fprintf(&out, " elements = { %s };", strings.Join(hosts, ", "))
	}
	out.WriteString(" }\n  set voice_recent { type ipv4_addr; flags dynamic,timeout; timeout 2m; size 1024; }\n")
	out.WriteString("  chain voice_policy {\n" + strings.Join(d.policy, "\n") + "\n  }\n")
	var marks []int
	for mark := range d.exits {
		marks = append(marks, mark)
	}
	sort.Ints(marks)
	for _, mark := range marks {
		// NAT belongs to the old connection. On a selection change stop that
		// tuple until the client reconnects instead of leaking via its prior exit.
		fmt.Fprintf(&out, "  chain voice_exit_%x {\n    ct mark & 0x00ff0000 != { 0, 0x%08x } counter drop comment \"voice.reconnect\"\n    meta mark set 0x%x ct mark set (ct mark & 0xff00ffff) | 0x%08x accept\n  }\n", mark, mark<<16, mark, mark<<16)
	}
	return out.String()
}

func (d *discordRouting) classify() string {
	if !d.enabled() {
		if !ownsVoiceLabel() {
			return ""
		}
		return fmt.Sprintf("    meta nfproto ipv4 ct direction original ct label %d ct mark & 0x00ff0000 != 0 counter drop comment \"voice.removed\"\n", discordVoiceLabel)
	}
	// IP Discovery: UDP header + type 1, length 70, SSRC, 64 zero address
	// bytes and two zero port bytes. Ordinary RTP, STUN and QUIC do not match.
	return fmt.Sprintf(`    meta nfproto ipv4 ct direction original ip saddr @voice_clients ip daddr @voice_control_ips meta l4proto tcp ct label set ct label | %[1]d
    meta nfproto ipv4 ct direction original ip saddr @voice_clients ct label %[1]d meta l4proto tcp ct state established update @voice_recent { ip saddr timeout 2m }
    ct direction original ip saddr @voice_clients ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 } udp length 82 @th,64,32 0x00010046 @th,128,128 0 @th,256,128 0 @th,384,128 0 @th,512,128 0 @th,640,16 0 ip saddr @voice_recent counter ct label set ct label | %[1]d comment "voice.discovery"
    ct direction original ip saddr @voice_clients ip daddr != { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4 } udp length 82 @th,64,32 0x00010046 @th,128,128 0 @th,256,128 0 @th,384,128 0 @th,512,128 0 @th,640,16 0 ct label != %[1]d counter drop comment "voice.await-control"
    meta nfproto ipv4 ct direction original ct label %[1]d jump voice_policy
`, discordVoiceLabel)
}
