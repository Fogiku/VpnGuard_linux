package main

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func TestDiscordMediaQuality(t *testing.T) {
	type path struct {
		Interface, Direction string
		Packets, Bytes       int
	}
	type window struct {
		ZapretPackets int
		Paths         []path
	}
	windows := make([]window, 6)
	for i := range windows {
		windows[i] = window{10, []path{{"wan0", "original", 10, 800}, {"wan0", "reply", 100, 90000}}}
	}
	check := func(scenario string, want bool) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"samples": windows})
		if err != nil {
			t.Fatal(err)
		}
		if err = mediaQuality(raw, "wan0", scenario); (err == nil) != want {
			t.Fatalf("%s allowed=%v error=%v", scenario, want, err)
		}
	}
	check(discordVoice, true)
	check(discordStream, true)
	w := &windows[2]
	w.Paths[1].Bytes = 400
	check(discordVoice, true)
	check(discordStream, false)
	w.Paths[0].Bytes = 90000
	check(discordStream, false) // no continuous direction
	w.Paths[1].Packets = 4
	check(discordVoice, false)
	w.Paths[1].Packets = 100
	w.Paths[1].Interface = "vpn0"
	check(discordVoice, false)
	w.Paths[1].Interface = "wan0"
	w.ZapretPackets--
	check(discordVoice, false)
	w.ZapretPackets++
	windows = windows[:5]
	check(discordVoice, false)
}

func TestDiscordStrictAdmission(t *testing.T) {
	setup(t)
	delete(gatewayConfig.values, discordStrictKey)
	m := &zapret2{strat: builtinZapretStrategies()}
	now := time.Now()
	network := m.mediaNetwork()
	if !strictDiscord() || !discordScopeBlocked(RecoveryProbeTarget{Host: "gateway.discord.gg"}) || discordScopeBlocked(RecoveryProbeTarget{Host: "example.org"}) {
		t.Fatal("strict by default for Discord")
	}
	for i := range m.strat {
		s := &m.strat[i]
		s.Qualified = true
		s.Proof = &reserveProof{Passed: true, Key: m.poolKey(s.Args), Checked: now}
	}
	require := func(want ...int) {
		t.Helper()
		for _, pool := range []string{"false", "true"} {
			gatewayConfig.values["zapret.reservePool"] = pool
			if ids := m.recoveryIndices(0); !slices.Equal(ids, want) {
				t.Fatalf("pool %s: got %v want %v", pool, ids, want)
			}
		}
	}
	require()
	s := &m.strat[2]
	s.Discord = &discordMediaProof{Revision: s.mediaRevision(network), Client: "client", Voice: now}
	require()
	s.Discord.Stream = now
	require(2)
	s.Discord.Voice = now.Add(-discordMediaTTL)
	require()
	s.Discord.Voice = now
	s.Discord.Stream = now.Add(time.Hour)
	require()
	s.Discord.Stream = now
	gatewayConfig.values["zapret.componentNetwork"] = "other-network"
	require()
	delete(gatewayConfig.values, "zapret.componentNetwork")
	require(2)
	s.Args += " changed"
	require()
}

func TestDiscordStrictBootstrap(t *testing.T) {
	setup(t)
	delete(gatewayConfig.values, discordStrictKey)
	m := &zapret2{strat: builtinZapretStrategies()}
	gatewayConfig.values["zapret.picked"] = m.strat[0].Name
	if err := stopManagedUnit(zUnit); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		m.Tick()
	}
	if active(zUnit) || m.running != "" {
		t.Fatal("unverified profile started")
	}
	now := time.Now()
	s := &m.strat[1]
	s.Discord = &discordMediaProof{Revision: s.mediaRevision(m.mediaNetwork()), Client: "A", Voice: now, Stream: now}
	m.Tick()
	if m.running != s.Name || !active(zUnit) {
		t.Fatalf("confirmed candidate not selected: %q %v", m.running, m.Status())
	}
	s.Discord = nil
	m.Tick()
	if m.running != s.Name || !active(zUnit) {
		t.Fatal("incumbent interrupted")
	}
	gatewayConfig.values["zapret.strategy"] = m.strat[2].Name
	m.Tick()
	if m.running != m.strat[2].Name {
		t.Fatal("manual selection unavailable")
	}
}

type mediaSim struct{ *simSys }

func (s mediaSim) ReadFile(name string) (string, error) {
	if name == "/proc/net/netfilter/nfnetlink_queue" {
		return "200 456 0 2 65535 0 0 1 1\n", nil
	}
	return s.simSys.ReadFile(name)
}

func TestDiscordConfirmedSession(t *testing.T) {
	sim := setup(t)
	S = mediaSim{sim}
	t.Cleanup(func() { S = sim })
	delete(gatewayConfig.values, discordStrictKey)
	gatewayConfig.values["net.wan"] = "wan0"
	m := &zapret2{strat: builtinZapretStrategies()}
	if !m.apply(0) {
		t.Fatal(m.startErr)
	}
	runtime, err := m.mediaRuntimeLocked()
	if err != nil {
		t.Fatal(err)
	}
	issue := func(scenario, client string) {
		t.Helper()
		session := discordSession{runtime: runtime, scenario: scenario, client: client}
		if err := m.startMedia(&session); err != nil {
			t.Fatal(err)
		}
		session.measured, session.token = time.Now(), "test"
		m.mediaPending = session
	}
	answer := func(first, second string, want bool) {
		t.Helper()
		if _, err := m.mediaFeedback("test", "yes", first, second); (err == nil) != want {
			t.Fatalf("accepted=%v: %v", want, err)
		}
	}
	allowed := func() bool { return m.strat[0].mediaAllowed(m.mediaNetwork(), time.Now()) }
	issue(discordVoice, "a")
	answer("yes", "unknown", false)
	answer("yes", "yes", true)
	answer("yes", "yes", false)
	issue(discordStream, "b")
	answer("yes", "yes", true)
	if allowed() {
		t.Fatal("mixed clients")
	}
	issue(discordVoice, "b")
	answer("yes", "yes", true)
	restored := &zapret2{}
	restored.load()
	if !allowed() || !restored.strat[0].mediaAllowed(restored.mediaNetwork(), time.Now()) {
		t.Fatal("missing persisted confirmations")
	}
	issue(discordStream, "b")
	if allowed() {
		t.Fatal("unfinished retest retained success")
	}
	answer("yes", "no", true)
	if allowed() {
		t.Fatal("failed stream accepted")
	}
	history := readSearchHistory(m.mediaNetwork(), time.Now())
	if len(history) != 4 || history[3].Checks["dc_stream"] != "fail" || history[0].Checks["dc_voice"] != "ok" {
		t.Fatal("invalid or duplicate media feedback", history)
	}
	issue(discordStream, "b")
	m.mediaPending.measured = time.Now().Add(-2 * time.Minute)
	answer("yes", "yes", false)
	issue(discordStream, "b")
	if err := m.saveMediaLocked(0, nil); err != nil {
		t.Fatal(err)
	}
	answer("yes", "yes", false)
	issue(discordStream, "b")
	if !m.apply(1) {
		t.Fatal(m.startErr)
	}
	answer("yes", "yes", false)
}

func TestDiscordSessionIdentity(t *testing.T) {
	sim := setup(t)
	old := flowsMod
	S = mediaSim{sim}
	t.Cleanup(func() { flowsMod = old; S = sim })
	gatewayConfig.values["net.wan"] = "wan0"
	m := &zapret2{strat: builtinZapretStrategies()}
	if !m.apply(0) {
		t.Fatal(m.startErr)
	}
	m.mediaStarted = time.Now().Add(-time.Minute)
	id := uint32(123)
	row := flowRow{Protocol: "udp", ConntrackID: &id, Source: wgMod.Clients()[0].IP, Destination: "8.8.8.8", DestinationPort: 50000, SourcePort: 4321}
	now := time.Now()
	events := &flowEventSession{last: now, frame: flowEventFrame{Epoch: "one", DrainedAtNs: now.UnixNano(), Rows: []flowLifetime{{Row: row, Generation: "one-1", ObservedNewAt: float64(now.Unix())}}}}
	flowsMod = &flowModule{at: now, events: events, rows: []flowRow{row}}
	begin := func() discordSession {
		t.Helper()
		start, err := m.mediaSnapshot(row, discordVoice)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.startMedia(&start); err != nil {
			t.Fatal(err)
		}
		return start
	}
	sample := json.RawMessage(`{"zapretPackets":8,"paths":[{"direction":"original","interface":"wan0","packets":8,"bytes":888},{"direction":"reply","interface":"wan0","packets":9,"bytes":999}]}`)
	raw, _ := json.Marshal(map[string]any{"samples": []json.RawMessage{sample, sample, sample, sample, sample, sample}})
	start := begin()
	events.frame.Rows[0].Generation = "one-2"
	if token, _ := m.finishMedia(start, row, raw); token != "" {
		t.Fatal("reused tuple accepted")
	}
	start = begin()
	if err := m.saveMediaLocked(0, nil); err != nil {
		t.Fatal(err)
	}
	if token, _ := m.finishMedia(start, row, raw); token != "" {
		t.Fatal("reset measurement accepted")
	}
	if token, detail := m.finishMedia(begin(), row, raw); token == "" {
		t.Fatal(detail)
	} else if _, err := m.mediaFeedback(token, "yes", "yes", "yes"); err != nil {
		t.Fatal(err)
	}
	if voice, stream := m.strat[0].mediaChecks(m.mediaNetwork(), time.Now()); !voice || stream {
		t.Fatal("incorrect measurement saved")
	}
	events.frame.Rows[0].ObservedNewAt = float64(m.mediaStarted.Unix() - 1)
	if _, err := m.mediaSnapshot(row, discordVoice); err == nil {
		t.Fatal("old connection accepted")
	}
}
