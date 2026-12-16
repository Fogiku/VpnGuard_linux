package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func rtcFixture(t *testing.T, z *zapret2) rtcSettings {
	t.Helper()
	var fields = map[string]string{"enable": "true", "token": strings.Repeat("x", 40), "guild": "1", "channel": "2", "require": "true", "debug": "false", "timeout": "60", "quick": "12", "stability": "60", "count": "2"}
	if _, err := z.configureRTC("rtc-save", fields); err != nil {
		t.Fatal(err)
	}
	return rtcConfig()
}
func TestRTCPrivate(t *testing.T) {
	setup(t)
	z := &zapret2{}
	key := z.poolKey(transportReserve.Args)
	c := rtcFixture(t, z)
	secret := readBot()
	if !c.mandatory() || secret == "" || key == z.poolKey(transportReserve.Args) || !z.controller.checkRTC {
		t.Fatal("missing invalidation")
	}
	if st, e := os.Stat(filepath.Join(DataDir, rtcSecret)); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("bad permissions", e)
	}
	raw, _ := json.Marshal([]any{rtcActions(), gatewayConfig.values, z.controllerTables(time.Now())})
	if strings.Contains(string(raw), secret) {
		t.Fatal("secret in dashboard, configuration or reports")
	}
	if _, err := z.configureRTC("rtc-delete", nil); err != nil || rtcConfig().Enabled || readBot() != "" || key != z.poolKey(transportReserve.Args) {
		t.Fatal("delete", err)
	}
}
func rtcPass(c rtcSettings, id string) rtcReport {
	r := rtcReport{Status: testPass, Plugin: "1", ID: id, Scope: c.scope(), Protocol: 8, StableMS: 60000, VoiceACK: 2, GatewayACK: 2, Host: "unit.discord.media", IP: "192.0.2.1", Port: 50123, Sent: 2, Received: 2, Bytes: 74, Queue: "VERIFIED", Packets: 2, Profile: "PROFILE_NOT_MATCHED", Mode: "aead_aes256_gcm_rtpsize", DAVE: "v1 · SOLO_PENDING"}
	for _, s := range rtcSteps {
		r.Steps = append(r.Steps, rtcStep{Name: s, Status: testPass})
	}
	return r
}
func TestRTCAdmissionAndSearch(t *testing.T) {
	setup(t)
	z := &zapret2{strat: builtinZapretStrategies(), running: "fake"}
	now := time.Now().UTC()
	b, _ := readLedger(z.mediaNetwork(), now)
	p := transportReserve
	r := b.add(p, "seed", "fixture", now)
	run := func(reports ...rtcReport) {
		b.begin(r, now)
		z.recordQualification(b, r, p, qualification{result: testPass, samples: []isolatedResult{completedSample(), completedSample()}, rtc: reports}, screenTargets(fullPlan), now)
	}
	run()
	if len(z.poolSlots(0, now)) != 1 {
		t.Fatal("web-only default")
	}
	c := rtcFixture(t, z)
	if len(z.poolSlots(0, now)) != 0 || !strings.Contains(r.coverage(c), "PARTIALLY") {
		t.Fatal("old proof")
	}
	if z.schedule(b, now).kind != rtcBaseline {
		t.Fatal("no baseline")
	}
	a, d := rtcPass(c, "first"), rtcPass(c, "second")
	for _, change := range []func(*rtcReport){
		func(x *rtcReport) { x.Received = 1 }, func(x *rtcReport) { x.GatewayACK = 0 }, func(x *rtcReport) { x.StableMS = 59000 },
		func(x *rtcReport) { x.Steps[4].Status = testSkipped }, func(x *rtcReport) { x.Queue = "" }, func(x *rtcReport) { x.Scope = "other" },
		func(x *rtcReport) { x.ID = "first" }, func(x *rtcReport) { x.DAVE = "" }, func(x *rtcReport) { x.Code = "BOT_AUTH_FAILED"; x.Status = testFail },
	} {
		incomplete := rtcPass(c, "second")
		change(&incomplete)
		run(a, incomplete)
		if r.Result != testUnclear || r.Failures != 0 || len(z.poolSlots(0, now)) != 0 {
			t.Fatal("accepted incomplete or attributed environment error", r.Result)
		}
	}
	run(a, d)
	if !r.RTCVerified || r.Result != testPass || len(z.poolSlots(0, now)) != 1 {
		t.Fatal("no proof", r.Result)
	}
	failure := rtcTimeout()
	failure.ID, failure.Scope, failure.Host, failure.Port = "failed", c.scope(), a.Host, a.Port
	run(failure)
	if r.Status != retryState || len(z.poolSlots(0, now)) != 0 || r.Next.Sub(now) != retryPeriod() || z.running != "fake" {
		t.Fatal("bad reserve withdrawal", r.Status)
	}
	count := 0
	for _, option := range b.rtcOptions(c, now) {
		profile := option.profile
		v, ok := parseRTC(profile.Args)
		if !ok || v.udp == 0 || v.tls != 0 || v.base != p.Args || !eligiblePoolArgs(profile.Args) || eligiblePoolArgs(profile.Args+" --unknown") {
			t.Fatal("unbounded RTC recipe", profile)
		}
		count++
	}
	if count != 2 {
		t.Fatal(count)
	}
	if err := b.save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := readLedger(b.Scope, now)
	if err != nil || len(reloaded.RTC) != len(b.RTC) || reloaded.Rows[draftHash(p.Args)].RTCID != "failed" {
		t.Fatal("lost RTC history", err)
	}
}

type rtcFake struct{ calls int }

func (*rtcFake) validate() error { return nil }
func (f *rtcFake) run(context.Context, zStrategy, bool) rtcReport {
	f.calls++
	return rtcReport{Status: testFail, Code: "DISCORD_RATE_LIMIT", Retry: 900}
}
func TestRTCRateAndCancellation(t *testing.T) {
	setup(t)
	z := &zapret2{}
	c := rtcFixture(t, z)
	f := &rtcFake{}
	q := qualification{result: testFail}
	c.qualify(t.Context(), transportReserve, &q, f)
	q.result = testPass
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.qualify(ctx, transportReserve, &q, f)
	if f.calls != 0 {
		t.Fatal("RTC ran before preflight or after cancel")
	}
	q.result = testPass
	c.qualify(t.Context(), transportReserve, &q, f)
	c.admit(transportReserve, &q)
	if f.calls != 1 || q.result != testUnclear {
		t.Fatal("rate handling")
	}
	b := &strategyLedger{}
	now := time.Now()
	b.keepRTC(q.rtc[0], now)
	if b.rtcTask(c, now, true).kind != "" || b.rtcTask(c, now.Add(15*time.Minute), true).kind != rtcBaseline {
		t.Fatal("retry after")
	}
	c.Required = false
	q.result = testPass
	c.admit(transportReserve, &q)
	if q.result != testPass || q.rtcVerified {
		t.Fatal("optional scope")
	}
}
func TestRTCRoutesAndRecipes(t *testing.T) {
	setup(t)
	if strings.Contains(zapretCounterChain("match", ""), "zapret.queue.rtc") {
		t.Fatal("unexpected capture")
	}
	for u := range rtcUDP {
		for v := range rtcTLS {
			if u+v == 0 {
				continue
			}
			variant := rtcVariant{transportReserve.Args, u, v}
			args := variant.profile().Args
			if got, ok := parseRTC(args); !ok || got != variant {
				t.Fatal(args)
			}
			if err := S.WriteFile(zArgs, args, 0644); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(zapretCounterChain("match", ""), "udp length 82 @th,64,32 0x00010046") != (u != 0) {
				t.Fatal("discovery filter mismatch")
			}
		}
	}
}

// Called only by TestZapretTrialLinux after the parent queue has stopped.
// No external connectivity or bot, only the packet shape and the real daemon.
func testRTCQueue(t *testing.T, parent string) {
	const client = `import json,socket,struct
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as receiver:
    receiver.bind(('192.0.2.5',0))
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sender:
        sender.sendto(struct.pack('!HHI66x',1,70,100001),receiver.getsockname())
        receiver.settimeout(4)
        while len(receiver.recv(1024))!=74:
            pass
print(json.dumps(dict(Sent=1,Status='NOT_TESTED')))`
	for _, u := range []int{0, 1, 2} {
		p := rtcVariant{transportReserve.Args, u, 1}.profile()
		job := map[string]any{"parent": parent, "args": strings.Fields(p.Args), "rtcProbe": client, "rtc": map[string]int{"Timeout": 15, "Duration": 10}, "video": "jNQXAC9IVRw"}
		raw, _ := json.Marshal(job)
		out, code := S.Run(25*time.Second, string(raw), "unshare", "--mount", "--pid", "--fork", "--kill-child=KILL", "--mount-proc", "--", "python3", "-I", "-c", reservePoolWorker)
		var result isolatedResult
		if code != 0 || json.Unmarshal([]byte(out), &result) != nil || result.RTC == nil || result.RTC.Queue != "VERIFIED" || (result.RTC.Profile == "discord_ip_discovery · fake") != (u != 0) {
			t.Fatalf("RTC U%d: %d %s", u, code, out)
		}
		t.Log(result.RTC.Queue, result.RTC.Profile)
	}
}
