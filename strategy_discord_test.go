package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestDiscordSearchCatalogue(t *testing.T) {
	setup(t)
	z := &zapret2{strat: []zStrategy{transportReserve}}
	seen := map[string]bool{}
	for _, other := range tlsOptions {
		list, generated := discordCandidates(z.strat, other)
		if len(list) != 5 || len(generated) != 5 {
			t.Fatal(other, list)
		}
		for _, p := range list {
			if seen[p.Args] || strategySteps(p.Args) != p.Name || !eligiblePoolArgs(p.Args) || eligiblePoolArgs(p.Args+" --extra") {
				t.Fatal(p.Name)
			}
			seen[p.Args] = true
			video, discord, rest, ok := serviceMethods(p.Name)
			parts := strings.SplitN(p.Args, " --new ", 2)
			if !ok || video != other || rest != other || discord == other || !strings.Contains(parts[0], "discord.gg") ||
				parts[1] != "--filter-tcp=443 --payload=tls_client_hello "+zapretStepArgs[other]+" "+quicStepArgs {
				t.Fatal(p)
			}
		}
	}
	if len(seen) != 30 {
		t.Fatal(len(seen))
	}
	z.learnResult(transportReserve.Args, "reserve_browser_90s", 0, 1, "failure", "discord")
	now := time.Now()
	state := loadSearch(z.poolKey(transportReserve.Args), now)
	q := z.searchQueue(0, now, state)
	if len(q) < 6 || q[0].discordRank != 1 || !strings.HasPrefix(q[0].profile.Name, discordFamily) || !strings.HasSuffix(q[0].profile.Name, otherTLS+"fakedsplit") {
		t.Fatal(q[0])
	}
	state.record(reserveFamily(q[0].profile.Args), false, true, now, false)
	if z.searchQueue(0, now, state)[0].profile.Args == q[0].profile.Args {
		t.Fatal("cooldown ignored")
	}
}

func TestDiscordSearchAdmission(t *testing.T) {
	setup(t)
	delete(gatewayConfig.values, discordStrictKey)
	z := &zapret2{strat: []zStrategy{transportReserve}, running: transportReserve.Name, poolBusy: true}
	list, generated := discordCandidates(z.strat, "fakedsplit")
	l := &strategyLab{discordMode: true, generated: generated}
	network := z.mediaNetwork()
	calls := 0
	zapretTrialMu.Lock()
	l.screen(t.Context(), z, list, network, discordSearchPlan, false, func(_ context.Context, p zStrategy, plan screenPlan) isolatedResult {
		calls++
		sample := &strategySample{Plan: plan & screenNetwork, Windows: 12, Replies: 12, RTT: 22, Hello: true, API: true, CDN: true}
		result := isolatedResult{Measured: true, Screen: sample}
		for range z.targets() {
			result.Rows = append(result.Rows, []string{"ok"})
			result.Outcomes = append(result.Outcomes, true)
		}
		switch calls {
		case 2:
			sample.CDN = false
		case 3:
			sample.API = false
		case 4:
			sample.Hello = false
		case 5:
			result.Outcomes[0] = false
		}
		return result
	})
	if calls != 5 || len(z.strat) != 2 || len(l.rejected) != 4 || z.running != transportReserve.Name {
		t.Fatal(l.Status(), len(z.strat))
	}
	restored := &zapret2{}
	restored.load()
	if len(restored.strat) != 2 {
		t.Fatal(restored.strat)
	}
	p := restored.strat[1]
	now := time.Now()
	if p.Name != list[0].Name || !p.cachedScreen(network, discordSearchPlan, now) || p.cachedScreen(network, currentScreenPlan(), now) || p.Proof != nil || p.Qualified || p.mediaAllowed(network, now) || p.Discord != nil {
		t.Fatal(p)
	}
	q := z.searchQueue(0, now, loadSearch(z.poolKey(transportReserve.Args), now))
	if q[0].discordRank != 2 || q[0].profile.Name != p.Name {
		t.Fatal(q[0])
	}
	saved, generated := discordCandidates(z.strat, "saved")
	if len(saved) != 2 || len(generated) > 0 {
		t.Fatal(saved)
	}
	l.generated = generated
	z.strat = z.strat[:1]
	if err := l.storeScreen(t.Context(), z, p, network, discordSearchPlan, isolatedResult{}); err == nil {
		t.Fatal("recreated deleted entry")
	}
}

func TestDiscordSharedLoadFailure(t *testing.T) {
	var profiles []zStrategy
	now := time.Now()
	for i := range 22 {
		p := zStrategy{Name: fmt.Sprint(i)}
		sample := &strategySample{Plan: screenNetwork &^ screenWeb, Hello: i != 21, Windows: 12, Replies: 12, RTT: 22, Jitter: 0.6}
		p.Screen = &strategyScreen{Revision: p.mediaRevision("network"), At: now, Plan: sample.Plan | screenSites, Sample: sample, SiteOK: 22, SiteTotal: 22}
		if i == 3 || i == 8 || i == 12 {
			p.Screen.SiteOK--
		}
		if p.Screen.good() || p.Screen.discordRank() > 0 {
			t.Fatal("synthetic pass")
		}
		profiles = append(profiles, p)
	}
	summary := screenSummary(profiles, "network", now)
	if !strings.Contains(summary, "18 из 22") || !strings.Contains(summary, "speed.cloudflare.com") || screenSummary(profiles, "other", now) != "" {
		t.Fatal(summary)
	}
	profiles[0].Screen.Sample.Light = 1
	if strings.Contains(screenSummary(profiles, "network", now), "speed.cloudflare.com") {
		t.Fatal("not common")
	}
}

type discordTestTransport struct {
	code int
	data string
}

func (d discordTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != "GET" || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
		return nil, fmt.Errorf("unexpected request")
	}
	return &http.Response{StatusCode: d.code, ProtoMajor: 3, Body: io.NopCloser(strings.NewReader(d.data))}, nil
}

func TestDiscordResourceValidation(t *testing.T) {
	for _, tc := range []struct {
		api  bool
		code int
		data string
		ok   bool
	}{
		{true, 200, `{"url":"wss://gateway.discord.gg"}`, true},
		{true, 200, `{"url":"wss://gateway.discord.gg.invalid"}`, false},
		{true, 302, `{"url":"wss://gateway.discord.gg"}`, false},
		{false, 200, "\x89PNG\r\n\x1a\n" + strings.Repeat("x", 100) + "IEND\xaeB\x60\x82", true},
		{false, 200, "\x89PNG\r\n\x1a\n" + strings.Repeat("x", 100), false},
		{false, 200, "<html></html>", false},
		{false, 429, "", false},
	} {
		issue := discordResource(t.Context(), discordTestTransport{tc.code, tc.data}, tc.api)
		if (issue == "") != tc.ok {
			t.Fatal(tc, issue)
		}
	}
	if issue := labDownload(t.Context(), discordTestTransport{403, ""}, 40000); issue != "HTTP 403" {
		t.Fatal(issue)
	}
	if issue := labDownload(t.Context(), discordTestTransport{200, "abc"}, 40000); !strings.Contains(issue, "3 из 40000") {
		t.Fatal(issue)
	}
}
