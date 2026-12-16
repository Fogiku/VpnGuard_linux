package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestLabSampleRequirements(t *testing.T) {
	if !gatewayHello([]byte(`{"op":10,"d":{"heartbeat_interval":41250}}`)) {
		t.Fatal("valid hello")
	}
	for _, bad := range []string{`{"op":10}`, `{"op":1,"d":{"heartbeat_interval":1}}`, `{"op":10,"d":{"heartbeat_interval":0}}`, `[]`} {
		if gatewayHello([]byte(bad)) {
			t.Fatal(bad)
		}
	}
	good := strategySample{Plan: (screenNetwork &^ screenWeb), Hello: true, Windows: 12, Replies: 12, Light: 6, Video: 6, RTT: 70, Jitter: 15}
	if !good.good() {
		t.Fatal(good)
	}
	for _, change := range []func(*strategySample){
		func(s *strategySample) { s.Hello = false }, func(s *strategySample) { s.Windows-- }, func(s *strategySample) { s.Replies-- },
		func(s *strategySample) { s.Light-- }, func(s *strategySample) { s.Video-- }, func(s *strategySample) { s.RTT = 251 }, func(s *strategySample) { s.Jitter = 61 },
	} {
		s := good
		change(&s)
		if s.good() {
			t.Fatal(s)
		}
	}
}

func TestLabLoopback(t *testing.T) {
	// Real UDP and HTTP/3, limited to loopback. A wrong transaction precedes
	// every valid binding response to exercise late packet rejection.
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		for {
			buf := make([]byte, 32)
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			if n != 20 || binary.BigEndian.Uint32(buf[4:]) != 0x2112a442 {
				continue
			}
			binary.BigEndian.PutUint16(buf, 0x101)
			binary.BigEndian.PutUint16(buf[2:], 12)
			binary.BigEndian.PutUint16(buf[20:], 0x20)
			binary.BigEndian.PutUint16(buf[22:], 8)
			buf[25] = 1
			buf[8] ^= 1
			server.WriteTo(buf, addr)
			buf[8] ^= 1
			server.WriteTo(buf, addr)
		}
	}()
	socket, err := net.Dial("udp4", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	cert, leaf := fixture.TLS.Certificates[0], fixture.Certificate()
	fixture.Close()
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	h3 := http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		if r.Host != "speed.cloudflare.com" || r.URL.Path != "/__down" || size != 40000 && size != 625000 {
			w.WriteHeader(400)
			return
		}
		w.Write(make([]byte, size))
	})}
	go func() { _ = h3.Serve(pc) }()
	defer h3.Close()
	tr := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "example.com"},
		Dial: func(ctx context.Context, _ string, config *tls.Config, opts *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, pc.LocalAddr().String(), config, opts)
		}}
	defer tr.Close()
	step := 250 * time.Millisecond
	if os.Getenv("VPNGUARD_FULL_SCREEN") == "1" {
		step = 5 * time.Second
	}
	sample := sampleControls(t.Context(), step, nil, socket, tr, (screenNetwork &^ screenWeb))
	if sample.Controls == nil || !sample.Controls.GoogleSelected || sample.Controls.Google != 12 || sample.Controls.Cloudflare != -1 {
		t.Fatal(sample.Controls)
	}
	t.Log(sample.description())
	if sample.Hello || sample.good() {
		t.Fatal("synthetic traffic was counted as a Discord Hello")
	}
	sample.Hello = true
	if !sample.good() {
		t.Fatal(sample)
	}
}

func TestStrategyLabLifecycle(t *testing.T) {
	setup(t)
	z := mod("zapret").(*zapret2)
	l := mod("strategies").(*strategyLab)
	before := z.running
	if before == "" || !active(zUnit) || !moduleOperational(l) {
		t.Fatal("fixture not active")
	}
	if err := setModuleLifecycle(l.ID(), false); err != nil {
		t.Fatal(err)
	}
	if moduleOperational(l) || panelFeatures()[l.ID()].Enabled || !moduleOperational(z) {
		t.Fatal("lifecycle not separated")
	}
	if _, err := z.Do("pick", nil); !errors.Is(err, errStrategyModule) {
		t.Fatal(err)
	}
	if _, err := l.Do("screen", nil); !errors.Is(err, errStrategyModule) {
		t.Fatal(err)
	}
	if _, err := trialZapretPreset(z.strat[0].Name, "http"); !errors.Is(err, errStrategyModule) {
		t.Fatal(err)
	}
	z.Tick()
	if z.running != before || !active(zUnit) {
		t.Fatal("live profile changed")
	}
	if err := setModuleLifecycle(l.ID(), true); err != nil {
		t.Fatal(err)
	}
	if !moduleOperational(l) || !panelFeatures()[l.ID()].Enabled {
		t.Fatal("not restored")
	}
	if _, err := l.Do("screen", nil); err == nil {
		t.Fatal("simulated deployment accepted")
	}
}

func TestStrategyLabWithoutBaseline(t *testing.T) {
	setup(t)
	gatewayConfig.values["strategies.stun"] = "true"
	gatewayConfig.values["strategies.sites"] = "false"
	gatewayConfig.values["strategies.video"] = "true"
	gatewayConfig.values["strategies.light"] = "true"
	gatewayConfig.values["strategies.discordWeb"] = "false"
	if err := stopManagedUnit(zUnit); err != nil {
		t.Fatal(err)
	}
	z := &zapret2{strat: builtinZapretStrategies()}
	z.strat = append(z.strat, z.strat[0], zStrategy{Name: "custom", Args: "custom"})
	list := screenCandidates(z.strat, "")
	if len(list) != 4 || len(screenCandidates(z.strat, "custom")) != 0 || len(screenCandidates(list, list[2].Name)) != 1 {
		t.Fatal("candidate filtering")
	}
	z.strat = z.strat[:4]
	l := &strategyLab{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l.cancel = cancel
	z.poolBusy = true
	zapretTrialMu.Lock()
	network := z.mediaNetwork()
	calls := 0
	l.screen(ctx, z, list, network, (screenNetwork &^ screenWeb), false, func(_ context.Context, p zStrategy, _ screenPlan) isolatedResult {
		calls++
		sample := &strategySample{Plan: (screenNetwork &^ screenWeb), Hello: true, Windows: 12, Replies: 12, Light: 6, Video: 6, RTT: 40, Jitter: 1}
		if calls == 2 {
			sample.Replies--
		}
		if calls == 3 {
			return isolatedResult{Detail: "no lab"}
		}
		return isolatedResult{Measured: true, Passed: sample.good(), Screen: sample}
	})
	if calls != 4 || z.poolBusy || l.cancel != nil || !strings.Contains(l.Status().Why, "2 из 4") {
		t.Fatal(calls, l.Status())
	}
	restored := &zapret2{}
	restored.load()
	first := restored.strat[0]
	if first.Screen == nil || !first.Screen.Sample.good() || first.Qualified || first.Proof != nil || active(zUnit) {
		t.Fatal("incorrect admission")
	}
	if first.screenResult(network, time.Now().Add(24*time.Hour)) != nil || first.screenResult("other", time.Now()) != nil {
		t.Fatal("stale")
	}
	if restored.strat[1].Screen.Sample.good() || restored.strat[2].Screen.Sample != nil {
		t.Fatal("bad outcome")
	}
	previous := z.strat[0].Screen
	if l.storeScreen(ctx, z, first, "other", (screenNetwork&^screenWeb), isolatedResult{}) == nil {
		t.Fatal("different network")
	}
	cancel()
	if l.storeScreen(ctx, z, first, network, (screenNetwork&^screenWeb), isolatedResult{}) == nil || z.strat[0].Screen != previous {
		t.Fatal("cancelled result saved")
	}
}
