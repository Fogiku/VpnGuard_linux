package main

import (
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestZapretTrialSelection(t *testing.T) {
	setup(t)
	m := mod("zapret").(*zapret2)
	if _, err := m.Do("trial", map[string]string{"preset": "--daemon"}); err == nil {
		t.Fatal("accepted unknown preset")
	}
	for _, preset := range builtinZapretStrategies() {
		msg, err := m.Do("trial", map[string]string{"preset": preset.Name})
		if err != nil || !strings.Contains(msg, fmt.Sprintf("%x", sha256.Sum256([]byte(preset.Args+"\n")))) || !strings.Contains(msg, "Симулятор") {
			t.Fatal(msg, err)
		}
	}
}

func TestZapretTrialLinux(t *testing.T) {
	if os.Getenv("VPNGUARD_TEST_NFQWS2_TRIAL") != "1" {
		t.Skip("requires disposable Linux namespace and installed zapret2")
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	initial, err := os.Readlink("/proc/1/ns/net")
	if err != nil || current == initial {
		t.Fatal("disposable parent network namespace required", err)
	}
	oldSys, oldSim := S, Sim
	S, Sim = realSys{}, false
	defer func() { S, Sim = oldSys, oldSim }()
	baseline := exec.Command("/opt/zapret2/nfq2/nfqws2", "--qnum=200")
	baseline.Dir = "/opt/zapret2"
	baseline.Stderr = os.Stderr
	if err := baseline.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { baseline.Process.Kill(); baseline.Wait() }()
	ownsQueue := func() bool {
		raw, _ := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
		for _, row := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(row)
			if len(fields) >= 2 && fields[0] == "200" && fields[1] == strconv.Itoa(baseline.Process.Pid) {
				return true
			}
		}
		return false
	}
	deadline := time.Now().Add(5 * time.Second)
	for !ownsQueue() {
		if time.Now().After(deadline) {
			t.Fatal("baseline queue unavailable")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, p := range zapretRecoveryPresets() {
		started := time.Now()
		msg, err := trialZapretArgs(p.Name, p.Args, "http")
		if err != nil || !strings.Contains(msg, "оба контрольных HTTP-ответа") || !ownsQueue() {
			t.Fatal(msg, err)
		}
		t.Logf("%s · %v", msg, time.Since(started).Round(time.Millisecond))
	}
	// A candidate that fails to parse must release its namespace without touching the baseline.
	out, code := S.Run(12*time.Second, "", "unshare", "--net", "--pid", "--fork", "--kill-child=KILL", "--mount-proc", "--", "python3", "-I", "-c", zapretTrialWorker, current, "startup", "--qnum=200", "--lua-init=@lua/missing-test-script.lua")
	if code == 0 || !strings.Contains(out, "до готовности") || !ownsQueue() {
		t.Fatalf("failed candidate: %d %s", code, out)
	}

	t.Run("composed-TLS-and-QUIC-profiles", func(t *testing.T) {
		profiles := testScopedProfiles()
		args, err := composeZapretApplicationProfiles(builtinZapretStrategies()[0].Args, profiles)
		if err != nil {
			t.Fatal(err)
		}
		if report, err := trialZapretArgs("TLS + QUIC in one queue", args, "http"); err != nil || !ownsQueue() {
			t.Fatal(report, err)
		} else {
			t.Log(report)
		}
	})
	t.Run("bound-UDP-queue-window", testBoundApplicationQueueWindow)

}

func testBoundApplicationQueueWindow(t *testing.T) {
	for _, cmd := range [][]string{
		{"ip", "link", "set", "lo", "up"},
		{"ip", "addr", "add", "192.0.2.5/32", "dev", "lo"},
		{"sysctl", "-w", "net.netfilter.nf_conntrack_acct=1"},
	} {
		if out, code := run(cmd[0], cmd[1:]...); code != 0 {
			t.Fatalf("%v: %s", cmd, out)
		}
	}
	target := applicationTarget{policy: ApplicationPolicy{URL: "https://app.example/", Transport: "quic"},
		host: "app.example", addr: netip.MustParseAddrPort("192.0.2.5:443")}
	listener, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(target.addr))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if out, code := S.Run(4*time.Second, zapretAppProbeRules(target, "lo"), "nft", "-f", "-"); code != 0 {
		t.Fatalf("bound queue rules: %s", out)
	}
	defer run("nft", "delete", "table", "inet", zapretAppProbeTable)
	dialer, err := dnsUpstreamDialer(dnsEgressBinding{"lo", zapretAppProbeMark})
	if err != nil {
		t.Fatal(err)
	}
	bound, err := dialer.DialContext(t.Context(), "udp4", target.addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer bound.Close()
	ordinary, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target.addr))
	if err != nil {
		t.Fatal(err)
	}
	defer ordinary.Close()
	_ = listener.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1)
	for i := 0; i < 17; i++ {
		var path net.Conn = bound
		if i == 16 {
			path = ordinary
		}
		if _, err := path.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := listener.ReadFromUDP(buf); err != nil || buf[0] != byte(i) {
			t.Fatalf("datagram %d: %v", i, err)
		}
	}
	output, code := run("nft", "list", "chain", "inet", zapretAppProbeTable, "test")
	queued := queuedProbePackets(output)
	if code != 0 || queued != 9 {
		t.Fatalf("queued %d out of 17 datagrams: %s", queued, output)
	}
	t.Logf("%d of 16 marked datagrams entered NFQUEUE, all reached the receiver", queued)
}
