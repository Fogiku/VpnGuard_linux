package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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
	baseline, stop := startFixtureQueue(t, nil)
	defer stop()
	ownsQueue := func() bool { return zapretQueueOwner() == strconv.Itoa(baseline.Process.Pid) }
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
	for _, cmd := range [][]string{
		{"ip", "link", "set", "lo", "up"},
		{"ip", "addr", "add", "192.0.2.5/32", "dev", "lo"},
		{"sysctl", "-w", "net.netfilter.nf_conntrack_acct=1"},
	} {
		if out, code := run(cmd[0], cmd[1:]...); code != 0 {
			t.Fatalf("%v: %s", cmd, out)
		}
	}
	t.Run("bound-UDP-queue-window", testBoundApplicationQueueWindow)
	t.Run("restart-and-throughput", func(t *testing.T) { testNFQueueRestartAndThroughput(t, stop) })
	t.Run("qualification-live-address-reload", testNFQueueLiveAddressReload)
	t.Run("discord-discovery", func(t *testing.T) { testRTCQueue(t, initial) })

}

func testBoundApplicationQueueWindow(t *testing.T) {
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

func startFixtureQueue(t *testing.T, stdout io.Writer, args ...string) (*exec.Cmd, func()) {
	t.Helper()
	c := exec.Command("/opt/zapret2/nfq2/nfqws2", append([]string{"--qnum=200"}, args...)...)
	c.Dir, c.Stdout, c.Stderr = "/opt/zapret2", stdout, os.Stderr
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	stop := sync.OnceFunc(func() { _ = c.Process.Kill(); _ = c.Wait() })
	t.Cleanup(stop)
	deadline := time.Now().Add(5 * time.Second)
	for zapretQueueOwner() != strconv.Itoa(c.Process.Pid) {
		if time.Now().After(deadline) {
			t.Fatal("queue owner never became ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return c, stop
}

func testNFQueueRestartAndThroughput(t *testing.T, stop func()) {
	address := net.IPv4(192, 0, 2, 5)
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: address})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: address})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	port := tcp.Addr().(*net.TCPAddr).Port
	udpPort := udp.LocalAddr().(*net.UDPAddr).Port
	rules := fmt.Sprintf(`table inet vg_nfq_fixture {
	chain tcp_restart { type filter hook output priority mangle; policy accept;
		ip daddr 192.0.2.5 tcp dport %d ct direction original ct original packets 1-9 counter queue num 200 bypass
	}
	chain udp_profile { type filter hook output priority mangle; policy accept;
		ip daddr 192.0.2.5 udp dport %d meta mark 0x1e counter queue num 200
	}
}`, port, udpPort)
	if out, code := S.Run(5*time.Second, rules, "nft", "-f", "-"); code != 0 {
		t.Fatal(out)
	}
	defer run("nft", "delete", "table", "inet", "vg_nfq_fixture")
	go func() {
		for {
			c, err := tcp.AcceptTCP()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	connect := func() net.Conn {
		t.Helper()
		c, err := net.DialTimeout("tcp4", tcp.Addr().String(), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	stream := connect()
	defer stream.Close()
	exchange := func(c net.Conn, value byte) {
		t.Helper()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte{value}); err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		if _, err := io.ReadFull(c, reply[:]); err != nil || reply[0] != value {
			t.Fatalf("TCP marker %d lost: %v", value, err)
		}
	}
	exchange(stream, 1)
	restart := time.Now()
	stop()
	if zapretQueueOwner() != "" {
		t.Fatal("queue still owned during restart")
	}
	exchange(stream, 2)
	duringGap := connect()
	exchange(duringGap, 3)
	_ = duringGap.Close()
	_, stopRestarted := startFixtureQueue(t, nil)
	defer stopRestarted()
	restartElapsed := time.Since(restart)
	exchange(stream, 4)
	after := connect()
	exchange(after, 5)
	_ = after.Close()
	if out, code := run("nft", "list", "chain", "inet", "vg_nfq_fixture", "tcp_restart"); code != 0 || queuedProbePackets(out) < 3 {
		t.Fatalf("TCP did not enter the real queue: %s", out)
	}
	t.Logf("nfqws2 restart window %v: existing stream and new connections worked", restartElapsed.Round(time.Millisecond))

	measure := func(mark uint32) time.Duration {
		t.Helper()
		dialer, err := dnsUpstreamDialer(dnsEgressBinding{"lo", mark})
		if err != nil {
			t.Fatal(err)
		}
		c, err := dialer.DialContext(t.Context(), "udp4", udp.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = udp.SetReadDeadline(time.Now().Add(8 * time.Second))
		var payload, received [512]byte
		start := time.Now()
		for i := 0; i < 256; i++ {
			payload[0] = byte(i)
			if _, err := c.Write(payload[:]); err != nil {
				t.Fatal(err)
			}
			if n, _, err := udp.ReadFromUDP(received[:]); err != nil || n != len(payload) || received != payload {
				t.Fatalf("UDP datagram %d: size=%d err=%v", i, n, err)
			}
		}
		return time.Since(start)
	}
	plain, queued := measure(0), measure(zapretAppProbeMark)
	out, code := run("nft", "list", "chain", "inet", "vg_nfq_fixture", "udp_profile")
	raw, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	depth, drops, ok := nfqLoad(string(raw))
	if err != nil || !ok || code != 0 || queuedProbePackets(out) != 256 || drops != 0 {
		t.Fatalf("NFQUEUE counters: %s depth=%d drops=%d err=%v", out, depth, drops, err)
	}
	t.Logf("UDP, 256 × 512 bytes: plain %.0f packets/s, NFQUEUE %.0f packets/s, queue drops %d", 256/plain.Seconds(), 256/queued.Seconds(), drops)
}

func testNFQueueLiveAddressReload(t *testing.T) {
	kernelCommand(t, "ip", "addr", "add", "192.0.2.6/32", "dev", "lo")
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.LocalAddr().(*net.UDPAddr).Port
	dir, err := os.MkdirTemp("", "vpnguard-nfq-reload-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path, debug := filepath.Join(dir, "addresses"), filepath.Join(dir, "nfqws2.log")
	trace, err := os.Create(debug)
	if err != nil {
		t.Fatal(err)
	}
	defer trace.Close()
	addresses := []string{"192.0.2.5", "192.0.2.6"}
	lists := map[string]string{path: addresses[0] + "\n"}
	if err := updateZapretLists(nil, lists); err != nil {
		t.Fatal(err)
	}
	worker, stop := startFixtureQueue(t, trace, "--debug=1", "--filter-l3=ipv4", "--filter-udp="+strconv.Itoa(port), "--ipset="+path)
	defer stop()
	rules := fmt.Sprintf(`table inet vg_nfq_reload {
 chain sample { type filter hook output priority mangle; policy accept;
   ip daddr {192.0.2.5, 192.0.2.6} udp dport %d counter queue num 200
 }
}`, port)
	if out, code := S.Run(4*time.Second, rules, "nft", "-f", "-"); code != 0 {
		t.Fatal(out)
	}
	defer run("nft", "delete", "table", "inet", "vg_nfq_reload")

	var sockets [2]*net.UDPConn
	for i, ip := range addresses {
		socket, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(ip), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		sockets[i] = socket
	}
	seconds := 20
	if setting := os.Getenv("VPNGUARD_NFQUEUE_SOAK_SECONDS"); setting != "" {
		seconds, err = strconv.Atoi(setting)
		if err != nil || seconds < 5 || seconds > 1800 {
			t.Fatal("VPNGUARD_NFQUEUE_SOAK_SECONDS must be an integer from 5 to 1800")
		}
	}
	started := time.Now()
	changes, packets := 0, 0
	var maxDelay time.Duration
	var received [1]byte
	send := func(socket *net.UDPConn) {
		t.Helper()
		sent := time.Now()
		_ = listener.SetReadDeadline(sent.Add(time.Second))
		if _, err := socket.Write([]byte{byte(packets)}); err != nil {
			t.Fatal(err)
		}
		if n, _, err := listener.ReadFromUDP(received[:]); err != nil || n != 1 || received[0] != byte(packets) {
			t.Fatalf("canary %d was lost during list publication: %v", packets, err)
		}
		packets++
		maxDelay = max(maxDelay, time.Since(sent))
	}
	for time.Since(started) < time.Duration(seconds)*time.Second {
		nextChange := started.Add(time.Duration(changes+1) * time.Second)
		if time.Now().After(nextChange) {
			changes++
			address := addresses[changes%2]
			next := map[string]string{path: address + "\n"}
			if err := updateZapretLists(lists, next); err != nil {
				t.Fatal(err)
			}
			lists = next
			// A new flow performs profile lookup. The long-lived flows below
			// exercise the cached connection state during the same change.
			check, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP(address), Port: port})
			if err != nil {
				t.Fatal(err)
			}
			send(check)
			_ = check.Close()
		}
		for _, socket := range sockets {
			send(socket)
		}
		time.Sleep(50 * time.Millisecond)
	}
	queueStats, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	depth, drops, ok := nfqLoad(string(queueStats))
	if err != nil || !ok || drops != 0 || zapretQueueOwner() != strconv.Itoa(worker.Process.Pid) {
		t.Fatalf("queue changed or dropped packets: owner=%s depth=%d drops=%d err=%v", zapretQueueOwner(), depth, drops, err)
	}
	output, code := run("nft", "list", "chain", "inet", "vg_nfq_reload", "sample")
	if code != 0 || queuedProbePackets(output) != packets {
		t.Fatalf("packet counter mismatch, sent %d: %s", packets, output)
	}
	stop()
	log, err := os.ReadFile(debug)
	if err != nil || strings.Count(string(log), "Loaded 1 ip/subnets") < changes ||
		!strings.Contains(string(log), "ipset check for 192.0.2.6 : positive") {
		t.Fatalf("no proof that nfqws2 consumed the replacement list: changes=%d reads=%d err=%v", changes, strings.Count(string(log), "Loaded 1 ip/subnets"), err)
	}
	t.Logf("LAB QUALIFICATION: %v, %d ipset changes, %d UDP canaries, %d queue drops, max delivery delay %v, queue owner stayed %d",
		time.Since(started).Round(time.Millisecond), changes, packets, drops, maxDelay.Round(time.Microsecond), worker.Process.Pid)
}
