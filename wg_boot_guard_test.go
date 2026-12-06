package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWGBootGuardDefersPendingRelease(t *testing.T) {
	setup(t)
	oldIface := wgGuardInterface
	wgGuardInterface = ""
	t.Cleanup(func() { wgGuardInterface = oldIface })
	marker := filepath.Join(DataDir, releasePendingFile)
	if err := os.WriteFile(marker, []byte(`{"job":"pending"}`), 0600); err != nil {
		t.Fatal(err)
	}
	const iface = "vgwg0"
	installs := 0
	installer := func(got string) error {
		if got != iface {
			t.Fatalf("installed guard for %q, want %q", got, iface)
		}
		installs++
		wgGuardInterface = got
		return nil
	}
	if deferred, err := prepareWGBootGuard(iface, installer); err != nil || !deferred || installs != 0 {
		t.Fatalf("pending update: deferred=%t, installs=%d, error=%v", deferred, installs, err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if deferred, err := prepareWGBootGuard(iface, installer); err != nil || deferred || installs != 1 {
			t.Fatalf("confirmed update: deferred=%t, installs=%d, error=%v", deferred, installs, err)
		}
	}
}

func TestWireGuardExportCapturesIPv6(t *testing.T) {
	setup(t)
	peer := wgMod.d.Clients[0]
	for _, value := range []string{"0.0.0.0/0", "192.0.2.0/24", "0.0.0.0/0, ::/0"} {
		if err := setCfg("wg.allowed", value); err != nil {
			t.Fatal(err)
		}
		conf := wgMod.clientConf(peer)
		if strings.Count(conf, "::/0") != 1 || !strings.Contains(conf, "Address = "+peer.IP+"/32, fd76:706e:6775::") {
			t.Fatal("client export does not capture IPv6")
		}
	}
	if strings.Contains(wgMod.conf(false), "::/0") {
		t.Fatal("client IPv6 route was installed as a server peer prefix")
	}
}

func TestWGBootGuardIsolatedKernel(t *testing.T) {
	if os.Getenv("VPNGUARD_NETNS_TEST") != "1" {
		t.Skip("requires isolated Linux network namespace")
	}
	oldS := S
	S = realSys{}
	t.Cleanup(func() { S = oldS })
	client, wan := kernelNamespace(t), kernelNamespace(t)
	commands := [][]string{
		{"ip", "link", "add", "vgwg0", "type", "veth", "peer", "name", "client0"},
		{"ip", "link", "set", "client0", "netns", client},
		{"ip", "link", "add", "vgwan0", "type", "veth", "peer", "name", "uplink0"},
		{"ip", "link", "set", "uplink0", "netns", wan},
		{"ip", "addr", "add", "198.18.11.1/24", "dev", "vgwg0"},
		{"ip", "addr", "add", "198.18.12.1/24", "dev", "vgwan0"},
		{"ip", "-6", "addr", "add", "2001:db8:11::1/64", "dev", "vgwg0", "nodad"},
		{"ip", "-6", "addr", "add", "2001:db8:12::1/64", "dev", "vgwan0", "nodad"},
		{"ip", "link", "set", "vgwg0", "up"},
		{"ip", "link", "set", "vgwan0", "up"},
		{"nsenter", "-t", client, "-n", "ip", "link", "set", "client0", "up"},
		{"nsenter", "-t", wan, "-n", "ip", "link", "set", "uplink0", "up"},
		{"nsenter", "-t", client, "-n", "ip", "addr", "add", "198.18.11.2/24", "dev", "client0"},
		{"nsenter", "-t", wan, "-n", "ip", "addr", "add", "198.18.12.2/24", "dev", "uplink0"},
		{"nsenter", "-t", client, "-n", "ip", "-6", "addr", "add", "2001:db8:11::2/64", "dev", "client0", "nodad"},
		{"nsenter", "-t", wan, "-n", "ip", "-6", "addr", "add", "2001:db8:12::2/64", "dev", "uplink0", "nodad"},
		{"nsenter", "-t", client, "-n", "ip", "route", "add", "default", "via", "198.18.11.1"},
		{"nsenter", "-t", wan, "-n", "ip", "route", "add", "default", "via", "198.18.12.1"},
		{"nsenter", "-t", client, "-n", "ip", "-6", "route", "add", "default", "via", "2001:db8:11::1"},
		{"nsenter", "-t", wan, "-n", "ip", "-6", "route", "add", "default", "via", "2001:db8:12::1"},
		{"sysctl", "-w", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1"},
	}
	for _, cmd := range commands {
		kernelCommand(t, cmd...)
	}
	ping := func(family, addr string, pass bool) {
		t.Helper()
		out, err := exec.Command("nsenter", "-t", client, "-n", "ping", family, "-c", "3", "-W", "2", addr).CombinedOutput()
		if (err == nil) != pass {
			t.Fatalf("ping %s, expected success=%t, got %v: %s", addr, pass, err, out)
		}
		if !pass {
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 1 {
				t.Fatalf("ping did not complete as a delivery probe: %v: %s", err, out)
			}
		}
	}
	ping("-4", "198.18.12.2", true)
	ping("-6", "2001:db8:12::2", true)

	guard, err := wgBootGuardRules("vgwg0")
	if err != nil {
		t.Fatal(err)
	}
	load := func(script string) {
		t.Helper()
		if out, code := S.Run(5*time.Second, script, "nft", "-f", "-"); code != 0 {
			t.Fatal(out)
		}
	}
	load(guard)
	ping("-4", "198.18.12.2", false)
	ping("-6", "2001:db8:12::2", false)
	load(`table inet test_ready {
  chain classify {
    type filter hook prerouting priority mangle; policy accept;
    iifname "vgwg0" meta mark set 0x14
  }
}`)
	ping("-4", "198.18.12.2", false)
	load(wgBootGuardReadyRules("vgwg0"))
	ping("-4", "198.18.12.2", true)
	ping("-6", "2001:db8:12::2", false)
}
