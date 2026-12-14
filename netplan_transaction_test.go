package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type testNetplanSys struct {
	Sys
	t      *testing.T
	events []string
	boot   string
}

func (s *testNetplanSys) ReadFile(name string) (string, error) {
	if name == "/proc/sys/kernel/random/boot_id" {
		return s.boot, nil
	}
	return s.Sys.ReadFile(name)
}

func (s *testNetplanSys) Run(timeout time.Duration, input, name string, args ...string) (string, int) {
	switch name {
	case "systemd-run":
		marker := filepath.Join(DataDir, netplanPendingFile)
		if _, err := os.Stat(marker); !os.IsNotExist(err) || !slices.Contains(args, "--netplan-rollback") {
			s.t.Fatalf("the independent timer must start before journaling the candidate: %v %v", err, args)
		}
		s.events = append(s.events, "timer")
		return "", 0
	case "networkctl":
		return "Network File: /run/systemd/network/10-netplan-lo.network\n", 0
	case "netplan":
		if args[0] == "generate" {
			root := args[2]
			candidate := filepath.Join(root, "run", "netplan", netplanFilename("eth-test0"))
			if _, err := os.Stat(candidate); err == nil {
				target := filepath.Join(root, netplanNetworkFile("eth-test0"))
				if err = os.MkdirAll(filepath.Dir(target), 0755); err == nil {
					err = os.WriteFile(target, []byte("[Match]\nName=eth-test0\n"), 0600)
				}
				if err != nil {
					s.t.Fatal(err)
				}
			}
			return "", 0
		}
		s.events = append(s.events, "apply")
		return "", 0
	}
	return s.Sys.Run(timeout, input, name, args...)
}

func TestNetplanExternalRecoveryPreservesOtherOwners(t *testing.T) {
	setup(t)
	original := systemNetplan
	t.Cleanup(func() { systemNetplan = original })
	systemNetplan = netplanBackend{filepath.Join(DataDir, "etc"), filepath.Join(DataDir, "run"), filepath.Join(DataDir, "lib"), func(string) ([]string, error) { return []string{"127.0.0.1/8"}, nil }}
	fake := &testNetplanSys{Sys: S, t: t, boot: "c980c001-684a-4f2e-ab4c-44f011115892"}
	S = fake
	foreign := filepath.Join(systemNetplan.etc, "50-other.yaml")
	base := []byte("{\"network\":{\"version\":2}}")
	if err := saveNetplanSource(foreign, base); err != nil {
		t.Fatal(err)
	}
	p := InterfacePlan{Interface: "eth-test0", Role: "lan", Mode: "static", Address: "192.168.65.1/24", IPv6: "off"}
	plan, err := p.preview()
	if err != nil {
		t.Fatal(err)
	}
	view, err := systemNetplan.startLocked(p, plan, "192.0.2.50")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fake.events, []string{"timer", "apply"}) || !view.CanSettle || view.State != "trial" {
		t.Fatalf("unexpected trial: %+v %v", view, fake.events)
	}
	if err = requireNoNetplanChange(); !errors.Is(err, errNetplanPending) {
		t.Fatalf("route/release gate not established: %v", err)
	}
	job, err := readNetplanChange(netplanPendingFile)
	if err != nil {
		t.Fatal(err)
	}
	if persistent, err := readNetplanSource(systemNetplan.persistent(job)); err != nil || persistent != nil {
		t.Fatalf("trial changed the permanent config: %v %s", err, persistent)
	}
	if err = settleNetplanChange(view.ID, "192.0.2.51", false); err == nil {
		t.Fatal("foreign requester was able to settle the job")
	}
	if err = runNetplanRecovery(strings.Repeat("0", 32), false); err != nil || requireNoNetplanChange() == nil {
		t.Fatalf("an unrelated timer changed the job: %v", err)
	}
	if err = runNetplanRecovery(view.ID, false); err != nil {
		t.Fatal(err)
	}
	if after, err := readNetplanSource(foreign); err != nil || !bytes.Equal(after, base) {
		t.Fatalf("foreign file changed: %v %s", err, after)
	}
	if staged, err := readNetplanSource(systemNetplan.trial(job)); err != nil || staged != nil {
		t.Fatalf("trial survived recovery: %v %s", err, staged)
	}
	if view := netplanState("192.0.2.50"); view.State != "rolled_back" || !slices.Equal(fake.events, []string{"timer", "apply", "apply"}) {
		t.Fatalf("rollback did not restore the system: %+v %v", view, fake.events)
	}
}

func TestNetplanConfirmationRejectsExternalEditAndCommitsAcceptedTrial(t *testing.T) {
	setup(t)
	b := netplanBackend{filepath.Join(DataDir, "etc"), filepath.Join(DataDir, "run"), filepath.Join(DataDir, "lib"), func(string) ([]string, error) { return []string{"127.0.0.1/8"}, nil }}
	S = &testNetplanSys{Sys: S, t: t}
	plan := []byte(netplanOwnedHeader + `{"network":{"version":2}}`)
	job := netplanChange{ID: strings.Repeat("b", 32), Interface: "lo", Phase: "trial", Expected: "127.0.0.1/8",
		Plan: plan, Boot: "boot", Starts: 60, Deadline: 180}
	if err := saveNetplanSource(b.trial(job), plan); err != nil {
		t.Fatal(err)
	}
	var err error
	job.Source, err = b.sourceDigest(netplanFilename(job.Interface))
	if err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(b.etc, "50-other.yaml")
	if err = saveNetplanSource(foreign, plan); err != nil {
		t.Fatal(err)
	}
	if err := b.confirmLocked(job); err == nil || !strings.Contains(err.Error(), "исходная конфигурация") {
		t.Fatalf("external edit did not prevent confirmation: %v", err)
	}
	if err := os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	read := b.addresses
	b.addresses = func(string) ([]string, error) { return nil, os.ErrPermission }
	if err := b.confirmLocked(job); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("lost interface error: %v", err)
	}
	b.addresses = func(string) ([]string, error) { return nil, nil }
	if err := b.confirmLocked(job); err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Fatalf("missing address: %v", err)
	}
	b.addresses = read
	if err := b.confirmLocked(job); err != nil {
		t.Fatal(err)
	}
	if data, err := readNetplanSource(b.persistent(job)); err != nil || !bytes.Equal(data, plan) {
		t.Fatalf("confirm did not install the staged file: %v %s", err, data)
	}
	if status := netplanState(""); status == nil || status.State != "confirmed" {
		t.Fatalf("no confirmed status: %+v", status)
	}
}

func TestNetplanPreflightWithUbuntuBackend(t *testing.T) {
	if os.Getenv("VPNGUARD_NETPLAN_GENERATE") != "1" {
		t.Skip("requires an installed Netplan backend")
	}
	setup(t)
	S = realSys{}
	b := netplanBackend{filepath.Join(DataDir, "etc"), filepath.Join(DataDir, "run"), filepath.Join(DataDir, "lib"), func(string) ([]string, error) { return []string{"127.0.0.1/8"}, nil }}
	initial := []byte(`{"network":{"version":2,"ethernets":{"bench0":{"dhcp4":true},"bench1":{"dhcp4":true}}}}`)
	foreign := filepath.Join(b.etc, "50-existing.yaml")
	if err := saveNetplanSource(foreign, initial); err != nil {
		t.Fatal(err)
	}
	plan := InterfacePlan{Interface: "bench0", Role: "wan", Mode: "static", Address: "192.0.2.3/24", Gateway: "192.0.2.1", IPv6: "off"}
	data, err := plan.preview()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.preflight(plan, data); err != nil {
		t.Fatalf("Ubuntu backend did not validate a scoped DHCP-to-static change: %v", err)
	}
	extra := bytes.Replace(initial, []byte(`"bench0":{"dhcp4":true}`), []byte(`"bench0":{"dhcp4":true,"addresses":["198.51.100.4/24"]}`), 1)
	if err := saveNetplanSource(foreign, extra); err != nil {
		t.Fatal(err)
	}
	if _, err := b.preflight(plan, data); err == nil {
		t.Fatal("foreign static address was silently merged into candidate")
	}
}

func TestNetplanRecoveryCompletesInterruptedCommit(t *testing.T) {
	setup(t)
	b := netplanBackend{filepath.Join(DataDir, "etc"), filepath.Join(DataDir, "run"), filepath.Join(DataDir, "lib"), func(string) ([]string, error) { return []string{"127.0.0.1/8"}, nil }}
	plan := []byte(netplanOwnedHeader + `{"network":{"version":2}}`)
	job := netplanChange{ID: strings.Repeat("a", 32), Interface: "eth-test0", Phase: "committing",
		Plan: plan, Boot: "old-boot", Source: "base-digest", Starts: 60, Deadline: 180}
	if err := persistNetplanChange(job); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{b.trial(job), b.persistent(job)} {
		if err := saveNetplanSource(path, plan); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.recover(job, "new-boot"); err != nil {
		t.Fatal(err)
	}
	if view := netplanState(""); view.State != "confirmed" {
		t.Fatalf("durable confirmed config was reverted: %+v", view)
	}
	if data, err := readNetplanSource(b.persistent(job)); err != nil || !bytes.Equal(data, plan) {
		t.Fatalf("confirmed file not durable: %v %s", err, data)
	}
}
