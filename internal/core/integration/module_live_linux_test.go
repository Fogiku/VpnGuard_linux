package integration

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/runtimehost"
)

func TestLiveModuleChanges(t *testing.T) {
	f := newCatalogFixture(t)
	must := f.must
	init := f.base
	init.Action = "init"
	must(runtimehost.ModuleCatalog(f.ctx, f.root, bytes.NewReader(append(f.encode(init), '\n')), func(any) error { return nil }))
	frame := func(q runtimehost.ModuleRequest, pkg []byte) []byte {
		t.Helper()
		header := append(f.encode(q), '\n')
		out := binary.BigEndian.AppendUint32(nil, uint32(len(header)+len(pkg)))
		return append(append(out, header...), pkg...)
	}
	launch := f.base
	launch.Action = "run"
	in, out := io.Pipe()
	defer out.Close()
	var ready, stopped, officeEvents, homeEvents int
	var home runtimehost.ModuleEvent
	results := make(chan runtimehost.ModuleChangeResult, 1)
	done := make(chan error, 1)
	work, stop := context.WithTimeout(f.ctx, 45*time.Second)
	defer stop()
	go func() {
		done <- runtimehost.LiveModuleCatalog(work, f.root, in, func(v any) error {
			switch event := v.(type) {
			case runtimehost.FleetEvent:
				if event.State == kernel.Ready {
					ready++
				}
				if event.State == kernel.Stopped {
					stopped++
				}
			case runtimehost.ModuleEvent:
				if event.Scope == "office" {
					officeEvents++
				} else {
					homeEvents++
					home = event
				}
			case runtimehost.ModuleChangeResult:
				select {
				case results <- event:
				case <-work.Done():
					return work.Err()
				}
			}
			return nil
		})
	}()
	rev := uint64(1)
	send := func(q runtimehost.ModuleRequest, pkg []byte, expect, reason string) runtimehost.ModuleInventory {
		t.Helper()
		if q.Profile != "" && q.Base == 0 {
			q.Base = rev
		}
		_, err := out.Write(frame(q, pkg))
		must(err)
		select {
		case r := <-results:
			if expect == "committed" {
				rev++
			}
			if r.Outcome != expect || r.Action != q.Action || r.Reason != reason || r.Inventory.Revision != rev || bytes.Contains(f.encode(r), []byte(f.root)) {
				t.Fatal("bad result", r)
			}
			return r.Inventory
		case err := <-done:
			t.Fatal("unexpected service exit", err)
		case <-work.Done():
			t.Fatal(work.Err())
		}
		panic("unreachable")
	}
	send(launch, nil, "ready", "")
	office := f.base
	office.Action, office.Profile, office.ID = "install", "office", "worker"
	one, two, bad := f.pack("1.0.0", true), f.pack("2.0.0", true), f.pack("2.0.1", true)
	send(office, one, "committed", "")
	source := office
	source.Profile = "home"
	send(source, one, "committed", "")
	subscriber := source
	subscriber.ID = "listener"
	subscriber.Requires = []string{"worker"}
	subscriber.Observe = true
	send(subscriber, one, "committed", "")
	source.Action = "remove"
	send(source, nil, "rejected", "dependency")
	source.Action = "upgrade"
	source.Base = 1
	send(source, two, "rejected", "revision")
	source.Base = 0
	one[len(one)-1] ^= 1
	send(source, one, "rejected", "package")
	one[len(one)-1] ^= 1
	got := send(source, bad, "restored", "incompatible")
	if got.Entries[1].Version != "1.0.0" {
		t.Fatal("failed trial published", got)
	}
	got = send(source, two, "committed", "")
	if got.Entries[1].Version != "2.0.0" {
		t.Fatal(got)
	}
	source.Action = "rollback"
	got = send(source, nil, "committed", "")
	if got.Entries[1].Version != "1.0.0" {
		t.Fatal(got)
	}
	listener := f.base
	listener.Profile, listener.ID, listener.Action = "home", "listener", "disable"
	send(listener, nil, "committed", "")
	listener.Action = "enable"
	send(listener, nil, "committed", "")
	listener.Action = "remove"
	send(listener, nil, "committed", "")
	source.Action = "remove"
	send(source, nil, "committed", "")
	info := f.base
	info.Action = "inspect"
	got = send(info, nil, "current", "")
	if len(got.Entries) != 1 || got.Entries[0].Profile != "office" {
		t.Fatal(got)
	}
	must(out.Close())
	must(<-done)
	if ready != 1 || stopped != 1 || officeEvents != 1 || homeEvents != 9 || home.Enabled != 0 {
		t.Fatal("unexpected lifecycle", ready, stopped, officeEvents, homeEvents, home)
	}
	// Closing stdin between transactions keeps the last committed version.
	// Reopen via the real pilot command, checking both the inventory and EOF.
	if os.Geteuid() != 0 {
		bin := f.build("../../../cmd/vpnguard-core", "1.0.0")
		cmd := exec.CommandContext(f.ctx, bin, "--pilot-module-live", f.root)
		cmd.Stdin = bytes.NewReader(frame(launch, nil))
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal(err, string(raw))
		}
		found := false
		for _, line := range bytes.Split(raw, []byte{'\n'}) {
			var r runtimehost.ModuleChangeResult
			if json.Unmarshal(line, &r) == nil && r.Outcome == "ready" && bytes.Equal(f.encode(r.Inventory), f.encode(got)) {
				found = true
			}
		}
		if !found {
			t.Fatal("lost catalog after restart", string(raw))
		}
	}
	// A truncated body is never accepted even if its prefix is valid.
	broken := frame(launch, nil)
	binary.BigEndian.PutUint32(broken, uint32(len(broken)))
	if err := runtimehost.LiveModuleCatalog(f.ctx, f.root, io.NopCloser(bytes.NewReader(broken)), func(any) error { return errors.New("unexpected startup") }); err == nil {
		t.Fatal("accepted truncation")
	}
}
