package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/runtimehost"
)

type catalogFixture struct {
	ctx    context.Context
	root   string
	base   runtimehost.ModuleRequest
	build  func(string, string) string
	pack   func(string, bool) []byte
	encode func(any) []byte
	must   func(error)
}

func newCatalogFixture(t *testing.T) catalogFixture {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	encode := func(v any) []byte { t.Helper(); b, err := json.Marshal(v); must(err); return b }
	build := func(dir, version string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "binary")
		cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-buildvcs=false", "-tags", "corepilot", "-ldflags", "-X main.version="+version, "-o", path, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		return path
	}
	images := map[string][]byte{}
	for _, version := range []string{"1.0.0", "2.0.0"} {
		b, err := os.ReadFile(build("../../../modules/probe", version))
		must(err)
		images[version] = b
	}
	root := filepath.Join(t.TempDir(), "fleet")
	must(runtimehost.InitFleet(ctx, root, []string{"office", "home"}))
	must(runtimehost.SetProfile(ctx, root, "home", 0, 3, 80, "one"))
	must(runtimehost.SetProfile(ctx, root, "home", 1, 4, 90, "two"))
	auth, privateRoot, err := ed25519.GenerateKey(nil)
	must(err)
	pub, signer, err := ed25519.GenerateKey(nil)
	must(err)
	base := runtimehost.ModuleRequest{Domain: "lab", Authority: auth, TrustDir: t.TempDir(), AnchorDir: t.TempDir()}
	must(os.Chmod(base.TrustDir, 0700))
	must(os.Chmod(base.AnchorDir, 0700))
	body := encode(modulehost.TrustPolicy{Format: modulehost.TrustFormat, Domain: base.Domain, Revision: 1, Keys: map[string]manifest.Key{"local": {Public: pub}}})
	signed := append(ed25519.Sign(privateRoot, body), body...)
	must(os.WriteFile(filepath.Join(base.TrustDir, "trust.v1"), signed, 0600))
	must(os.WriteFile(filepath.Join(base.AnchorDir, "trust-anchor.v1"), encode(modulehost.TrustAnchor{Revision: 1, SHA256: sha256.Sum256(signed)}), 0600))
	pack := func(version string, observe bool) []byte {
		t.Helper()
		probe := images[version]
		if version == "2.0.1" {
			probe = images["2.0.0"]
		} // signed version/IPC mismatch
		spec := manifest.NewV1("probe", version, "local", probe, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
		if observe {
			spec.Permissions = append(spec.Permissions, manifest.PolicyObserve)
		}
		raw, err := spec.Canonical()
		must(err)
		return bytes.Join([][]byte{raw, {'\n'}, ed25519.Sign(signer, raw), probe}, nil)
	}
	return catalogFixture{ctx, root, base, build, pack, encode, must}
}

func TestFleetModuleCatalog(t *testing.T) {
	f := newCatalogFixture(t)
	ctx, root, base, build, pack, encode, must := f.ctx, f.root, f.base, f.build, f.pack, f.encode, f.must
	var err error
	one := pack("1.0.0", true)
	call := func(q runtimehost.ModuleRequest, pkg []byte) (runtimehost.ModuleInventory, error) {
		t.Helper()
		var result runtimehost.ModuleInventory
		input := bytes.NewReader(append(append(encode(q), '\n'), pkg...))
		err := runtimehost.ModuleCatalog(ctx, root, input, func(v any) error {
			result = v.(runtimehost.ModuleInventory)
			if bytes.Contains(encode(v), []byte(root)) || bytes.Contains(encode(v), []byte("SHA256")) {
				return errors.New("private inventory exposed")
			}
			return nil
		})
		return result, err
	}
	inspect := base
	inspect.Action = "inspect"
	init := base
	init.Action = "init"
	// Run the actual tagged CLI and hand its catalog to the runtime API.
	if os.Geteuid() != 0 {
		cmd := exec.CommandContext(ctx, build("../../../cmd/vpnguard-core", "1.0.0"), "--pilot-module-catalog", root)
		cmd.Stdin = bytes.NewReader(append(encode(init), '\n'))
		if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte(`"Revision":1`)) {
			t.Fatal(err, string(out))
		}
	} else {
		_, err = call(init, nil)
		must(err)
	}
	if _, err = call(init, nil); err == nil {
		t.Fatal("double initialization")
	}
	rev := uint64(1)
	change := func(q runtimehost.ModuleRequest, pkg []byte, success bool) runtimehost.ModuleInventory {
		t.Helper()
		q.Base = rev
		result, err := call(q, pkg)
		if success {
			must(err)
			rev++
			if result.Revision != rev {
				t.Fatal("wrong committed revision", result)
			}
		} else if err == nil {
			t.Fatal("accepted", q.Action, q.ID)
		}
		observed, err := call(inspect, nil)
		must(err)
		if observed.Revision != rev || success && !bytes.Equal(encode(observed), encode(result)) {
			t.Fatal("lost commit", observed)
		}
		return observed
	}
	install := base
	install.Action = "install"
	install.Profile = "home"
	install.ID = "source"
	dependent := install
	dependent.ID = "subscriber"
	dependent.Requires = []string{"source"}
	dependent.Observe = true
	change(dependent, one, false)
	change(install, one, true)
	change(install, one, false)
	wrong := dependent
	wrong.Profile = "office"
	change(wrong, one, false)
	change(dependent, pack("1.0.0", false), false)
	change(dependent, one, true)
	q := install
	q.Action = "remove"
	change(q, nil, false)
	q.Action = "disable"
	change(q, nil, false)
	q.Action = "upgrade"
	q.Base = 1
	if _, err = call(q, one); !errors.Is(err, operation.ErrConflict) {
		t.Fatal("stale revision", err)
	}
	change(q, one, false)
	two := pack("2.0.0", true)
	two[len(two)-1] ^= 1
	change(q, two, false)
	two[len(two)-1] ^= 1
	if got := change(q, two, true); got.Entries[0].Version != "2.0.0" {
		t.Fatal(got)
	}
	run := func(expected uint64) {
		t.Helper()
		work, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		start := base
		start.Action = "run"
		ready, stopped, delivered := false, false, false
		err := runtimehost.ModuleCatalog(work, root, bytes.NewReader(append(encode(start), '\n')), func(v any) error {
			switch e := v.(type) {
			case runtimehost.ModuleEvent:
				delivered = e.Subscribers == 1 && e.Starts == 2 && e.Deliveries == expected
			case runtimehost.FleetEvent:
				if e.State == kernel.Ready {
					ready = true
					conflict := install
					conflict.Action = "remove"
					conflict.ID = "subscriber"
					conflict.Base = rev
					if _, err := call(conflict, nil); err == nil {
						return errors.New("edit while running")
					}
					stop()
				}
				if e.State == kernel.Stopped {
					stopped = true
				}
			}
			return nil
		})
		if err != nil || !ready || !stopped || !delivered {
			t.Fatal(err, ready, stopped, delivered)
		}
	}
	run(2)
	change(q, one, false)
	q.Action = "rollback"
	if got := change(q, nil, true); got.Entries[0].Version != "1.0.0" || got.Entries[0].Generation != rev {
		t.Fatal(got)
	}
	q.ID = "subscriber"
	q.Action = "disable"
	change(q, nil, true)
	q.Action = "enable"
	change(q, nil, true)
	// Emulate interruption before the manifest rename. No orphan may be
	// discovered as a new module. Unknown user files must survive recovery.
	dir := root + ".modules"
	pending := filepath.Join(dir, "pending")
	orphan := filepath.Join(dir, "slot-"+strings.Repeat("Z", 26))
	must(os.WriteFile(pending, []byte("partial"), 0600))
	must(os.Mkdir(orphan, 0700))
	keep := filepath.Join(dir, "other")
	must(os.WriteFile(keep, []byte("untouched"), 0600))
	run(1) // same subscriber, restored from the durable cursor instead of replaying both events
	for _, path := range []string{pending, orphan} {
		if _, err = os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("not reclaimed", err)
		}
	}
	q.Action = "remove"
	change(q, nil, true)
	// Removing and reinstalling a subscriber creates a fresh mailbox.
	change(dependent, one, true)
	run(2)
	change(q, nil, true)
	// A new mailbox beyond the 32-event replay budget receives a single
	// bounded snapshot. Its acknowledgement is part of the ready barrier.
	for i := uint64(2); i < 35; i++ {
		must(runtimehost.SetProfile(ctx, root, "home", i, 3+uint16(i%2), 80, "gap"+strconv.FormatUint(i, 10)))
	}
	change(dependent, one, true)
	run(1)
	change(q, nil, true)
	q.ID = "source"
	if got := change(q, nil, true); len(got.Entries) != 0 {
		t.Fatal(got)
	}
	files, err := os.ReadDir(dir)
	must(err)
	if len(files) != 2 || files[0].Name() != "current" || files[1].Name() != "other" {
		t.Fatal("unclaimed installation", files)
	}
	must(os.WriteFile(filepath.Join(dir, "current"), []byte("partial"), 0600))
	if _, err = call(inspect, nil); err == nil {
		t.Fatal("silently accepted corrupted index")
	}
}
