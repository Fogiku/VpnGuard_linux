package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/remote"
	"vpnguard/internal/core/config"
	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/management"
	"vpnguard/internal/core/modulehost"
	"vpnguard/internal/core/moduleloader"
	"vpnguard/internal/core/operation"
	"vpnguard/internal/core/pilot"
	"vpnguard/internal/core/runtimehost"
)

func TestRuntimeSignedModuleFleet(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	private := func() string { t.Helper(); p := t.TempDir(); must(os.Chmod(p, 0700)); return p }
	build := func(path string) string {
		t.Helper()
		bin := filepath.Join(t.TempDir(), "binary")
		cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-buildvcs=false", "-tags", "corepilot", "-o", bin, ".")
		cmd.Dir = path
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOWORK=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		return bin
	}
	image := func(dir string) []byte { t.Helper(); b, err := os.ReadFile(build(dir)); must(err); return b }
	probe := image("../../../modules/probe")
	unhealthy := image("../moduletest/testdata/unhealthy")
	root := filepath.Join(t.TempDir(), "fleet")
	must(runtimehost.InitFleet(ctx, root, []string{"office", "home"}))
	must(runtimehost.SetProfile(ctx, root, "home", 0, 3, 80, "one"))
	must(runtimehost.SetProfile(ctx, root, "office", 0, 4, 80, "two"))
	authority, privateRoot, err := ed25519.GenerateKey(nil)
	must(err)
	pub, signer, err := ed25519.GenerateKey(nil)
	must(err)
	keys := map[string]manifest.Key{"local": {Public: pub}}
	plan := runtimehost.ModulePlan{Schema: runtimehost.ModulePlanSchema, TrustDir: private(), AnchorDir: private(), Authority: authority, Domain: "lab"}
	encode := func(v any) []byte { t.Helper(); b, err := json.Marshal(v); must(err); return b }
	publish := func(revision uint64, revoked bool) {
		t.Helper()
		body := encode(modulehost.TrustPolicy{Format: modulehost.TrustFormat, Domain: plan.Domain, Revision: revision, Keys: map[string]manifest.Key{"local": {Public: pub, Revoked: revoked}}})
		signed := append(ed25519.Sign(privateRoot, body), body...)
		anchor := encode(modulehost.TrustAnchor{Revision: revision, SHA256: sha256.Sum256(signed)})
		for path, data := range map[string][]byte{filepath.Join(plan.TrustDir, "trust.v1"): signed, filepath.Join(plan.AnchorDir, "trust-anchor.v1"): anchor} {
			must(os.WriteFile(path+".tmp", data, 0600))
			must(os.Rename(path+".tmp", path))
		}
	}
	publish(1, false)
	provision := func(profile, id string, binary []byte, observe, enabled bool, requires ...string) {
		t.Helper()
		d := private()
		spec := manifest.NewV1("probe", "1.0.0", "local", binary, manifest.Limits{CPUMillis: 250, MemoryMiB: 64, FDs: 32, QueueBytes: 4096})
		if observe {
			spec.Permissions = append(spec.Permissions, manifest.PolicyObserve)
		}
		raw, err := spec.Canonical()
		must(err)
		loader, err := moduleloader.Open(d, "probe", keys)
		must(err)
		must(loader.Install(raw, binary, ed25519.Sign(signer, raw)))
		must(loader.Close())
		must(modulehost.CommitDesired(d, 0, modulehost.Desired{Profile: profile, Enabled: enabled, Generation: 1, ManifestSHA256: sha256.Sum256(raw)}))
		cred, err := modulehost.InstallCredential(private(), profile)
		must(err)
		plan.Slots = append(plan.Slots, runtimehost.ModuleSlot{Profile: profile, ID: id, Directory: d, Credential: cred, Requires: requires, Observe: observe})
	}
	// The first health check kills the provider, so its client must restart
	// before the profile catches up. The office slot is independent.
	provision("home", "subscriber", probe, true, true, "provider")
	provision("office", "subscriber", probe, true, true)
	provision("home", "disabled", probe, true, false)
	provision("home", "provider", unhealthy, false, true)
	reject := func(b []byte) {
		t.Helper()
		err := runtimehost.RunModulePilot(ctx, root, bytes.NewReader(b), func(any) error { t.Fatal("unexpected startup"); return nil })
		if err == nil {
			t.Fatal("invalid inventory accepted")
		}
	}
	reject(append([]byte(`{"Schema":"x",`), encode(plan)[1:]...))
	reject(bytes.Repeat([]byte{'a'}, (128<<10)+1))
	slot := plan.Slots[0]
	plan.Slots[0].Credential = plan.Slots[1].Credential
	reject(encode(plan))
	plan.Slots[0] = slot
	plan.Slots[0].Requires = []string{"disabled"}
	reject(encode(plan))
	plan.Slots[0] = slot
	verify := func(events []runtimehost.ModuleEvent) {
		t.Helper()
		if len(events) != 2 || events[0].Scope != "home" || events[0].Starts != 4 || events[0].Enabled != 2 || events[1].Scope != "office" || events[1].Starts != 1 {
			t.Fatal("startup order", events)
		}
		for _, e := range events {
			if e.Subscribers != 1 || e.Deliveries != 1 {
				t.Fatal("policy stream not caught up", e)
			}
		}
	}
	settled := func() {
		t.Helper()
		for _, s := range plan.Slots {
			state, err := modulehost.LoadDesired(s.Directory)
			must(err)
			if state.Running || state.Exhausted {
				t.Fatal("leaked slot", s.ID, state)
			}
		}
	}
	run := func(revoke bool) {
		t.Helper()
		work, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		var modules []runtimehost.ModuleEvent
		var ready, stopped, storage bool
		err := runtimehost.RunModulePilot(work, root, bytes.NewReader(encode(plan)), func(v any) error {
			switch e := v.(type) {
			case runtimehost.StorageEvent:
				storage = true
			case runtimehost.ModuleEvent:
				modules = append(modules, e)
			case runtimehost.FleetEvent:
				if e.State == kernel.Ready {
					ready = true
					verify(modules)
					if revoke {
						publish(2, true)
					} else {
						stop()
					}
				}
				if e.State == kernel.Stopped {
					stopped = true
				}
			}
			return nil
		})
		if !storage || !ready || stopped == revoke || (err != nil) != revoke || work.Err() == context.DeadlineExceeded {
			t.Fatal(storage, ready, stopped, err)
		}
		settled()
	}
	run(false)
	if os.Geteuid() != 0 && os.Getegid() != 0 {
		// Run the real corepilot command unprivileged against the prior cursors.
		// Its subscriptions must rehydrate empty projections before readiness.
		cmd := exec.CommandContext(ctx, build("../../../cmd/vpnguard-core"), "--pilot-fleet-modules", root)
		cmd.Stdin = bytes.NewReader(append(encode(plan), '\n'))
		out, err := cmd.StdoutPipe()
		must(err)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		must(cmd.Start())
		defer func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		}()
		var modules []runtimehost.ModuleEvent
		var ready, stopped bool
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if strings.Contains(sc.Text(), plan.TrustDir) || strings.Contains(sc.Text(), slot.Credential.Dir) {
				t.Fatal("private path disclosed")
			}
			var head struct{ Schema, State string }
			must(json.Unmarshal(sc.Bytes(), &head))
			if head.Schema == "vpnguard.core-modules.v1" {
				var event runtimehost.ModuleEvent
				must(json.Unmarshal(sc.Bytes(), &event))
				modules = append(modules, event)
			}
			if head.State == "ready" {
				verify(modules)
				ready = true
				must(cmd.Process.Signal(os.Interrupt))
			}
			if head.State == "stopped" {
				stopped = true
			}
		}
		must(sc.Err())
		if err := cmd.Wait(); err != nil || !ready || !stopped || stderr.Len() != 0 {
			t.Fatal("CLI", err, stderr.String(), modules)
		}
		settled()
	}
	// The authorized handler starts only after the previous commit has
	// been projected. The same worker must consume a new event while live.
	office := plan
	office.Slots = plan.Slots[1:2]
	ack := make(chan struct{}, 1)
	work, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	grant := pilot.Access{Scope: "office", Actor: "operator", Rights: pilot.ApplyPolicy | pilot.ViewProfile, Revision: 7, Expires: time.Now().Add(time.Minute)}
	must(runtimehost.RunAuthorizedModulePilot(work, root, bytes.NewReader(encode(office)), func(v any) error {
		if e, ok := v.(runtimehost.ModuleEvent); ok && e.Scope == "office" && e.Deliveries == 2 {
			ack <- struct{}{}
		}
		return nil
	}, func(scope string) (pilot.Access, bool) { return grant, scope == "office" }, func(call context.Context, f *pilot.AuthorizedFleet) error {
		if _, err := f.Status(call, "home"); err != pilot.ErrDenied {
			return operation.ErrConflict
		}
		req := config.Request{ExpectedRevision: 1, Settings: pool(5), Reason: "exercise running projection"}
		preview, err := f.Preview(call, "office", req)
		if err != nil {
			return err
		}
		ch, err := f.Submit(call, "office", pilot.Submission{Request: req, Digest: preview.Digest, Token: "live", Deadline: grant.Expires})
		if err != nil {
			return err
		}
		r := <-ch
		if r.Err != nil {
			return r.Err
		}
		if r.Replay || r.Phase != operation.Committed {
			return operation.ErrConflict
		}
		select {
		case <-ack:
			return checkOfficeInventory(call, f)
		case <-call.Done():
			return call.Err()
		}
	}))
	if len(ack) > 0 || work.Err() != nil {
		t.Fatal("no live confirmation")
	}
	settled()
	run(true)
}

// Query the management adapter after the signed subscriber has ACKed the
// live change. This runs on the host's session goroutine, not the test thread.
func checkOfficeInventory(ctx context.Context, f *pilot.AuthorizedFleet) error {
	c, s := net.Pipe()
	defer c.Close()
	ended := make(chan error, 1)
	go func() { ended <- management.Serve(ctx, s, f, "office") }()
	until := time.Now().Add(3 * time.Second)
	if err := c.SetDeadline(until); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(c, remote.MaxFrame)
	h, err := remote.Read[remote.Hello](reader)
	if err != nil || !h.Valid("office") {
		return remote.ErrProtocol
	}
	for i, method := range []string{"snapshot", "capabilities", "close"} {
		q := remote.Request{Session: h.Session, ID: "office-read", Sequence: uint64(i + 1), Scope: h.Scope, Method: method, DeadlineMS: until.UnixMilli()}
		if err = remote.Write(c, q); err != nil {
			return err
		}
		r, err := remote.Read[remote.Reply](reader)
		if err != nil || !r.Valid(q) {
			return remote.ErrProtocol
		}
		if method == "capabilities" {
			m := r.Capabilities.Modules
			if m == nil || m.Installed != 1 || m.Enabled != 1 || m.Subscribers != 1 || m.Starts != 1 || m.Deliveries != 2 || r.Revision != 2 || !r.Capabilities.SetPool || r.Capabilities.History {
				return operation.ErrConflict
			}
		}
	}
	return <-ended
}
