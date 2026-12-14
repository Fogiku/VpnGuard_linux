package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
	"vpnguard/internal/storage"
)

func prepareWG154(t *testing.T) wgData {
	t.Helper()
	setupImportFiles(t)
	old, oldSim := rt, Sim
	t.Cleanup(func() { rt, Sim = old, oldSim })
	S = newSim()
	Sim = true
	rt = defaultRoutes()
	rt.Clients = map[string]string{"10.1.1.2": "p1"}
	priv, pub := testKey(t)
	wgMod.d = wgData{Priv: priv, Pub: pub, Clients: []*WgClient{{IP: "10.1.1.2", Pub: pub}}}
	nextPriv, nextPub := testKey(t)
	return wgData{Priv: nextPriv, Pub: nextPub}
}

func runWG154(next wgData, imp bool, io wgCommitIO) error {
	settings := map[string]string{"wg.port": "51821"}
	if imp {
		return wgMod.importWithIO(next, settings, false, io)
	}
	wgMod.tk.Lock()
	defer wgMod.tk.Unlock()
	return wgMod.commitWithIO(next, settings, false, io)
}

func TestWGRollbackPublicationBoundaries(t *testing.T) {
	for _, imp := range []bool{false, true} {
		for _, file := range []string{"config.json", "routes.json", "wg.json"} {
			if imp && file == "routes.json" {
				continue
			}
			for _, exists := range []bool{false, true} {
				for _, published := range []bool{false, true} {
					t.Run(fmt.Sprintf("import=%t/%s/exists=%t/published=%t", imp, file, exists, published), func(t *testing.T) {
						next := prepareWG154(t)
						original := wgMod.d.Pub
						if exists {
							gatewayConfig.values["wg.port"] = "51820"
							for name, v := range map[string]any{"config.json": gatewayConfig.values, "routes.json": rt, "wg.json": wgMod.d} {
								mustImportTest(t, saveJSON(name, v))
							}
						}
						before := map[string][]byte{}
						for _, name := range []string{"config.json", "routes.json", "wg.json"} {
							b, e := readImportBackup(name)
							mustImportTest(t, e)
							before[name] = b
						}
						io := wgDisk()
						fault := errors.New("write boundary")
						io.save = func(name string, v any) error {
							if name != file {
								return saveJSON(name, v)
							}
							if !published {
								return fault
							}
							if err := saveJSON(name, v); err != nil {
								return err
							}
							return &storage.DurabilityError{Err: fault}
						}
						if err := runWG154(next, imp, io); !errors.Is(err, fault) {
							t.Fatalf("fault missed: %v", err)
						}
						for name, want := range before {
							if name == "routes.json" && !exists && !imp && (file == "wg.json" || file == "routes.json" && published) {
								var restored Routes
								if !loadJSON(name, &restored) || restored.Clients["10.1.1.2"] != "p1" {
									t.Fatal("missing route before-image")
								}
								continue
							}
							checkImportFile(t, name, want)
						}
						if wgMod.d.Pub != original || rt.Clients["10.1.1.2"] != "p1" || cfg("wg.port", "51820") != "51820" {
							t.Fatal("candidate survived in memory")
						}
						mustImportTest(t, requireNoWGJournal())
					})
				}
			}
		}
	}
}

func TestWGFinalSyncKeepsPublishedState(t *testing.T) {
	for _, imp := range []bool{false, true} {
		t.Run(fmt.Sprint(imp), func(t *testing.T) {
			next := prepareWG154(t)
			io := wgDisk()
			io.syncDir = func() error { return os.ErrPermission }
			err := runWG154(next, imp, io)
			var durable *storage.DurabilityError
			if !errors.As(err, &durable) || !errors.Is(err, os.ErrPermission) {
				t.Fatalf("missing final sync error: %v", err)
			}
			var stored wgData
			if !loadJSON("wg.json", &stored) || stored.Pub != next.Pub || wgMod.d.Pub != next.Pub || cfg("wg.port", "") != "51821" {
				t.Fatal("unjournaled rollback")
			}
			mustImportTest(t, requireNoWGJournal())
		})
	}
}

func TestWGUndoFailurePreservesJournal(t *testing.T) {
	next := prepareWG154(t)
	io := wgDisk()
	path := filepath.Join(DataDir, "wg.json")
	io.save = func(name string, v any) error {
		if name != "wg.json" {
			return saveJSON(name, v)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			return err
		}
		mustImportTest(t, os.WriteFile(filepath.Join(path, "busy"), nil, 0600))
		return &storage.DurabilityError{Err: os.ErrPermission}
	}
	if runWG154(next, true, io) == nil || requireNoWGJournal() == nil {
		t.Fatal("failed rollback lost journal")
	}
	mustImportTest(t, os.RemoveAll(path))
	mustImportTest(t, recoverWGOnStartup())
	mustImportTest(t, recoverWGOnStartup())
	checkImportFile(t, "wg.json", nil)
	mustImportTest(t, requireNoWGJournal())
}

type auditPingSys struct {
	Sys
	started chan string
	resume  chan struct{}
	calls   int
}

func (s *auditPingSys) Run(d time.Duration, input, name string, args ...string) (string, int) {
	if name == "meduzavpn" && args[0] == "profile" {
		s.calls++
		if s.calls == 1 {
			s.started <- args[len(args)-1]
			<-s.resume
		}
		return `{"host":"192.0.2.2"}`, 0
	}
	if name == "ping" {
		return "rtt = 1/2/3/4", 0
	}
	return s.Sys.Run(d, input, name, args...)
}
func TestMeduzaPingPublication(t *testing.T) {
	for _, change := range []string{"stable", "protocol", "location"} {
		t.Run(change, func(t *testing.T) {
			setupImportFiles(t)
			gatewayConfig.values["net.wan"] = "wan0"
			s := &auditPingSys{Sys: newSim(), started: make(chan string, 1), resume: make(chan struct{})}
			S = s
			m := &meduza{services: []mdzItem{{ID: "x"}, {ID: "y"}}, pings: map[string]mdzPing{"x": {Host: "192.0.2.1", Ms: 25}}, override: "old"}
			if _, err := m.Do("ping", map[string]string{"row": "x"}); err != nil {
				t.Fatal(err)
			}
			select {
			case proto := <-s.started:
				if proto != "old" {
					t.Error(proto)
				}
			case <-time.After(3 * time.Second):
				close(s.resume)
				t.Fatal("probe did not start")
			}
			if _, err := m.Do("ping", nil); err == nil {
				t.Error("duplicate ping accepted")
			}
			m.tk.Lock()
			switch change {
			case "protocol":
				m.setOverride("new")
			case "location":
				m.pmu.Lock()
				m.pings["x"] = mdzPing{Host: "192.0.2.3"}
				m.pmu.Unlock()
			}
			m.tk.Unlock()
			close(s.resume)
			m.pingRun.Lock()
			defer m.pingRun.Unlock()
			want := map[string]string{"stable": "192.0.2.2", "protocol": "192.0.2.1", "location": "192.0.2.3"}[change]
			if got := m.pings["x"]; got.Host != want || change == "stable" && got.Ms != 2 || s.calls != 1 {
				t.Fatalf("wrong result %+v calls %d", got, s.calls)
			}
		})
	}
}
func TestInstallJobIdentity154(t *testing.T) {
	for _, data := range []string{`{"status":"prepared"}`, `{"job":"x","status":"prepared"}`} {
		if r, err := decodePendingJob("x", []byte(data)); err != nil || r.Job != "x" {
			t.Fatal(r, err)
		}
	}
	for _, data := range []string{`{"job":"other","status":"prepared"}`, `{}`} {
		if _, err := decodePendingJob("x", []byte(data)); err == nil {
			t.Fatal("unexpected acceptance", data)
		}
	}
}

func TestActiveServiceIDsSparseCatalog(t *testing.T) {
	r := defaultRoutes()
	r.Services = map[string]routeService{}
	for i := 0; i < 1000; i++ {
		r.Services[fmt.Sprint(i)] = routeService{Name: fmt.Sprint(i)}
	}
	r.Profiles[0].Rules = []Rule{{Match: "service:1"}, {Match: "service:2", Disabled: true}}
	r.Overrides = map[string][]Rule{"10.1.1.2": {{Match: "service:1"}, {Match: "service:3"}}}
	got := r.ActiveServices()
	if len(got) != 2 || got["1"].Name != "1" || got["3"].Name != "3" {
		t.Fatal(got)
	}
}

type wanCheck154 struct {
	Sys
	t *testing.T
}

func (s wanCheck154) Run(timeout time.Duration, _ string, _ string, _ ...string) (string, int) {
	if timeout > 2*time.Second {
		s.t.Error("unbounded WAN lookup")
	}
	if !wanCache.TryLock() {
		s.t.Fatal("WAN cache held during I/O")
	}
	wanCache.Unlock()
	return "1.1.1.1 dev wan0", 0
}
func TestWANLookupOutsideLock(t *testing.T) {
	setupImportFiles(t)
	S = wanCheck154{S, t}
	wanCache.Lock()
	old, until := wanCache.iface, wanCache.until
	wanCache.iface, wanCache.until = "", time.Time{}
	wanCache.Unlock()
	defer func() { wanCache.Lock(); wanCache.iface, wanCache.until = old, until; wanCache.Unlock() }()
	if got := wanIface(); got != "wan0" {
		t.Error(got)
	}
}
