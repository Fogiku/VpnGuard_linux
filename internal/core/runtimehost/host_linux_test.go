package runtimehost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vpnguard/internal/core/kernel"
	"vpnguard/internal/core/store"
)

type dependency struct {
	steps []string
	fail  string
	err   error
}

func (d *dependency) step(s string) error {
	d.steps = append(d.steps, s)
	if d.fail == s {
		return d.err
	}
	return nil
}
func (d *dependency) Start(context.Context) error { return d.step("start") }
func (d *dependency) Check(context.Context) error { return d.step("check") }
func (d *dependency) Stop(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return d.step("stop")
}
func (d *dependency) Close() error { return d.step("close") }

func TestRuntimeDependency(t *testing.T) {
	root := filepath.Join(t.TempDir(), "core")
	if err := Init(t.Context(), root); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ fail, want string }{
		{"start", "start close"},
		{"check", "start check stop close"},
		{"ready", "start check ready stop close"},
		{"stop", "start check ready stop close"},
		{"close", "start check ready stop close"},
		{"stopped", "start check ready stop close stopped"},
		{"", "start check ready stop close stopped"},
	} {
		t.Run("failure-"+tc.fail, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			d := &dependency{fail: tc.fail, err: errors.New("hook failure")}
			err := Run(ctx, root, d, func(e Event) error {
				if e.State == kernel.Ready {
					if e.Revision != 0 || e.Generation != 1 {
						t.Error(e)
					}
					if err := Set(ctx, root, 0, 4, 120, "busy"); !errors.Is(err, store.ErrBusy) {
						t.Error(err)
					}
					cancel()
				}
				return d.step(string(e.State))
			})
			if tc.fail != "" && !errors.Is(err, d.err) || tc.fail == "" && err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(d.steps, " "); got != tc.want {
				t.Fatalf("%q want %q", got, tc.want)
			}
		})
	}
}

func TestRuntimeRejectsInvalidLayout(t *testing.T) {
	for _, kind := range []string{"missing pool", "open permissions", "linked database", "symlinked WAL", "damaged slot", "corrupt database"} {
		t.Run(kind, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "core")
			if err := Init(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			opts, pool := layout(root)
			db := filepath.Join(opts.Directory, string(store.Original))
			var err error
			switch kind {
			case "missing pool":
				err = os.Remove(filepath.Join(pool.Directory, "pool.json"))
			case "open permissions":
				err = os.Chmod(root, 0755)
			case "linked database":
				err = os.Link(db, filepath.Join(t.TempDir(), "alias"))
			case "symlinked WAL":
				err = os.Symlink(filepath.Join(t.TempDir(), "absent"), db+"-wal")
			case "damaged slot":
				err = os.WriteFile(filepath.Join(opts.Directory, "active"), []byte("missing"), 0600)
			case "corrupt database":
				err = os.WriteFile(db, []byte("invalid"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			d := new(dependency)
			err = Run(t.Context(), root, d, func(e Event) error {
				t.Error("unexpected event", e)
				return errors.New("unexpected readiness")
			})
			if err == nil || strings.Join(d.steps, " ") != "close" {
				t.Fatal(d.steps, err)
			}
		})
	}
}

func TestRuntimeInitRejectsAliases(t *testing.T) {
	parent := t.TempDir()
	link := filepath.Join(parent, "alias")
	if err := os.Symlink(parent, link); err != nil {
		t.Fatal(err)
	}
	for _, root := range []string{".", "/", parent + "/../pilot", filepath.Join(link, "new")} {
		if err := Init(t.Context(), root); !errors.Is(err, store.ErrIntegrity) {
			t.Error(root, err)
		}
	}
}

func TestRuntimePrivateSidecar(t *testing.T) {
	root := filepath.Join(t.TempDir(), "core")
	if err := Init(t.Context(), root); err != nil {
		t.Fatal(err)
	}
	opts, pool := layout(root)
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		path := filepath.Join(opts.Directory, string(store.Original)+suffix)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if err := checkLayout(root, opts, pool); err != nil {
			t.Fatal(err)
		}
		if err := private(path, false); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0666); err != nil {
			t.Fatal(err)
		}
		if err := checkLayout(root, opts, pool); !errors.Is(err, store.ErrIntegrity) {
			t.Fatal("unsafe writer", err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(path, path+".alias"); err != nil {
			t.Fatal(err)
		}
		if err := checkLayout(root, opts, pool); !errors.Is(err, store.ErrIntegrity) {
			t.Fatal("alias", err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0644 {
			t.Fatal("modified linked file", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
}
