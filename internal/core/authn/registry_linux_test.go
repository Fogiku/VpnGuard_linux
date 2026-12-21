package authn

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/pilot"
)

func registryDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRegistryRevokeAndReserve(t *testing.T) {
	dir := registryDir(t)
	acc := local(User, Role{Rights: pilot.ReadHistory})
	mod := local(Module, Role{RPC: map[string][]rpc.Method{"probe": {rpc.PolicyEvent}}})
	mod.UID++
	r, err := Provision(dir, []Account{mod, acc})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if other, err := OpenRegistry(dir); other != nil || !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatal(other, err)
	}
	conn, _ := pair(t, unix.SOCK_STREAM)
	session, err := r.Bind(conn, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Update(0, nil); !errors.Is(err, ErrRevision) {
		t.Fatal(err)
	}
	if err := r.Update(1, []Account{acc, acc}); !errors.Is(err, ErrPolicy) {
		t.Fatal(err)
	}
	if access, ok := session.Access("home"); !ok || access.Revision != 1 {
		t.Fatal(access, ok)
	}
	if err := r.Update(1, []Account{mod}); err != nil {
		t.Fatal(err)
	}
	if _, ok := session.Access("home"); ok {
		t.Fatal("revocation not enforced")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.Update(2, nil); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
	if second, err := Provision(dir, []Account{acc}); second != nil || !errors.Is(err, os.ErrExist) {
		t.Fatal(second, err)
	}
	fresh, err := OpenRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if fresh.Revision() != 2 {
		t.Fatal(fresh.Revision())
	}
	peer, _ := pair(t, unix.SOCK_STREAM)
	if _, err := fresh.Bind(peer, time.Minute); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	for _, change := range []string{"uid", "gid", "name", "kind"} {
		bad := acc
		switch change {
		case "uid":
			bad.UID += 10
		case "gid":
			bad.GID++
		case "name":
			bad.Name = "other"
		case "kind":
			bad.Kind = Service
		}
		if err := fresh.Update(2, []Account{bad}); !errors.Is(err, ErrPolicy) {
			t.Fatal(change, err)
		}
	}
	if err := fresh.Update(2, []Account{acc}); err != nil {
		t.Fatal(err)
	}
	s, err := fresh.Bind(peer, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := s.Access("home"); !ok || a.Rights != pilot.ReadHistory || a.Revision != 3 {
		t.Fatal(a, ok)
	}
	if _, ok := session.Access("home"); ok {
		t.Fatal("regrant revived old session")
	}
}

func TestRegistryRejectsBadState(t *testing.T) {
	for _, kind := range []string{"group", "hardlink", "link", "checksum", "missing", "directory", "oversize"} {
		t.Run(kind, func(t *testing.T) {
			dir := registryDir(t)
			r, err := Provision(dir, []Account{local(User, Role{Rights: pilot.ViewProfile})})
			if err != nil {
				t.Fatal(err)
			}
			if err = r.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, registryName)
			switch kind {
			case "group":
				err = os.Chmod(path, 0640)
			case "hardlink":
				err = os.Link(path, path+".link")
			case "link":
				if err = os.Rename(path, path+".real"); err == nil {
					err = os.Symlink(path+".real", path)
				}
			case "checksum":
				data, readErr := os.ReadFile(path)
				if readErr != nil {
					t.Fatal(readErr)
				}
				data[0] ^= 1
				err = os.WriteFile(path, data, 0600)
			case "missing":
				err = os.Remove(path)
			case "directory":
				err = os.Chmod(dir, 0750)
			case "oversize":
				err = os.Truncate(path, maxRegistryBytes+1)
			}
			if err != nil {
				t.Fatal(err)
			}
			if s, err := OpenRegistry(dir); err == nil || s != nil {
				t.Fatal("accepted invalid registry")
			}
		})
	}
}

func TestRegistryConcurrentRevision(t *testing.T) {
	dir := registryDir(t)
	r, err := Provision(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := range cap(results) {
		wg.Go(func() {
			a := local(User, Role{Rights: pilot.ViewProfile})
			a.UID += uint32(i)
			results <- r.Update(1, []Account{a})
		})
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		} else if !errors.Is(err, ErrRevision) {
			t.Fatal(err)
		}
	}
	if winners != 1 || r.Revision() != 2 {
		t.Fatal(winners, r.Revision())
	}
}
