package authn

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/pilot"
)

func publishInstallation(t *testing.T, dir string, doc Installation) {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, ".new")
	if err = os.WriteFile(tmp, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(tmp, filepath.Join(dir, installationName)); err != nil {
		t.Fatal(err)
	}
}

func TestInstalledRegistry(t *testing.T) {
	// Use a real system login in a private test registry only. Do not change
	// system identities, assume root privileges or run a process as this UID.
	login, err := user.Lookup("daemon")
	if err != nil || login.Uid == strconv.Itoa(os.Geteuid()) {
		t.Skip("need a distinct local daemon account")
	}
	uid, err := strconv.ParseUint(login.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.ParseUint(login.Gid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	dir, source, anchor := registryDir(t), registryDir(t), registryDir(t)
	a := Account{Name: login.Username, UID: uint32(uid), GID: uint32(gid), Kind: Service,
		Profiles: map[string]Role{"home": {Rights: pilot.ViewProfile}}}
	doc := Installation{Version: 1, Revision: 1, Accounts: []Account{a}}
	publishInstallation(t, source, doc)
	if r, err := OpenInstalled(dir, source, anchor); r != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatal(r, err)
	}
	if err := ApproveInstallation(dir, anchor, doc); err != nil {
		t.Fatal(err)
	}
	r, err := ProvisionInstalled(dir, source, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	if r, err := ProvisionInstalled(dir, source, anchor); r != nil || !errors.Is(err, os.ErrExist) {
		t.Fatal(r, err)
	}
	r, err = OpenInstalled(dir, source, anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err = r.Update(1, nil); !errors.Is(err, ErrPolicy) {
		t.Fatal("unapproved update", err)
	}
	if err = ApproveInstallation(dir, anchor, doc); !errors.Is(err, ErrRevision) {
		t.Fatal(err)
	}
	doc.Revision = 3
	if err = ApproveInstallation(dir, anchor, doc); !errors.Is(err, ErrRevision) {
		t.Fatal(err)
	}
	doc.Revision = 2
	doc.Accounts[0].GID++
	publishInstallation(t, source, doc)
	if err = ApproveInstallation(dir, anchor, doc); !errors.Is(err, ErrPolicy) || r.Revision() != 1 {
		t.Fatal(err)
	}
	doc.Accounts[0] = a
	a.Profiles["home"] = Role{Rights: pilot.ReadHistory}
	publishInstallation(t, source, doc)
	if err = ApproveInstallation(dir, anchor, doc); err != nil {
		t.Fatal(err)
	}
	if err = r.UpdateInstalled(source); err != nil {
		t.Fatal(err)
	}
	if err = r.Close(); err != nil {
		t.Fatal(err)
	}
	// The same revision alone is insufficient to start.
	a.Profiles["home"] = Role{Rights: pilot.ApplyPolicy}
	publishInstallation(t, source, doc)
	if r, err := OpenInstalled(dir, source, anchor); r != nil || !errors.Is(err, ErrPolicy) {
		t.Fatal(r, err)
	}
	doc.Revision = 3
	doc.Accounts = []Account{}
	publishInstallation(t, source, doc)
	if r, err := OpenInstalled(dir, source, anchor); r != nil || !errors.Is(err, ErrRevision) {
		t.Fatal(r, err)
	}
	// Finish an offline update. Inactive reservations stay in accounts.v1.
	if err = ApproveInstallation(dir, anchor, doc); err != nil {
		t.Fatal(err)
	}
	if err = ActivateInstalled(dir, source, anchor); err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenInstalled(dir, source, anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	a.Kind = User
	if err = ApproveInstallation(dir, anchor, Installation{Version: 1, Revision: 4, Accounts: []Account{a}}); !errors.Is(err, ErrPolicy) || fresh.Revision() != 3 {
		t.Fatal(err)
	}
}

// An ordinary test process cannot bind a peer as a second UID. Seed the
// predecessor with the test process's own UID and an independent receipt,
// then exercise a real approved revocation without changing credentials.
func approveTestRevocation(t *testing.T, r *Registry, source string) {
	t.Helper()
	r.anchor = registryDir(t)
	data, err := encodeRegistry(r.auth.current.Load())
	if err != nil {
		t.Fatal(err)
	}
	prev := approval{Revision: r.Revision(), Registry: sha256.Sum256(data)}
	receipt, err := json.Marshal(prev)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(r.anchor, approvalName), receipt, 0600); err != nil {
		t.Fatal(err)
	}
	doc := Installation{Version: 1, Revision: r.Revision() + 1, Accounts: []Account{}}
	publishInstallation(t, source, doc)
	if err = ApproveInstallation(r.dir.Name(), r.anchor, doc); err != nil {
		t.Fatal(err)
	}
}

func TestInstalledUserTransport(t *testing.T) {
	for _, kind := range []Kind{Service, Module, User} {
		t.Run(string(kind), func(t *testing.T) {
			role := Role{Rights: pilot.ViewProfile}
			if kind == Module {
				role = Role{RPC: map[string][]rpc.Method{"probe": {rpc.PolicyEvent}}}
			}
			r, err := Provision(registryDir(t), []Account{local(kind, role)})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			conn, client := pair(t, unix.SOCK_STREAM)
			if _, err := client.Write([]byte("user_probe")); err != nil {
				t.Fatal(err)
			}
			s, err := r.BindUser(conn, time.Minute)
			if kind != User {
				if s != nil || !errors.Is(err, ErrDenied) {
					t.Fatal(s, err)
				}
				if err := conn.Close(); err != nil {
					t.Fatal("denied connection must still belong to caller", err)
				}
				internal, _ := pair(t, unix.SOCK_STREAM)
				if _, err := r.Bind(internal, time.Minute); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			source := registryDir(t)
			if err := r.UpdateInstalled(source); !errors.Is(err, ErrPolicy) {
				t.Fatal(err)
			}
			if access, ok := s.Access("home"); !ok || access.Actor != "user_probe" {
				t.Fatal(access)
			}
			approveTestRevocation(t, r, source)
			if err := r.UpdateInstalled(source); err != nil {
				t.Fatal(err)
			}
			if _, ok := s.Access("home"); ok {
				t.Fatal("installation update did not revoke session")
			}
			denied, _ := pair(t, unix.SOCK_STREAM)
			if _, err := r.BindUser(denied, time.Minute); !errors.Is(err, ErrDenied) {
				t.Fatal(err)
			}
			if err := denied.Close(); err != nil {
				t.Fatal("unmapped connection must still belong to caller", err)
			}
		})
	}
}

func TestInstallationRejectsInvalidSource(t *testing.T) {
	for _, bad := range []string{"duplicate", "unknown", "omitted", "null", "version", "zero", "mode", "directory", "hardlink", "symlink", "fifo", "size"} {
		t.Run(bad, func(t *testing.T) {
			dir, source, anchor := registryDir(t), registryDir(t), registryDir(t)
			path := filepath.Join(source, installationName)
			doc := Installation{Version: 1, Revision: 1, Accounts: []Account{}}
			switch bad {
			case "null":
				doc.Accounts = nil
			case "version":
				doc.Version++
			case "zero":
				doc.Revision = 0
			}
			publishInstallation(t, source, doc)
			good := Installation{Version: 1, Revision: 1, Accounts: []Account{}}
			if err := ApproveInstallation(dir, anchor, good); err != nil {
				t.Fatal(err)
			}
			var err error
			switch bad {
			case "duplicate", "unknown", "omitted":
				extra := map[string]string{"duplicate": `"Revision":1,`, "unknown": `"Other":1,`, "omitted": ""}[bad]
				data := `{"Version":1,` + extra + `"Revision":1,"Accounts":[]}`
				if bad == "omitted" {
					data = `{"Version":1,"Revision":1}`
				}
				err = os.WriteFile(path, []byte(data), 0600)
			case "mode":
				err = os.Chmod(path, 0640)
			case "directory":
				err = os.Chmod(source, 0750)
			case "hardlink":
				err = os.Link(path, path+".link")
			case "symlink", "fifo":
				if err = os.Rename(path, path+".real"); err != nil {
					t.Fatal(err)
				}
				if bad == "fifo" {
					err = unix.Mkfifo(path, 0600)
				} else {
					err = os.Symlink(path+".real", path)
				}
			case "size":
				err = os.Truncate(path, maxRegistryBytes+1)
			}
			if err != nil {
				t.Fatal(err)
			}
			if r, err := ProvisionInstalled(dir, source, anchor); err == nil || r != nil {
				t.Fatal("accepted invalid installation")
			}
			if _, err := os.Stat(filepath.Join(dir, registryName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid source created registry", err)
			}
		})
	}
}

func TestInstallationRequiresUniqueLocalLogin(t *testing.T) {
	a := local(User, Role{Rights: pilot.ViewProfile})
	a.UID, a.GID = 12345, 12346
	if a.UID == uint32(os.Geteuid()) {
		a.UID++
	}
	line := fmt.Sprintf("probe:x:%d:%d::/:/bin/false\n", a.UID, a.GID)
	if err := verifyLogins(strings.NewReader(line), []Account{a}); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"", line + line, line + strings.Replace(line, "probe", "alias", 1),
		line + "probe:x:42:42::/:/bin/false\n", "malformed\n", strings.Replace(line, "12346:", "42:", 1)} {
		if err := verifyLogins(strings.NewReader(data), []Account{a}); !errors.Is(err, ErrPolicy) {
			t.Fatal(data, err)
		}
	}
	for _, uid := range []uint32{0, uint32(os.Geteuid())} {
		a.UID = uid
		data := fmt.Sprintf("probe:x:%d:%d::/:/bin/false\n", uid, a.GID)
		if err := verifyLogins(strings.NewReader(data), []Account{a}); !errors.Is(err, ErrPolicy) {
			t.Fatal(data, err)
		}
	}
}

func TestInstalledUpdateRequiresIntactRegistry(t *testing.T) {
	for _, change := range []string{"missing", "corrupted", "rollback"} {
		t.Run(change, func(t *testing.T) {
			dir, source := registryDir(t), registryDir(t)
			path := filepath.Join(dir, registryName)
			account := local(User, Role{Rights: pilot.ViewProfile})
			r, err := Provision(dir, []Account{account})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			prev, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = r.Update(1, []Account{account}); err != nil {
				t.Fatal(err)
			}
			conn, _ := pair(t, unix.SOCK_STREAM)
			s, err := r.BindUser(conn, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			approveTestRevocation(t, r, source)
			switch change {
			case "missing":
				err = os.Remove(path)
			case "corrupted":
				err = os.WriteFile(path, []byte("damaged"), 0600)
			case "rollback":
				err = os.WriteFile(path, prev, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = r.UpdateInstalled(source); !errors.Is(err, ErrPolicy) {
				t.Fatal(err)
			}
			if _, ok := s.Access("home"); ok || r.Revision() != 0 {
				t.Fatal("damaged registry still in service")
			}
			if err = r.UpdateInstalled(source); !errors.Is(err, os.ErrClosed) {
				t.Fatal(err)
			}
		})
	}
}

func TestReviewRecoveryRequiresUser(t *testing.T) {
	for _, kind := range []Kind{Service, Module, User} {
		a := local(kind, Role{Rights: pilot.ReviewRecovery})
		_, err := New([]Account{a})
		if kind == User && err != nil || kind != User && !errors.Is(err, ErrPolicy) {
			t.Fatal(kind, err)
		}
	}
}
