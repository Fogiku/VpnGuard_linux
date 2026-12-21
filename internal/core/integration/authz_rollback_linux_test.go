package integration

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"

	"vpnguard/internal/core/authn"
	"vpnguard/internal/core/pilot"
)

// Use a local identity only as data. The test never changes the system
// account or runs a process with its credentials.
func TestAuthorizedInstallationRollback(t *testing.T) {
	u, err := user.Lookup("daemon")
	if err != nil || u.Uid == strconv.Itoa(os.Geteuid()) {
		t.Skip("need a distinct local daemon account")
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	private := func() string {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	dir, source, anchor := private(), private(), private()
	registry := filepath.Join(dir, "accounts.v1")
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	restore := func(doc authn.Installation, data []byte) {
		payload, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(source, "install.v1"), payload, 0600); err != nil {
			t.Fatal(err)
		}
		if data != nil {
			if err := os.WriteFile(registry, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	grant := authn.Account{UID: uint32(uid), GID: uint32(gid), Name: u.Username, Kind: authn.User,
		Profiles: map[string]authn.Role{"home": {Rights: pilot.ViewProfile | pilot.ReviewRecovery}}}
	first := authn.Installation{Version: 1, Revision: 1, Accounts: []authn.Account{grant}}
	restore(first, nil)
	if err := authn.ApproveInstallation(dir, anchor, first); err != nil {
		t.Fatal(err)
	}
	r, err := authn.ProvisionInstalled(dir, source, anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := read(registry)
	revoke := authn.Installation{Version: 1, Revision: 2, Accounts: []authn.Account{}}
	restore(revoke, nil)
	if err := authn.ApproveInstallation(dir, anchor, revoke); err != nil {
		t.Fatal(err)
	}
	if err := r.UpdateInstalled(source); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	current := read(registry)
	// Produce individually valid, internally consistent registry files with
	// the same revision, one with the revoked role and one missing its UID.
	fork := func(accounts []authn.Account) []byte {
		other := private()
		raw, err := authn.Provision(other, accounts)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		if err = raw.Update(1, accounts); err != nil {
			t.Fatal(err)
		}
		return read(filepath.Join(other, "accounts.v1"))
	}
	forged := first
	forged.Revision = 2
	for _, test := range []struct {
		name string
		doc  authn.Installation
		reg  []byte
		want error
	}{
		{"both rolled back", first, old, authn.ErrRevision},
		{"revoked role at approved revision", forged, fork(forged.Accounts), authn.ErrPolicy},
		{"lost reservation", revoke, fork(nil), authn.ErrPolicy},
	} {
		t.Run(test.name, func(t *testing.T) {
			restore(test.doc, test.reg)
			if r, err := authn.OpenInstalled(dir, source, anchor); r != nil || !errors.Is(err, test.want) {
				t.Fatal(r, err)
			}
			if err := authn.ActivateInstalled(dir, source, anchor); err == nil {
				t.Fatal("offline repair accepted unapproved state")
			}
			if err := authn.ApproveInstallation(dir, anchor, authn.Installation{Version: 1, Revision: 3, Accounts: []authn.Account{}}); err == nil {
				t.Fatal("publisher accepted untrusted predecessor")
			}
		})
	}
	restore(revoke, current)
	fresh, err := authn.OpenInstalled(dir, source, anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if fresh.Revision() != 2 {
		t.Fatal(fresh.Revision())
	}
}
