package authn

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/internal/core/pilot"
)

func TestApprovalInterruptedActivation(t *testing.T) {
	dir, source, anchor := registryDir(t), registryDir(t), registryDir(t)
	doc := Installation{Version: 1, Revision: 1, Accounts: []Account{}}
	publishInstallation(t, source, doc)
	if r, err := ProvisionInstalled(dir, source, anchor); r != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatal(r, err)
	}
	if err := ApproveInstallation(dir, anchor, doc); err != nil {
		t.Fatal(err)
	}
	if err := ApproveInstallation(dir, anchor, doc); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	r, err := ProvisionInstalled(dir, source, anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	doc.Revision++
	publishInstallation(t, source, doc)
	if err := r.UpdateInstalled(source); !errors.Is(err, ErrRevision) || r.Revision() != 0 {
		t.Fatal("source advanced without approval", err)
	}
	if err := ActivateInstalled(dir, source, anchor); !errors.Is(err, ErrRevision) {
		t.Fatal(err)
	}
	if err := ApproveInstallation(dir, anchor, doc); err != nil {
		t.Fatal(err)
	}
	if r, err := OpenInstalled(dir, source, anchor); r != nil || !errors.Is(err, ErrRevision) {
		t.Fatal("opened before activation", err)
	}
	third := doc
	third.Revision++
	if err := ApproveInstallation(dir, anchor, third); !errors.Is(err, ErrRevision) {
		t.Fatal("skipped pending activation", err)
	}
	if err := ActivateInstalled(dir, source, anchor); err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenInstalled(dir, source, anchor)
	if err != nil {
		t.Fatal(err)
	}
	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, registryName)); err != nil {
		t.Fatal(err)
	}
	if err := ActivateInstalled(dir, source, anchor); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if r, err := ProvisionInstalled(dir, source, anchor); r != nil || !errors.Is(err, ErrRevision) {
		t.Fatal("reprovisioned after registry loss", err)
	}
}

func TestApprovalFailureRevokesSession(t *testing.T) {
	for _, change := range []string{"missing", "corrupt", "permissions", "hardlink", "symlink"} {
		t.Run(change, func(t *testing.T) {
			dir, source := registryDir(t), registryDir(t)
			r, err := Provision(dir, []Account{local(User, Role{Rights: pilot.ReviewRecovery})})
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			conn, _ := pair(t, unix.SOCK_STREAM)
			s, err := r.BindUser(conn, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			approveTestRevocation(t, r, source)
			path := filepath.Join(r.anchor, approvalName)
			switch change {
			case "missing":
				err = os.Remove(path)
			case "corrupt":
				err = os.WriteFile(path, []byte("{}"), 0600)
			case "permissions":
				err = os.Chmod(path, 0640)
			case "hardlink":
				err = os.Link(path, path+".link")
			case "symlink":
				if err = os.Rename(path, path+".real"); err == nil {
					err = os.Symlink(path+".real", path)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := r.UpdateInstalled(source); err == nil {
				t.Fatal("invalid receipt accepted")
			}
			if _, ok := s.Access("home"); ok || r.Revision() != 0 {
				t.Fatal("failed activation left live grant")
			}
			if fresh, err := OpenInstalled(dir, source, r.anchor); err == nil || fresh != nil {
				t.Fatal("opened without approval")
			}
		})
	}
}

func TestApprovalRequiresSeparateDirectory(t *testing.T) {
	dir, source := registryDir(t), registryDir(t)
	doc := Installation{Version: 1, Revision: 1, Accounts: []Account{}}
	publishInstallation(t, source, doc)
	if err := ApproveInstallation(dir, dir, doc); !errors.Is(err, ErrPolicy) {
		t.Fatal(err)
	}
	if err := ApproveInstallation(dir, source, doc); err != nil {
		t.Fatal(err)
	}
	if r, err := ProvisionInstalled(dir, source, source); r != nil || !errors.Is(err, ErrPolicy) {
		t.Fatal("approval in source directory", err)
	}
}

func TestApprovalDirectorySwapWhileRunning(t *testing.T) {
	dir, source, anchor := registryDir(t), registryDir(t), registryDir(t)
	doc := Installation{Version: 1, Revision: 1, Accounts: []Account{}}
	publishInstallation(t, source, doc)
	if err := ApproveInstallation(dir, anchor, doc); err != nil {
		t.Fatal(err)
	}
	r, err := ProvisionInstalled(dir, source, anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	doc.Revision++
	publishInstallation(t, source, doc)
	if err = ApproveInstallation(dir, anchor, doc); err != nil {
		t.Fatal(err)
	}
	// Even a directory containing a valid copy of the receipt cannot
	// replace the running owner's selected trust source.
	original := filepath.Join(t.TempDir(), "original")
	if err = os.Rename(anchor, original); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(anchor, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(original, approvalName))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(anchor, approvalName), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err = r.UpdateInstalled(source); !errors.Is(err, ErrPolicy) || r.Revision() != 0 {
		t.Fatal("swapped directory accepted", err)
	}
}
