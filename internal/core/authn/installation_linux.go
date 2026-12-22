package authn

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const installationName = "install.v1"

// Installation is the trusted local installer's complete set of active grants.
// Publish json.Marshal(Installation{Version: 1, Revision: target, Accounts: ...})
// by atomic rename as install.v1 (0600) in a private directory (0700) outside
// registry backups. The host protects the independent approval directory,
// serializes publication and activation, and reserves each login exclusively.
// Name is the local login, UID and primary GID are pinned. [] revokes all.
type Installation assignments

// ProvisionInstalled explicitly creates the first registry after independent
// approval. Never use it to start or repair an existing installation.
func ProvisionInstalled(path, source, anchor string) (*Registry, error) {
	r, err := lockRegistry(path)
	if err != nil {
		return nil, err
	}
	r.anchor = anchor
	if err = r.UpdateInstalled(source); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// OpenInstalled checks all three inputs before handing out a usable handle.
func OpenInstalled(path, source, anchor string) (*Registry, error) {
	r, err := OpenRegistry(path)
	if err != nil {
		return nil, err
	}
	r.anchor = anchor
	if err = r.checkInstallation(source, false); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// ActivateInstalled completes an interrupted approval offline. Only the exact
// approved predecessor can advance. A missing registry always needs review.
func ActivateInstalled(path, source, anchor string) error {
	r, err := OpenRegistry(path)
	if err != nil {
		return err
	}
	defer r.Close()
	r.anchor = anchor
	return r.checkInstallation(source, true)
}

// UpdateInstalled applies the independently approved successor. Quiesce
// clients before publication and approval. Any failed activation fences this
// owner and its outstanding sessions until a verified reopen.
func (r *Registry) UpdateInstalled(source string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dir == nil {
		return os.ErrClosed
	}
	if r.anchor == "" {
		return ErrPolicy
	}
	if err := r.checkInstallation(source, true); err != nil {
		r.closeLocked()
		return err
	}
	return nil
}

// Called under r.mu or before publishing the registry handle.
func (r *Registry) checkInstallation(source string, activate bool) error {
	anchor, err := lockPrivateDir(r.anchor)
	if err != nil {
		return err
	}
	defer anchor.Close()
	info, err := anchor.Stat()
	if err != nil {
		return err
	}
	if r.anchorInfo != nil && !os.SameFile(info, r.anchorInfo) {
		return ErrPolicy
	}
	r.anchorInfo = info
	dir, err := privateDir(source)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := distinctDirs(r.dir, dir, anchor); err != nil {
		return err
	}
	data, err := readPrivateFile(int(dir.Fd()), installationName)
	if err != nil {
		return err
	}
	doc, err := decodeInstallation(data)
	if err != nil {
		return err
	}
	approved, err := readApproval(anchor)
	if err != nil {
		return err
	}
	if doc.Revision != approved.Revision {
		return ErrRevision
	}
	if sha256.Sum256(data) != approved.Source {
		return ErrPolicy
	}
	p := r.auth.current.Load()
	if !activate {
		if p.revision != doc.Revision {
			return ErrRevision
		}
		return verifyRegistry(p, approved.Registry)
	}
	if r.Revision() != doc.Revision-1 {
		return ErrRevision
	}
	if p != nil {
		if err = verifyRegistry(p, approved.Previous); err != nil {
			return err
		}
	}
	// A publisher may have crashed after rename but before directory sync.
	if err := anchor.Sync(); err != nil {
		return err
	}
	return r.updateLocked(doc.Revision-1, doc.Accounts, &approved)
}

func decodeInstallation(data []byte) (Installation, error) {
	var doc Installation
	if json.Unmarshal(data, &doc) != nil || doc.Version != 1 || doc.Revision == 0 ||
		doc.Accounts == nil || len(doc.Accounts) > maxIdentities {
		return Installation{}, ErrPolicy
	}
	// Reject duplicate, unknown, case-folded and missing fields at any depth.
	canonical, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(data, canonical) {
		return Installation{}, ErrPolicy
	}
	if len(doc.Accounts) != 0 {
		f, err := os.Open("/etc/passwd")
		if err != nil {
			return Installation{}, err
		}
		defer f.Close()
		if err = verifyLogins(f, doc.Accounts); err != nil {
			return Installation{}, err
		}
	}
	return doc, nil
}

// Check both directions in one pass over the local file. NSS is outside
// this source. The host must prevent UID reuse by other identity providers.
func verifyLogins(f io.Reader, accounts []Account) error {
	names := make(map[string]bool, len(accounts))
	uids := make(map[uint32]Account, len(accounts))
	for _, a := range accounts {
		if a.UID == 0 || a.UID == uint32(os.Geteuid()) || len(a.Profiles) == 0 || names[a.Name] {
			return ErrPolicy
		}
		names[a.Name] = true
		uids[a.UID] = a
	}
	if len(uids) != len(accounts) {
		return ErrPolicy
	}
	seen := make(map[uint32]bool, len(accounts))
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		line := lines.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ":", 7)
		if len(fields) != 7 {
			return ErrPolicy
		}
		id, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			return ErrPolicy
		}
		uid := uint32(id)
		a, assigned := uids[uid]
		if !assigned && !names[fields[0]] {
			continue
		}
		gid, err := strconv.ParseUint(fields[3], 10, 32)
		if err != nil || !assigned || seen[uid] || fields[0] != a.Name || uint32(gid) != a.GID {
			return ErrPolicy
		}
		seen[uid] = true
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if len(seen) != len(accounts) {
		return ErrPolicy
	}
	return nil
}

// BindUser is the only method value to give a local user-facing transport.
// The peer must run under the individual user's UID. A shared web service
// cannot delegate its credentials, even when the registry grants it access.
// On success the session owns conn. On any error the caller must close it.
func (r *Registry) BindUser(conn *net.UnixConn, ttl time.Duration) (*Session, error) {
	s, err := r.Bind(conn, ttl)
	if err != nil {
		return nil, err
	}
	if s.account.Kind != User {
		return nil, ErrDenied
	}
	return s, nil
}
