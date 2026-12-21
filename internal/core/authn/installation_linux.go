package authn

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const installationName = "install.v1"

// Installation is the trusted local installer's complete set of active grants.
// Publish json.Marshal(Installation{Version: 1, Revision: target, Accounts: ...})
// by atomic rename as install.v1 (0600) in a private directory (0700) outside
// registry backups. The host protects this source against rollback, serializes
// publication and activation, and reserves each Linux login for one principal.
// Name is the local login, UID and primary GID are pinned. [] revokes all.
type Installation assignments

// ProvisionInstalled is an explicit first install. Startup must use
// OpenInstalled, even if the registry is missing or damaged.
func ProvisionInstalled(path, source string) (*Registry, error) {
	doc, err := readInstallation(source)
	if err != nil {
		return nil, err
	}
	if doc.Revision != 1 {
		return nil, ErrRevision
	}
	return Provision(path, doc.Accounts)
}

// UpdateInstalled applies exactly the next revision. To finish an interrupted
// update offline, use OpenRegistry and this method before serving any clients.
func (r *Registry) UpdateInstalled(source string) error {
	doc, err := readInstallation(source)
	if err != nil {
		return err
	}
	return r.Update(doc.Revision-1, doc.Accounts)
}

// OpenInstalled checks the active assignments against the trusted source
// before exposing a handle. Revoked identities remain reserved in the registry.
func OpenInstalled(path, source string) (*Registry, error) {
	r, err := OpenRegistry(path)
	if err != nil {
		return nil, err
	}
	if err = r.checkInstallation(source); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

func (r *Registry) checkInstallation(source string) error {
	doc, err := readInstallation(source)
	if err != nil {
		return err
	}
	p := r.auth.current.Load()
	if doc.Revision != p.revision {
		return ErrRevision
	}
	active, err := validateAccounts(doc.Accounts)
	if err != nil {
		return err
	}
	for uid, a := range p.byUID {
		if len(a.Profiles) != 0 {
			if !reflect.DeepEqual(active[uid], a) {
				return ErrPolicy
			}
			delete(active, uid)
		}
	}
	if len(active) != 0 {
		return ErrPolicy
	}
	return nil
}

func readInstallation(source string) (Installation, error) {
	dir, err := privateDir(source)
	if err != nil {
		return Installation{}, err
	}
	defer dir.Close()
	data, err := readPrivateFile(int(dir.Fd()), installationName)
	if err != nil {
		return Installation{}, err
	}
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
