package authn

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"reflect"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	registryName     = "accounts.v1"
	maxRegistryBytes = 1 << 20
	maxIdentities    = 1024
)

var ErrRevision = errors.New("account policy revision conflict")

// Registry is the trusted host's exclusive handle to a private, dedicated
// policy directory. Never pass it to a client. Give user-facing transports
// only BindUser. Policy updates are independent of configuration restores.
type Registry struct {
	mu         sync.Mutex
	dir        *os.File
	auth       Authority
	anchor     string      // set only on installed handles
	anchorInfo os.FileInfo // reject a swapped approval directory while running
}

type assignments struct {
	Version  uint32
	Revision uint64
	Accounts []Account
}

func privateDir(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err == nil && (st.Uid != uint32(os.Geteuid()) || st.Mode != unix.S_IFDIR|0700) {
		err = ErrPolicy
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func lockPrivateDir(path string) (*os.File, error) {
	dir, err := privateDir(path)
	if err != nil {
		return nil, err
	}
	err = unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func lockRegistry(path string) (*Registry, error) {
	dir, err := lockPrivateDir(path)
	if err != nil {
		return nil, err
	}
	return &Registry{dir: dir}, nil
}

// Provision installs the first assignment set. Existing or damaged state
// must never be treated as permission to install default accounts.
func Provision(path string, accounts []Account) (*Registry, error) {
	r, err := lockRegistry(path)
	if err != nil {
		return nil, err
	}
	if err = r.Update(0, accounts); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// OpenRegistry is the low-level, unanchored storage API. Installed hosts
// must use OpenInstalled even during recovery before accepting requests.
func OpenRegistry(path string) (*Registry, error) {
	r, err := lockRegistry(path)
	if err != nil {
		return nil, err
	}
	p, err := readRegistry(int(r.dir.Fd()))
	if err != nil {
		r.Close()
		return nil, err
	}
	r.auth.current.Store(p)
	return r, nil
}

func (r *Registry) Bind(conn *net.UnixConn, ttl time.Duration) (*Session, error) {
	return r.auth.Bind(conn, ttl)
}

func (r *Registry) Revision() uint64 {
	if p := r.auth.current.Load(); p != nil {
		return p.revision
	}
	return 0
}

func (r *Registry) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closeLocked()
}

func (r *Registry) closeLocked() error {
	if r.dir == nil {
		return nil
	}
	r.auth.current.Store(&policy{})
	err := r.dir.Close()
	r.dir = nil
	return err
}

// Update accepts the complete set of active grants. Omitted accounts lose
// all access, but their actor and UID remain reserved across restarts so
// another principal cannot inherit their journal keys or durable cursor.
func (r *Registry) Update(expected uint64, accounts []Account) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.anchor != "" {
		return ErrPolicy
	}
	return r.updateLocked(expected, accounts, nil)
}

func (r *Registry) updateLocked(expected uint64, accounts []Account, approved *approval) error {
	if r.dir == nil {
		return os.ErrClosed
	}
	if expected != r.Revision() || expected == ^uint64(0) {
		return ErrRevision
	}
	old := r.auth.current.Load()
	if old != nil {
		// Never repair lost, damaged or rolled-back state by overwriting it
		// with a new grant. Stop serving until the host resolves the mismatch.
		stored, err := readRegistry(int(r.dir.Fd()))
		if err != nil || !reflect.DeepEqual(old, stored) {
			return errors.Join(ErrPolicy, err, r.closeLocked())
		}
	}
	p, data, err := nextRegistry(old, expected, accounts)
	if err != nil {
		return err
	}
	if approved != nil && sha256.Sum256(data) != approved.Registry {
		return ErrPolicy
	}
	if err = replacePrivateFile(r.dir, registryName, data, expected == 0); err != nil {
		return err
	}
	// Invalidate outstanding sessions before syncing the directory. If
	// durability is uncertain no old or new session may act until reopen.
	r.auth.current.Store(&policy{})
	if err = r.dir.Sync(); err != nil {
		r.dir.Close()
		r.dir = nil
		return err
	}
	r.auth.current.Store(p)
	return nil
}

func nextRegistry(old *policy, expected uint64, accounts []Account) (*policy, []byte, error) {
	if len(accounts) > maxIdentities {
		return nil, nil, ErrPolicy
	}
	next, err := validateAccounts(accounts)
	if err != nil {
		return nil, nil, err
	}
	if old != nil {
		names := make(map[string]uint32, len(next))
		for uid, a := range next {
			names[a.actor()] = uid
		}
		for uid, prev := range old.byUID {
			if replacement, ok := names[prev.actor()]; ok && replacement != uid {
				return nil, nil, ErrPolicy
			}
			if a, ok := next[uid]; ok {
				if a.actor() != prev.actor() || a.GID != prev.GID {
					return nil, nil, ErrPolicy
				}
			} else {
				prev.Profiles = map[string]Role{}
				next[uid] = prev
			}
		}
	}
	p := &policy{revision: expected + 1, byUID: next}
	data, err := encodeRegistry(p)
	return p, data, err
}

// The caller must sync the directory after a successful rename.
func replacePrivateFile(directory *os.File, name string, data []byte, first bool) error {
	dir := int(directory.Fd())
	tmp := "." + name + "-" + rand.Text()
	fd, err := unix.Openat(dir, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dir, tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	flags := uint(0)
	if first {
		flags = unix.RENAME_NOREPLACE
	}
	return unix.Renameat2(dir, tmp, dir, name, flags)
}

func encodeRegistry(p *policy) ([]byte, error) {
	if p.revision == 0 || len(p.byUID) > maxIdentities {
		return nil, ErrPolicy
	}
	doc := assignments{Version: 1, Revision: p.revision}
	for _, a := range p.byUID {
		doc.Accounts = append(doc.Accounts, a)
	}
	slices.SortFunc(doc.Accounts, func(a, b Account) int { return cmp.Compare(a.UID, b.UID) })
	data, err := json.Marshal(doc)
	if err != nil || len(data)+sha256.Size > maxRegistryBytes {
		return nil, ErrPolicy
	}
	sum := sha256.Sum256(data)
	return append(sum[:], data...), nil
}

func readPrivateFile(dir int, name string) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 {
		return nil, ErrPolicy
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRegistryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRegistryBytes {
		return nil, ErrPolicy
	}
	return data, nil
}

func readRegistry(dir int) (*policy, error) {
	data, err := readPrivateFile(dir, registryName)
	if err != nil {
		return nil, err
	}
	var doc assignments
	if len(data) <= sha256.Size || json.Unmarshal(data[sha256.Size:], &doc) != nil ||
		doc.Version != 1 || len(doc.Accounts) > maxIdentities {
		return nil, ErrPolicy
	}
	index, err := validateAccounts(doc.Accounts)
	if err != nil {
		return nil, err
	}
	p := &policy{revision: doc.Revision, byUID: index}
	want, err := encodeRegistry(p)
	if err != nil || !bytes.Equal(data, want) {
		return nil, ErrPolicy
	}
	return p, nil
}
