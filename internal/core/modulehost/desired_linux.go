package modulehost

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"
	"time"

	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/lifecycle"
	"vpnguard/internal/core/moduleipc"
)

const desiredFile = "desired.v1"

var (
	ErrNoDesired    = errors.New("no committed probe intent")
	ErrInvalidState = errors.New("invalid probe intent or restart state")
	ErrBackoff      = errors.New("probe restart delayed")
	ErrExhausted    = errors.New("probe restart budget exhausted")
)

// State is the last committed intent for the one probe slot. Running means
// an attempt is outstanding, never proof that a process is alive or ready.
// A host crash leaves this marker for the next exclusive owner to settle.
type State struct {
	Desired            Desired
	Policy             lifecycle.Policy
	Failures           uint16
	RetryAfter         time.Time
	Exhausted, Running bool
	RequireCgroup      bool
	RequireNamespaces  bool
	// Omit the unpinned pair to preserve canonical pre-Landlock records.
	FilesystemUID uint32 `json:",omitempty"`
	FilesystemGID uint32 `json:",omitempty"`
	PermanentName string `json:",omitempty"`
	// Older cgroup records have no task pin. The next admitted launch
	// must supply one and persist it before executing the signed module.
	MaxTasks uint32 `json:",omitempty"`
}

func validDesired(d Desired) bool {
	return rpc.ValidID(d.Profile) && d.Generation > 0 && d.Generation <= 1<<53-1 && d.ManifestSHA256 != ([32]byte{})
}

func (s State) valid() bool {
	if s.MaxTasks != 0 && !s.RequireCgroup || !validDesired(s.Desired) || (s.FilesystemUID == 0) != (s.FilesystemGID == 0) {
		return false
	}
	if s.PermanentName != "" && !moduleipc.ValidPermanentAccount(s.PermanentName, s.FilesystemUID, s.FilesystemGID) {
		return false
	}
	if !s.Desired.Enabled || s.Policy == (lifecycle.Policy{}) {
		return s == s.resetAttempts()
	}
	p := s.Policy
	max := uint16(p.MaxRestarts) + 1
	return p.CallTimeout > 0 && p.InitialBackoff > 0 && p.MaxBackoff >= p.InitialBackoff &&
		s.Failures <= max && s.Exhausted == (s.Failures == max) && !(s.Running && s.Exhausted) &&
		(s.RetryAfter.IsZero() || !s.Running && s.Failures > 0 && !s.Exhausted)
}

// Disabling or replacing the package resets crash accounting only. Never
// let an ordinary generation change remove any of the host's isolation pins.
func (s State) resetAttempts() State {
	return State{Desired: s.Desired, RequireCgroup: s.RequireCgroup, MaxTasks: s.MaxTasks, RequireNamespaces: s.RequireNamespaces,
		FilesystemUID: s.FilesystemUID, FilesystemGID: s.FilesystemGID, PermanentName: s.PermanentName}
}

// The intent lock is independent of the loader lock, so it remains held
// across Restore and the final Close of the verified package.
type intentLock struct {
	dir, lock *os.File
}

func (l *intentLock) Close() error {
	return errors.Join(l.lock.Close(), l.dir.Close())
}

func privateFile(f *os.File, mode uint32) error {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode != mode || mode&syscall.S_IFMT == syscall.S_IFREG && st.Nlink != 1 {
		return ErrInvalidState
	}
	return nil
}

// As with moduleloader, the parent and the dedicated directory are trusted.
// Resolve every file relative to the open directory without following links.
func lockIntent(dir string) (*intentLock, error) {
	const flags = syscall.O_CLOEXEC | syscall.O_NOFOLLOW
	fd, err := syscall.Open(dir, flags|syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), dir)
	if err := privateFile(d, syscall.S_IFDIR|0700); err != nil {
		d.Close()
		return nil, err
	}
	n, err := syscall.Openat(fd, "desired.lock", flags|syscall.O_NONBLOCK|syscall.O_RDWR|syscall.O_CREAT, 0600)
	if err != nil {
		d.Close()
		return nil, err
	}
	l := &intentLock{dir: d, lock: os.NewFile(uintptr(n), "desired.lock")}
	if err := privateFile(l.lock, syscall.S_IFREG|0600); err != nil {
		l.Close()
		return nil, err
	}
	if err := syscall.Flock(n, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// Canonical JSON plus a checksum detects corruption, unknown fields and
// truncation. This is not a signature or an external anti-rollback anchor.
func encodeState(s State) ([]byte, error) {
	if !s.valid() {
		return nil, ErrInvalidState
	}
	body, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	return append(sum[:], body...), nil
}

func (l *intentLock) read() (State, error) {
	fd, err := syscall.Openat(int(l.dir.Fd()), desiredFile, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ENOENT) {
		return State{}, ErrNoDesired
	}
	if err != nil {
		return State{}, err
	}
	f := os.NewFile(uintptr(fd), desiredFile)
	defer f.Close()
	if err := privateFile(f, syscall.S_IFREG|0600); err != nil {
		return State{}, err
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return State{}, err
	}
	var s State
	if len(data) <= sha256.Size || len(data) > 4096 || json.Unmarshal(data[sha256.Size:], &s) != nil {
		return State{}, ErrInvalidState
	}
	want, err := encodeState(s)
	if err != nil || !bytes.Equal(data, want) {
		return State{}, ErrInvalidState
	}
	return s, nil
}

func (l *intentLock) write(s State) error {
	data, err := encodeState(s)
	if err != nil {
		return err
	}
	dir := int(l.dir.Fd())
	tmp := ".desired-" + rand.Text()
	fd, err := syscall.Openat(dir, tmp, syscall.O_CREAT|syscall.O_EXCL|syscall.O_WRONLY|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	defer syscall.Unlinkat(dir, tmp)
	f := os.NewFile(uintptr(fd), tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := syscall.Renameat(dir, tmp, dir, desiredFile); err != nil {
		return err
	}
	return l.dir.Sync()
}

// LoadDesired is an offline read. While a managed instance owns the slot,
// query its Status instead.
func LoadDesired(dir string) (State, error) {
	l, err := lockIntent(dir)
	if err != nil {
		return State{}, err
	}
	defer l.Close()
	return l.read()
}

// CommitDesired is a trusted control-plane operation. Use previous=0 for
// initial enrollment. Every change, including enable and disable, requires
// a newer generation. Replaying a committed intent never replenishes retries.
func CommitDesired(dir string, previous uint64, want Desired) error {
	if !validDesired(want) {
		return rpc.Validation
	}
	l, err := lockIntent(dir)
	if err != nil {
		return err
	}
	defer l.Close()
	s, err := l.read()
	if errors.Is(err, ErrNoDesired) && previous == 0 {
		return l.write(State{Desired: want})
	}
	if err != nil {
		return err
	}
	old := s.Desired
	if old == want {
		return l.dir.Sync()
	}
	if previous != old.Generation || want.Generation <= previous || old.Profile != want.Profile ||
		old.Enabled && old.ManifestSHA256 != want.ManifestSHA256 {
		return rpc.Conflict
	}
	if !want.Enabled {
		s = s.resetAttempts()
	}
	s.Desired = want
	return l.write(s)
}
