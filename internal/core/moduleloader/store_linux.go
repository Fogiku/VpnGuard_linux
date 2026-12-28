// Package moduleloader rehearses offline updates of a single signed Linux
// module. The trusted host owns a private directory and supplies trusted keys.
// There is no automatic activation, service management, or sandbox here.
package moduleloader

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"slices"
	"sync"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

const (
	slotFile    = "slots.v1"
	maxArtifact = 16 << 20
	maxRecord   = maxArtifact + 32*1024 + 1 + ed25519.SignatureSize
	header      = 8
)

var (
	ErrInvalid  = errors.New("invalid module store or binary")
	ErrEmpty    = errors.New("module slot empty")
	ErrConflict = errors.New("module version already installed")
)

// Store keeps current and previous signed packages in one atomic image.
// The directory lock excludes other loaders. Stop an instance before switching
// versions. Changing the trust snapshot requires closing and reopening.
type Store struct {
	mu    sync.Mutex
	dir   *os.File
	id    string
	trust map[string]manifest.Key
}

// Open takes an existing, dedicated 0700 directory under a trusted parent.
// Recheck the selected package on restart. Never fall back automatically.
func Open(dir, moduleID string, trust map[string]manifest.Key) (*Store, error) {
	if !rpc.ValidID(moduleID) {
		return nil, ErrInvalid
	}
	fd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), dir)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != uint32(os.Geteuid()) || stat.Mode&0777 != 0700 {
		d.Close()
		return nil, ErrInvalid
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		d.Close()
		return nil, err
	}
	s := &Store{dir: d, id: moduleID, trust: make(map[string]manifest.Key, len(trust))}
	for id, key := range trust {
		key.Public = slices.Clone(key.Public)
		s.trust[id] = key
	}
	if _, err := s.load(); err != nil && !errors.Is(err, ErrEmpty) {
		d.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == nil {
		return os.ErrClosed
	}
	err := s.dir.Close()
	s.dir = nil
	return err
}

type image struct {
	current, previous []byte
	verified          manifest.Verified
	artifact          []byte
}

// Records are canonical one-line JSON, newline, fixed-size signature, ELF.
func (s *Store) verify(record []byte) (manifest.Verified, []byte, error) {
	data, payload, ok := bytes.Cut(record, []byte{'\n'})
	if !ok || len(payload) <= ed25519.SignatureSize || len(payload) > ed25519.SignatureSize+maxArtifact {
		return manifest.Verified{}, nil, ErrInvalid
	}
	artifact := payload[ed25519.SignatureSize:]
	v, err := manifest.Verify(data, artifact, payload[:ed25519.SignatureSize], s.trust)
	if err != nil {
		return manifest.Verified{}, nil, err
	}
	if v.Manifest().ModuleID != s.id || !staticELF(artifact) {
		return manifest.Verified{}, nil, ErrInvalid
	}
	return v, artifact, nil
}

// load confines all lookups to fixed names relative to the locked directory.
// The two lengths make a truncated rollback slot distinguishable from an
// intentional first installation with no previous version.
func (s *Store) load() (image, error) {
	if s.dir == nil {
		return image{}, os.ErrClosed
	}
	fd, err := unix.Openat(int(s.dir.Fd()), slotFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return image{}, ErrEmpty
	}
	if err != nil {
		return image{}, err
	}
	f := os.NewFile(uintptr(fd), slotFile)
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return image{}, err
	}
	if !stat.Mode().IsRegular() || stat.Size() < header || stat.Size() > header+2*maxRecord {
		return image{}, ErrInvalid
	}
	buf := make([]byte, int(stat.Size()))
	if _, err = io.ReadFull(f, buf); err != nil {
		return image{}, err
	}
	n, m := binary.BigEndian.Uint32(buf), binary.BigEndian.Uint32(buf[4:])
	if n == 0 || n > maxRecord || m > maxRecord || int(n+m) != len(buf)-header {
		return image{}, ErrInvalid
	}
	i := image{current: buf[header : header+n], previous: buf[header+n:]}
	i.verified, i.artifact, err = s.verify(i.current)
	return i, err
}

// publish does not touch the live image until the complete replacement is
// synced. If directory sync fails after rename, re-read before retrying.
func (s *Store) publish(current, previous []byte) error {
	dir := int(s.dir.Fd())
	tmp := ".update-" + rand.Text()
	fd, err := unix.Openat(dir, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_CLOEXEC, 0400)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dir, tmp, 0)
	f := os.NewFile(uintptr(fd), tmp)
	var sizes [header]byte
	binary.BigEndian.PutUint32(sizes[:], uint32(len(current)))
	binary.BigEndian.PutUint32(sizes[4:], uint32(len(previous)))
	for _, b := range [][]byte{sizes[:], current, previous} {
		if _, err := f.Write(b); err != nil {
			f.Close()
			return err
		}
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := unix.Renameat(dir, tmp, dir, slotFile); err != nil {
		return err
	}
	return s.dir.Sync()
}

// Install verifies an owned copy of each input before publishing it.
func (s *Store) Install(data, artifact, signature []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(artifact) == 0 || len(artifact) > maxArtifact || len(signature) != ed25519.SignatureSize {
		return ErrInvalid
	}
	m, err := manifest.Parse(data)
	if err != nil {
		return err
	}
	canonical, err := m.Canonical()
	if err != nil {
		return err
	}
	record := make([]byte, 0, len(canonical)+1+len(signature)+len(artifact))
	record = append(record, canonical...)
	record = append(record, '\n')
	record = append(record, signature...)
	record = append(record, artifact...)
	if _, _, err = s.verify(record); err != nil {
		return err
	}
	i, err := s.load()
	if err != nil && !errors.Is(err, ErrEmpty) {
		return err
	}
	if i.verified.Manifest().Version == m.Version {
		return ErrConflict
	}
	return s.publish(record, i.current)
}

// Rollback rechecks both versions before exchanging them.
func (s *Store) Rollback() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.load()
	if err != nil {
		return err
	}
	if len(i.previous) == 0 {
		return ErrEmpty
	}
	if _, _, err := s.verify(i.previous); err != nil {
		return err
	}
	return s.publish(i.previous, i.current)
}

// Current returns an independently pinned instance of the selected package.
// The caller must Close it after use.
func (s *Store) Current() (*Installed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.load()
	if err != nil {
		return nil, err
	}
	unit, err := seal(i.verified, i.artifact)
	if err != nil {
		return nil, err
	}
	// load verified the fixed-size detached signature immediately before
	// the artifact. Copy it without retaining either slot's full image.
	end := len(i.current) - len(i.artifact)
	copy(unit.signature[:], i.current[end-ed25519.SignatureSize:end])
	return unit, nil
}

// CopyTo prepares a separate, unpublished slot for an offline change. Both
// slots are locked for the copy. Neither the live package nor its previous
// version is overwritten. Rollback still authenticates the previous record.
func (s *Store) CopyTo(dir string, expected [32]byte) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	image, err := s.load()
	if err != nil {
		return err
	}
	canonical, err := image.verified.Manifest().Canonical()
	if err != nil || sha256.Sum256(canonical) != expected {
		return manifest.ErrIntegrity
	}
	target, err := Open(dir, s.id, s.trust)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, target.Close()) }()
	if _, err := target.load(); !errors.Is(err, ErrEmpty) {
		return errors.Join(ErrConflict, err)
	}
	return target.publish(image.current, image.previous)
}

// VerifyPackage authenticates a complete canonical record without taking
// the active slot lock or starting the executable.
func VerifyPackage(id string, keys map[string]manifest.Key, record []byte) (manifest.Manifest, error) {
	v, _, err := (&Store{id: id, trust: keys}).verify(record)
	if err != nil {
		return manifest.Manifest{}, err
	}
	return v.Manifest(), nil
}
