package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vpnguard/internal/core/store"
)

const journal = "update.v1"

type image struct {
	Name      string
	Manifest  Manifest
	Signature []byte
}

type attempt struct {
	Candidate image
	Deadline  time.Time
}

// During trial Active already names a fresh, verified fallback. Until the
// journal commits, a restart may only select that fallback, never retry.
type record struct {
	Installation string
	Highest      uint64
	Head         store.AuditCheckpoint
	Backup       store.BackupPoint
	Active       image
	Trial        *attempt
}

func private(path string, directory bool) (*os.File, error) {
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	mode := uint32(syscall.S_IFREG | 0600)
	if directory {
		flags |= syscall.O_DIRECTORY
		mode = syscall.S_IFDIR | 0700
	}
	fd, err := syscall.Open(path, flags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil || st.Mode != mode ||
		st.Uid != uint32(os.Geteuid()) || !directory && st.Nlink != 1 {
		f.Close()
		return nil, store.ErrIntegrity
	}
	return f, nil
}

func (i Installer) lock(ctx context.Context) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(i.Directory) || filepath.Clean(i.Directory) != i.Directory {
		return nil, store.ErrIntegrity
	}
	d, err := private(i.Directory, true)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		d.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, store.ErrBusy
		}
		return nil, err
	}
	return d, nil
}

func read(path string, limit int64) ([]byte, error) {
	f, err := private(path, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, store.ErrIntegrity
	}
	return data, err
}

func write(f *os.File, data []byte) error {
	_, err := f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

func (r record) encode() ([]byte, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	return append(sum[:], body...), nil
}

func (r record) save(ctx context.Context, root *os.File) error {
	raw, err := r.encode()
	if err != nil {
		return err
	}
	// Order the new slot directory entries before the selection.
	if err = root.Sync(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(root.Name(), ".update-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := errors.Join(write(tmp, raw), ctx.Err()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(root.Name(), journal)); err != nil {
		return err
	}
	return root.Sync()
}

func (i Installer) load(root *os.File) (record, error) {
	raw, err := read(filepath.Join(root.Name(), journal), 16<<10)
	if err != nil {
		return record{}, err
	}
	var r record
	if len(raw) <= sha256.Size || json.Unmarshal(raw[sha256.Size:], &r) != nil {
		return record{}, store.ErrIntegrity
	}
	want, err := r.encode()
	if err != nil || !bytes.Equal(raw, want) || r.Installation != i.Backups.Receiver.Installation ||
		r.Active.Manifest.Version > r.Highest || r.Head.Sequence <= 0 ||
		r.Trial != nil && (r.Trial.Candidate.Manifest.Version != r.Highest ||
			r.Highest <= r.Active.Manifest.Version || r.Trial.Deadline.IsZero()) {
		return record{}, store.ErrIntegrity
	}
	if r.Highest < i.AttemptFloor {
		return record{}, store.ErrDiverged
	}
	return r, root.Sync()
}

func (i Installer) readImage(img image) (Bundle, error) {
	if filepath.Base(img.Name) != img.Name || !strings.HasPrefix(img.Name, "slot-") {
		return Bundle{}, store.ErrIntegrity
	}
	dir := filepath.Join(i.Directory, img.Name)
	d, err := private(dir, true)
	if err != nil {
		return Bundle{}, err
	}
	defer d.Close()
	return i.Trust.loadPayload(dir, Bundle{Manifest: img.Manifest, Signature: img.Signature})
}

func (t Trust) loadPayload(dir string, b Bundle) (Bundle, error) {
	var err error
	if b.Core, err = read(filepath.Join(dir, "core"), maxCore); err != nil {
		return Bundle{}, err
	}
	if b.SBOM, err = read(filepath.Join(dir, "sbom"), maxDocument); err != nil {
		return Bundle{}, err
	}
	if b.Provenance, err = read(filepath.Join(dir, "provenance"), maxDocument); err != nil {
		return Bundle{}, err
	}
	return b, t.Verify(b)
}

// No writes are allowed until commit, including changes to subscriber cursors
// that would be invisible to the audit head.
func checkFrozen(path string, want store.Receipt) error {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			return store.ErrIntegrity
		}
	}
	f, err := private(path, false)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, want.Bytes+1))
	if err != nil {
		return err
	}
	if n != want.Bytes || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		return store.ErrIntegrity
	}
	return nil
}
