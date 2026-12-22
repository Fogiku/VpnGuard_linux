package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	op "vpnguard/internal/core/operation"
)

// AuditReceiver is a local rehearsal of an independent checkpoint authority.
// The trusted host supplies one private directory per installation, separate
// from backups, and protects it against replacement and rollback. Only the
// host may enroll a journal or bind an installation to its database.
type AuditReceiver struct {
	Directory, Installation string
}

const auditReceiptName = "confirmed.v1"

type auditReceipt struct {
	Installation string
	Head         AuditCheckpoint
}

func (a AuditReceiver) lock(ctx context.Context, database string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !(op.Key{Actor: "audit", Scope: a.Installation, Token: "checkpoint"}).Valid() {
		return nil, ErrIntegrity
	}
	fd, err := syscall.Open(a.Directory, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), a.Directory)
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err == nil && (st.Uid != uint32(os.Geteuid()) || st.Mode != syscall.S_IFDIR|0700) {
		err = ErrIntegrity
	}
	if err == nil && database != "" {
		var parent syscall.Stat_t
		if err = syscall.Stat(filepath.Dir(database), &parent); err == nil && st.Dev == parent.Dev && st.Ino == parent.Ino {
			err = ErrIntegrity
		}
	}
	if err == nil {
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err != nil {
		d.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return d, nil
}

func (a AuditReceiver) encode(head AuditCheckpoint) ([]byte, error) {
	digest, err := hex.DecodeString(head.Digest)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != head.Digest || head.Sequence <= 0 {
		return nil, ErrIntegrity
	}
	b, err := json.Marshal(auditReceipt{a.Installation, head})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return append(sum[:], b...), nil
}

func (a AuditReceiver) read(d *os.File) (AuditCheckpoint, error) {
	fd, err := syscall.Openat(int(d.Fd()), auditReceiptName, syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return AuditCheckpoint{}, err
	}
	f := os.NewFile(uintptr(fd), auditReceiptName)
	defer f.Close()
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil {
		return AuditCheckpoint{}, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode != syscall.S_IFREG|0600 || st.Nlink != 1 {
		return AuditCheckpoint{}, ErrIntegrity
	}
	b, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return AuditCheckpoint{}, err
	}
	var record auditReceipt
	if len(b) <= sha256.Size || len(b) == 1024 || json.Unmarshal(b[sha256.Size:], &record) != nil {
		return AuditCheckpoint{}, ErrIntegrity
	}
	want, err := a.encode(record.Head)
	if err != nil || !bytes.Equal(b, want) {
		return AuditCheckpoint{}, ErrIntegrity
	}
	// A previous publisher may have stopped between rename and sync.
	if err := d.Sync(); err != nil {
		return AuditCheckpoint{}, err
	}
	return record.Head, nil
}

// Load reads the last durable acknowledgment, including after a lost reply.
func (a AuditReceiver) Load(ctx context.Context) (AuditCheckpoint, error) {
	d, err := a.lock(ctx, "")
	if err != nil {
		return AuditCheckpoint{}, err
	}
	defer d.Close()
	return a.read(d)
}

// Open holds the receipt stable until OpenAudited has validated both opens.
func (a AuditReceiver) Open(ctx context.Context, path string) (*Store, error) {
	d, err := a.lock(ctx, path)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	head, err := a.read(d)
	if err != nil {
		return nil, err
	}
	return OpenAudited(ctx, path, head)
}

// Enroll is explicit and requires a nonempty journal and no prior receipt.
// Never call it to handle errors returned by Load, Open or Publish.
func (a AuditReceiver) Enroll(ctx context.Context, s *Store) (AuditCheckpoint, error) {
	return a.publish(ctx, s, AuditGenesis())
}

// Publish validates the journal against the caller's last acknowledgment
// before taking the receiver lock. A stale sender cannot replace a winner.
// After any ambiguous write failure use Load to learn the durable result.
func (a AuditReceiver) Publish(ctx context.Context, s *Store, previous AuditCheckpoint) (AuditCheckpoint, error) {
	if previous.Sequence <= 0 {
		return AuditCheckpoint{}, ErrIntegrity
	}
	return a.publish(ctx, s, previous)
}

func (a AuditReceiver) publish(ctx context.Context, s *Store, previous AuditCheckpoint) (AuditCheckpoint, error) {
	if s == nil || s.db == nil {
		return AuditCheckpoint{}, ErrIntegrity
	}
	head, err := s.NextAuditCheckpoint(ctx, previous)
	if err != nil {
		return AuditCheckpoint{}, err
	}
	return a.save(ctx, s.path, previous, head)
}

func (a AuditReceiver) save(ctx context.Context, database string, previous, head AuditCheckpoint) (AuditCheckpoint, error) {
	data, err := a.encode(head)
	if err != nil {
		return AuditCheckpoint{}, err
	}
	d, err := a.lock(ctx, database)
	if err != nil {
		return AuditCheckpoint{}, err
	}
	defer d.Close()
	current, err := a.read(d)
	if previous == AuditGenesis() && errors.Is(err, os.ErrNotExist) {
		current = AuditGenesis()
	} else if err != nil {
		return AuditCheckpoint{}, err
	}
	if current != previous {
		return AuditCheckpoint{}, op.ErrConflict
	}
	if head == current {
		return head, nil
	}
	dir := int(d.Fd())
	tmp := ".audit-" + rand.Text()
	fd, err := syscall.Openat(dir, tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return AuditCheckpoint{}, err
	}
	defer syscall.Unlinkat(dir, tmp)
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close(), ctx.Err()); err != nil {
		return AuditCheckpoint{}, err
	}
	if err = syscall.Renameat(dir, tmp, dir, auditReceiptName); err != nil {
		return AuditCheckpoint{}, err
	}
	if err = d.Sync(); err != nil {
		return AuditCheckpoint{}, err
	}
	return head, nil
}
