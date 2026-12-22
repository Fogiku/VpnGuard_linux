// Package disklimit exercises one bounded Linux allocation per private
// directory. The trusted host owns the directories and the journal worker.
// Every writer must honor the per-resource lock and durable seals.
package disklimit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
	multi "vpnguard/internal/core/multirecovery"
	op "vpnguard/internal/core/operation"
)

const (
	slotBytes  = 4096
	allocation = "reserve"
	attribute  = "user.vpnguard.limit.v1"
)

type Journal interface {
	Get(context.Context, string) (op.Record, error)
}

// Resource is bound to one reserved operation. Only the trusted dispatcher
// gets Apply. Recovery receives the multirecovery.Resource interface.
type Resource struct {
	path    string
	dir     os.FileInfo
	journal Journal
	plan    multi.Receipt
}

// Only the immutable plan fingerprint and the fence are recorded. The
// current allocation is always obtained from the kernel.
type metadata struct {
	Plan   [sha256.Size]byte
	Term   uint64
	Step   multi.Step
	Sealed bool
}

func (r *Resource) encode(s multi.ResourceState) []byte {
	plan, _ := json.Marshal(r.plan)
	data, _ := json.Marshal(metadata{sha256.Sum256(plan), s.Term, s.Step, s.Sealed})
	sum := sha256.Sum256(data)
	return append(sum[:], data...)
}

func (r *Resource) state(term uint64, step multi.Step, sealed bool) multi.ResourceState {
	p := r.plan
	p.Sealed, p.Step, p.Actual = sealed, step, p.Before
	switch step {
	case 0:
		p.ID, p.Generation, p.Before, p.Target = "", 0, 0, 0
	case multi.Untouched:
		p.Target = 0
	case multi.Applied:
		p.Actual = p.Target
	}
	return multi.ResourceState{Term: term, Receipt: p}
}

func (r *Resource) lock(ctx context.Context) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fd, err := unix.Open(r.path, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(fd), r.path)
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err == nil && (st.Uid != uint32(os.Geteuid()) || st.Mode != unix.S_IFDIR|0700) {
		err = op.ErrConflict
	}
	if err == nil {
		var info os.FileInfo
		info, err = d.Stat()
		if err == nil && !os.SameFile(info, r.dir) {
			err = op.ErrConflict
		}
	}
	if err == nil {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

func bind(ctx context.Context, path string, j Journal, id, name string) (*Resource, error) {
	if j == nil || id == "" {
		return nil, op.ErrInvalid
	}
	record, err := j.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if record.ID != id {
		return nil, op.ErrConflict
	}
	p, err := multi.Binding(record, name)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	return &Resource{path, info, j, p}, nil
}

// Provision creates the preimage once. Reopening must never recreate a
// missing allocation, as that would lose the durable ownership term.
func Provision(ctx context.Context, path string, j Journal, id, name string) (*Resource, error) {
	r, err := bind(ctx, path, j, id, name)
	if err != nil {
		return nil, err
	}
	dir, err := r.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	next := r.state(1, 0, false)
	if err := r.commit(ctx, dir, multi.ResourceState{}, next, time.Time{}); err != nil {
		return nil, err
	}
	return r, nil
}

func Open(ctx context.Context, path string, j Journal, id, name string) (*Resource, error) {
	r, err := bind(ctx, path, j, id, name)
	if err != nil {
		return nil, err
	}
	if _, err := r.Read(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Resource) Read(ctx context.Context) (multi.ResourceState, error) {
	dir, err := r.lock(ctx)
	if err != nil {
		return multi.ResourceState{}, err
	}
	defer dir.Close()
	return r.observe(dir)
}

func (r *Resource) observe(dir *os.File) (multi.ResourceState, error) {
	var zero multi.ResourceState
	// A previous process may have crashed after rename but before sync.
	if err := dir.Sync(); err != nil {
		return zero, err
	}
	fd, err := unix.Openat(int(dir.Fd()), allocation, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return zero, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return zero, err
	}
	if st.Mode != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < slotBytes ||
		st.Size > 64*slotBytes || st.Size%slotBytes != 0 || st.Blocks < st.Size/512 {
		return zero, op.ErrConflict
	}
	var raw [512]byte
	n, err := unix.Fgetxattr(fd, attribute, raw[:])
	if err != nil {
		return zero, err
	}
	var m metadata
	if n <= sha256.Size || json.Unmarshal(raw[sha256.Size:n], &m) != nil || m.Term == 0 || m.Step > multi.Untouched ||
		!m.Sealed && (m.Term != 1 || m.Step != 0 && m.Step != multi.Applied) || m.Sealed && m.Step == 0 {
		return zero, op.ErrConflict
	}
	s := r.state(m.Term, m.Step, m.Sealed)
	if !bytes.Equal(raw[:n], r.encode(s)) || int64(s.Actual)*slotBytes != st.Size {
		return zero, op.ErrConflict
	}
	s.Actual = uint16(st.Size / slotBytes)
	return s, nil
}

// Apply has no caller-supplied capacity and requires a live durable claim.
func (r *Resource) Apply(ctx context.Context) error {
	return r.change(ctx, r.state(1, 0, false), r.state(1, multi.Applied, false), time.Time{})
}

// CompareAndSwap permits only sealing, reverse compensation and a one-term
// handover. It can never be used for a forward allocation.
func (r *Resource) CompareAndSwap(ctx context.Context, old, next multi.ResourceState, expires time.Time) error {
	if expires.IsZero() || !next.Sealed {
		return op.ErrInvalid
	}
	switch {
	case !old.Sealed && old.Step == 0 && next == r.state(1, multi.Untouched, true):
	case !old.Sealed && old.Step == multi.Applied && next == r.state(1, multi.Applied, true):
	case old.Sealed && old.Step == multi.Applied && next == r.state(old.Term, multi.Undone, true):
	case old.Sealed && old.Term != ^uint64(0) && next == r.state(old.Term+1, old.Step, true):
	default:
		return op.ErrConflict
	}
	return r.change(ctx, old, next, expires)
}

func (r *Resource) change(ctx context.Context, old, next multi.ResourceState, expires time.Time) error {
	dir, err := r.lock(ctx)
	if err != nil {
		return err
	}
	defer dir.Close()
	s, err := r.observe(dir)
	if err != nil {
		return err
	}
	if s != old {
		return op.ErrConflict
	}
	return r.commit(ctx, dir, old, next, expires)
}

// Stage the allocation and its receipt on one inode. The local lock covers
// rechecking authority and the single rename that publishes both together.
func (r *Resource) commit(ctx context.Context, d *os.File, old, next multi.ResourceState, expires time.Time) error {
	dir := int(d.Fd())
	tmp := ".reserve-" + rand.Text()
	fd, err := unix.Openat(dir, tmp, unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(dir, tmp, 0)
	if err = unix.Fallocate(fd, 0, 0, int64(next.Actual)*slotBytes); err == nil {
		err = unix.Fsetxattr(fd, attribute, r.encode(next), unix.XATTR_CREATE)
	}
	if err == nil {
		err = unix.Fsync(fd)
	}
	if err = errors.Join(err, unix.Close(fd)); err != nil {
		return err
	}

	record, err := r.journal.Get(ctx, r.plan.ID)
	if err != nil {
		return err
	}
	p, err := multi.Binding(record, r.plan.Name)
	if err != nil || p != r.plan || record.Terminal() {
		return op.ErrConflict
	}
	flags := uint(0)
	switch {
	case old.Term == 0:
		if record.Phase != op.Accepted || record.Claimed || record.Cancelled {
			return op.ErrConflict
		}
		flags = unix.RENAME_NOREPLACE
		expires = record.Request.Deadline
	case !next.Sealed:
		if record.Phase != op.Applying || !record.Claimed || record.Cancelled {
			return op.ErrConflict
		}
		expires = record.Request.Deadline
	case next.Step == multi.Undone && (!record.Cancelled || !record.Claimed):
		return op.ErrConflict
	case next.Step == multi.Applied && !record.Claimed:
		return op.ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !time.Now().Before(expires) {
		return op.ErrExpired
	}
	if err := unix.Renameat2(dir, tmp, dir, allocation, flags); err != nil {
		return err
	}
	s, err := r.observe(d)
	if err != nil {
		return err
	}
	if s != next {
		return op.ErrConflict
	}
	return nil
}
