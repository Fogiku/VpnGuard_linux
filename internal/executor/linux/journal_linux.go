package linux

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vpnguard/internal/netapi"
)

// A trusted host assigns one exclusive directory to one operation for the
// lifetime of the lab. The checksum detects torn state, not hostile rollback.
type journal struct {
	*os.File
	binding [32]byte
}
type record struct {
	Binding                  [32]byte
	Apply, Undo              netapi.Command
	Applied, Undone, Revoked bool
}

func (r record) encode() ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return append(sum[:], b...), nil
}
func (j *journal) save(a, u attempt, revoked bool) error {
	b, err := (record{j.binding, a.q, u.q, a.done, u.done, revoked}).encode()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(j.Name(), ".intent-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(j.Name(), "intent")); err != nil {
		return err
	}
	return j.Sync()
}
func private(f *os.File, mode os.FileMode) bool {
	info, err := f.Stat()
	if err != nil || info.Mode() != mode {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && (info.IsDir() || st.Nlink == 1)
}

func (e *Executor) openJournal(dir, ns string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return netapi.ErrInvalid
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return err
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() {
		if e.journal == nil {
			d.Close()
		}
	}()
	if !private(d, os.ModeDir|0700) || syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return netapi.ErrDenied
	}
	a := e.authority
	// Both phase digests bind epoch, generation, operation window and resources.
	binding, err := json.Marshal([]any{"lab/v1", strings.TrimSpace(string(boot)), ns, a.OperationID, a.CorrelationID, a.Peer, a.Epoch, a.Generation, e.program.script, operations(e.program.features)})
	if err != nil {
		return err
	}
	j := &journal{d, sha256.Sum256(binding)}
	f, err := os.OpenFile(filepath.Join(dir, "intent"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		e.journal = j
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if !private(f, 0600) {
		return netapi.ErrDenied
	}
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	var r record
	if err != nil || len(data) <= 32 || len(data) > 8192 || json.Unmarshal(data[32:], &r) != nil {
		return netapi.ErrInvalid
	}
	enc, err := r.encode()
	if err != nil || !bytes.Equal(enc, data) || r.Binding != j.binding || (!r.Applied && r.Undo != (netapi.Command{})) || (r.Undone && !r.Applied) {
		return netapi.ErrConflict
	}
	if r.Revoked {
		return netapi.ErrDenied
	}
	for _, v := range []struct {
		q     netapi.Command
		phase netapi.Phase
	}{{r.Apply, netapi.Apply}, {r.Undo, netapi.Compensate}} {
		if v.phase == netapi.Compensate && !r.Undone && v.q == (netapi.Command{}) {
			continue
		}
		deadline, _ := time.Parse(time.RFC3339, v.q.Deadline)
		want, err := e.program.Plan(v.phase).Command(a.OperationID, a.CorrelationID, deadline)
		if err != nil || want != v.q || v.q.Epoch != a.Epoch || v.q.Generation != a.Generation {
			return netapi.ErrConflict
		}
	}
	e.apply = attempt{r.Apply, r.Applied}
	e.undo = attempt{r.Undo, r.Undone}
	e.journal = j
	return nil
}
