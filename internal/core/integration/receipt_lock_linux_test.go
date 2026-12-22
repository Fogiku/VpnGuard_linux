package integration

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

// Hold a deterministic reader across Receipt, like the worker's periodic
// Inspect racing with a caller reading back an already completed operation.
func TestPoolReadLock(t *testing.T) {
	opts, p := lab(t)
	dir, err := os.Open(p.Directory)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	lock := func(mode int) {
		t.Helper()
		if err := syscall.Flock(int(dir.Fd()), mode|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
	}
	lock(syscall.LOCK_SH)
	if r, err := p.Receipt(t.Context()); err != nil || r.Epoch != opts.Epoch {
		t.Fatal(r, err)
	}
	if err := p.Transfer(t.Context(), "other", opts.Epoch+1); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal(err)
	}
	lock(syscall.LOCK_EX)
	if _, err := p.Receipt(t.Context()); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Fatal(err)
	}
	lock(syscall.LOCK_UN)
	if r, err := p.Receipt(t.Context()); err != nil || r.Epoch != opts.Epoch {
		t.Fatal(r, err)
	}
}
