package spool

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}
func mustOpen(t *testing.T, dir string) *Queue {
	t.Helper()
	q, err := Open(dir, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	return q
}
func TestPriorityAndRecovery(t *testing.T) {
	dir := privateDir(t)
	q := mustOpen(t, dir)
	now := time.Unix(100, 0)
	add := func(rev uint64) {
		t.Helper()
		if err := q.Record(now, true, rev, 1); err != nil {
			t.Fatal(err)
		}
	}
	add(1)
	for i := 1; i < Capacity; i++ {
		add(1)
	}
	add(2)
	if err := q.Confirm(2); err == nil {
		t.Fatal("skipped head")
	}
	d, err := q.Head(now, "one", 1)
	if err != nil || d.Sample.Number != 1 || d.LostSamples != 1 || d.LostTransitions != 0 || !d.Stale {
		t.Fatal(d, err)
	}
	if _, err = Open(dir, [32]byte{1}); err == nil {
		t.Fatal("second writer")
	}
	q.Close()
	if _, err = Open(dir, [32]byte{2}); err == nil {
		t.Fatal("another controller")
	}
	q = mustOpen(t, dir)
	again, err := q.Head(now, "two", 1)
	if err != nil || again.Stream != d.Stream || again.Sample != d.Sample {
		t.Fatal("replay", again, err)
	}
	if err = q.Confirm(1); err != nil {
		t.Fatal(err)
	}
	d, _ = q.Head(now, "two", 2)
	if d.Sample.Number != 3 {
		t.Fatal("wrong eviction", d)
	}
	// The 64 most recent transitions survive, including a stale transition.
	for i := range Capacity {
		add(uint64(3 + i))
	}
	add(2 + Capacity)
	add(3 + Capacity)
	q.Close()
	q = mustOpen(t, dir)
	var last uint64
	for i := range Capacity {
		d, err = q.Head(now.Add(time.Minute), "three", uint64(1+i))
		if err != nil || d.LostTransitions != 2 || d.LostSamples != Capacity || !d.Stale || !d.Sample.Transition || d.Sample.Number <= last {
			t.Fatal(i, d, err)
		}
		last = d.Sample.Number
		if err = q.Confirm(last); err != nil {
			t.Fatal(err)
		}
	}
	d, err = q.Head(now, "three", 123)
	if err != nil || d.Sample.Number != 0 || d.Watermark != last {
		t.Fatal(d, err)
	}
}
func TestDiskFailures(t *testing.T) {
	dir := privateDir(t)
	q := mustOpen(t, dir)
	if err := q.Record(time.Now(), false, 0, 1); err != nil {
		t.Fatal(err)
	}
	// Simulate interruption before rename, then block the next write.
	q.Close()
	part := filepath.Join(dir, pending)
	if err := os.WriteFile(part, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	q = mustOpen(t, dir)
	if err := q.Record(time.Now(), true, 1, 2); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(part, 0700); err != nil {
		t.Fatal(err)
	}
	if err := q.Confirm(1); err == nil {
		t.Fatal("failed write acknowledged")
	}
	if _, err := q.Head(time.Now(), "x", 1); err == nil {
		t.Fatal("writer not stopped")
	}
	q.Close()
	q = mustOpen(t, dir)
	d, err := q.Head(time.Now(), "x", 1)
	if err != nil || d.Sample.Number != 1 {
		t.Fatal("prior image", d, err)
	}
	q.Close()
	file := filepath.Join(dir, image)
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-6] ^= 1
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(dir, [32]byte{1}); err == nil {
		t.Fatal("corrupt image accepted")
	}
}
func TestDirectoryBoundary(t *testing.T) {
	dir := privateDir(t)
	symlink := filepath.Join(privateDir(t), "link")
	if err := os.Symlink(dir, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(symlink, [32]byte{1}); err == nil {
		t.Fatal("directory symlink")
	}
	if err := os.Symlink("/dev/null", filepath.Join(dir, image)); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, [32]byte{1}); err == nil {
		t.Fatal("image symlink")
	}
	shared := privateDir(t)
	if err := os.Chmod(shared, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(shared, [32]byte{1}); err == nil {
		t.Fatal("public directory")
	}
}
