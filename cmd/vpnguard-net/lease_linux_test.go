package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"vpnguard/internal/netapi"
)

func TestLeaseReopenAndHandoff(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	first := selection{Namespace: "lab", Epoch: 1, Generation: 1, Binding: [32]byte{1}}
	next := selection{Namespace: "lab", Epoch: 2, Generation: 2, Binding: [32]byte{2}}
	refuse := func(s selection) {
		t.Helper()
		l, err := acquire(root, s)
		if l != nil {
			l.Close()
			t.Fatal("unexpected owner", s)
		}
		if !errors.Is(err, netapi.ErrDenied) && !errors.Is(err, netapi.ErrInvalid) {
			t.Fatal(err)
		}
	}
	take := func(s selection) *lease {
		t.Helper()
		l, err := acquire(root, s)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	refuse(next)
	l := take(first)
	refuse(first)
	refuse(next)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	refuse(next)
	wrong := first
	wrong.Binding[0]++
	refuse(wrong)
	l = take(first)
	released := first
	released.Released = true
	if err := l.save(released); err != nil {
		t.Fatal(err)
	}
	refuse(next)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	refuse(first)
	for _, s := range []selection{
		{Namespace: "other", Epoch: 2, Generation: 2},
		{Namespace: "lab", Epoch: 2, Generation: 1},
		{Namespace: "lab", Epoch: 3, Generation: 2},
	} {
		refuse(s)
	}
	l = take(next)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "owner.v1"), []byte("torn"), 0600); err != nil {
		t.Fatal(err)
	}
	refuse(first)
	refuse(next)
}
