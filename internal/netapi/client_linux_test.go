package netapi

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestFrameBoundaries(t *testing.T) {
	for _, n := range []int{0, 1, 4096, 4097} {
		var b bytes.Buffer
		msg := bytes.Repeat([]byte{9}, n)
		err := WriteFrame(&b, DoExecute, msg)
		if n > 4096 {
			if !errors.Is(err, ErrInvalid) || b.Len() != 0 {
				t.Fatal(err, b.Len())
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, cut := range []int{0, 1, 2, b.Len() - 1} {
			if _, _, err := ReadFrame(bytes.NewReader(b.Bytes()[:cut])); !errors.Is(err, ErrTransport) {
				t.Fatal(cut, err)
			}
		}
		tag, data, err := ReadFrame(&b)
		if err != nil || tag != DoExecute || !bytes.Equal(data, msg) {
			t.Fatal(n, err)
		}
	}
	if _, _, err := ReadFrame(bytes.NewReader([]byte{DoExecute, 16, 1})); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestPeerBothDirections(t *testing.T) {
	addr := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "p"), Net: "unix"}
	l, err := net.ListenUnix("unix", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	want := Peer{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), PID: int32(os.Getpid())}
	for _, conn := range []*net.UnixConn{a, b} {
		if err := want.Check(conn); err != nil {
			t.Fatal(err)
		}
		for _, p := range []Peer{{want.UID + 1, want.GID, want.PID}, {want.UID, want.GID + 1, want.PID}, {want.UID, want.GID, want.PID + 1}, {want.UID, want.GID, 0}} {
			if !errors.Is(p.Check(conn), ErrDenied) {
				t.Fatal("misbound", p)
			}
		}
	}
}
