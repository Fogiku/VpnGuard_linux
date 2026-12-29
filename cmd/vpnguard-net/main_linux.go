// Command vpnguard-net executes a single staged policy in the disposable
// veth/WireGuard namespace only. No configuration is accepted from a client.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"vpnguard/internal/executor/broker"
	"vpnguard/internal/executor/linux"
	"vpnguard/internal/netapi"
)

type Config struct {
	Root, Socket string
	Peer         netapi.Peer
	Policy       [32]byte
	Authority    netapi.Authority
	Window       netapi.Window
	Entries      []linux.Entry
}
type worker interface {
	broker.Executor
	io.Closer
}
type opener func(linux.Program, netapi.Authority, string) (worker, error)

func main() {
	syscall.Umask(0077)
	if len(os.Args) != 2 || os.Args[1] != "--lab" {
		fmt.Fprintln(os.Stderr, "usage: vpnguard-net --lab")
		os.Exit(2)
	}
	err := run(os.Stdin, os.Stdout, func(p linux.Program, a netapi.Authority, dir string) (worker, error) { return linux.OpenLab(p, a, dir) })
	if err != nil {
		fmt.Fprintln(os.Stderr, "isolated executor refused or interrupted")
		os.Exit(1)
	}
}

func run(in io.ReadCloser, out io.Writer, open opener) error {
	defer in.Close()
	reader := bufio.NewReaderSize(in, 128<<10)
	line, err := reader.ReadSlice('\n')
	var c Config
	if err != nil || json.Unmarshal(line, &c) != nil {
		return netapi.ErrInvalid
	}
	b, err := json.Marshal(c)
	if err != nil || !bytes.Equal(b, line[:len(line)-1]) || c.Peer.PID <= 0 ||
		!filepath.IsAbs(c.Socket) || filepath.Clean(c.Socket) != c.Socket {
		return netapi.ErrInvalid
	}
	a := c.Authority
	p, err := linux.CompileGuarded(c.Policy, a.Epoch, a.Generation, c.Window, c.Entries)
	if err != nil {
		return err
	}
	// Reconstruct independently, including topology, features and time horizon.
	plan := p.Plan(netapi.Apply)
	q, err := plan.Command(a.OperationID, a.CorrelationID, time.Unix(c.Window.Until, 0))
	if err != nil || a.Peer != netapi.Owner || !a.Enabled {
		return netapi.ErrDenied
	}
	now := time.Now()
	// Recovery may need to inspect a completed inverse after expiry. Writes
	// are always checked against actual time again by the executor.
	if now.Unix() >= c.Window.Until {
		now = time.Unix(c.Window.From, 0)
	}
	if err = plan.Check(q, a, now); err != nil {
		return err
	}
	ns, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		return err
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return err
	}
	// The trusted launcher can replace a crashed Core process. Persist
	// its account, not the ephemeral PID. Serve still verifies this launch's
	// exact PID on every socket, and acquire excludes concurrent owners.
	identity, _ := json.Marshal([]any{"net-v2", a, c.Peer.UID, c.Peer.GID, q, c.Window, boot})
	grant, err := acquire(c.Root, selection{Namespace: ns, Epoch: a.Epoch, Generation: a.Generation, Binding: sha256.Sum256(identity)})
	if err != nil {
		return err
	}
	defer grant.Close()
	dir, err := grant.directory()
	if err != nil {
		return err
	}
	w, err := open(p, a, dir)
	if err != nil {
		return err
	}
	defer w.Close()
	// The host chooses a fresh socket under a trusted parent on restart.
	// Never remove a stale or unrelated socket to make room.
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.Socket, Net: "unix"})
	if err != nil {
		return err
	}
	defer ln.Close()
	if os.Geteuid() != int(c.Peer.UID) {
		if err = os.Chown(c.Socket, int(c.Peer.UID), -1); err != nil {
			return err
		}
	}
	if err = os.Chmod(c.Socket, 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan bool, 1)
	go func() {
		v, e := reader.ReadSlice('\n')
		release <- e == nil && string(v) == "release\n"
		cancel()
	}()
	if _, err = fmt.Fprintln(out, "ready"); err != nil {
		return err
	}
	// Finish the only active exchange before inspecting the final guard.
	if err = broker.Serve(ctx, ln, c.Peer, w); !errors.Is(err, context.Canceled) {
		return err
	}
	if !<-release {
		return netapi.ErrDenied
	}
	check, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	r, err := w.Inspect(check, a.OperationID, netapi.Compensate)
	if err != nil || r.Status != "executed" || r.Phase != netapi.Compensate || r.Epoch != a.Epoch || r.OperationID != a.OperationID {
		return netapi.ErrDenied
	}
	if err = w.Close(); err != nil {
		return err
	}
	next := grant.current
	next.Released = true
	if err = grant.save(next); err != nil {
		return err
	}
	if err = grant.Close(); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "released")
	return err
}
