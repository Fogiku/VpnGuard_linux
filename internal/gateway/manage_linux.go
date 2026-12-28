package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/netip"
	"path/filepath"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/gateway/spool"
)

// LocalChange is accepted exclusively from the launcher's private input.
// No controller request can change its own authority or select a key file.
type LocalChange struct {
	Action      string
	Version     uint64
	Credentials *Credentials
}
type EnrollmentReceipt struct {
	Version uint64
	State   string
}

func parseChange(data []byte) (LocalChange, error) {
	var c LocalChange
	if json.Unmarshal(data, &c) != nil {
		return LocalChange{}, remote.ErrProtocol
	}
	canonical, err := json.Marshal(c)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, data) {
		return LocalChange{}, remote.ErrProtocol
	}
	if (c.Action == "revoke") != (c.Credentials == nil) {
		return LocalChange{}, remote.ErrProtocol
	}
	return c, nil
}

// Manage owns the input pipe. EOF disconnects the worker but does not revoke
// a registration. Registration receipts describe durable local state only.
// The trusted launcher retains a separate high-water mark outside backups.
func Manage(ctx context.Context, addr netip.AddrPort, socket, scope, dir string, control io.ReadCloser, receipts io.Writer) error {
	return manage(ctx, addr, netip.Addr{}, socket, scope, dir, control, receipts)
}

// Observe requires explicit endpoints and a distinct enrollment directory.
// The launcher must authorize this mode on both ends of the connection.
func Observe(ctx context.Context, addr netip.AddrPort, gateway netip.Addr, socket, scope, dir string, control io.ReadCloser, receipts io.Writer) error {
	if !remote.ObserverPair(addr, gateway) {
		control.Close()
		return remote.ErrProtocol
	}
	return manage(ctx, addr, gateway, socket, scope, dir, control, receipts)
}

func manage(ctx context.Context, addr netip.AddrPort, gateway netip.Addr, socket, scope, dir string, control io.ReadCloser, receipts io.Writer) error {
	defer control.Close()
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || !remote.ValidScope(scope) || (!gateway.IsValid() && !addr.Addr().IsLoopback()) || addr.Port() == 0 || addr.Addr().Zone() != "" {
		return remote.ErrProtocol
	}
	binding := []string{addr.String(), socket, scope}
	if gateway.IsValid() {
		binding = append(binding, remote.ObserverALPN, gateway.String())
	}
	data, _ := json.Marshal(binding)
	registry, err := spool.OpenRegistry(dir, sha256.Sum256(data))
	if err != nil {
		return err
	}
	defer registry.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	changes := make(chan LocalChange)
	go func() {
		defer close(changes)
		reader := bufio.NewReaderSize(control, 64<<10)
		for {
			raw, e := reader.ReadSlice('\n')
			if e != nil {
				clear(raw)
				return
			}
			change, e := parseChange(raw[:len(raw)-1])
			clear(raw)
			if e != nil {
				return
			}
			select {
			case changes <- change:
			case <-ctx.Done():
				return
			}
		}
	}()
	var done chan error
	var stop context.CancelFunc
	join := func() {
		if stop != nil {
			stop()
			<-done
			stop = nil
			done = nil
		}
	}
	defer join()
	output := json.NewEncoder(receipts)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case result := <-done:
			stop()
			stop = nil
			done = nil
			return result
		case change, ok := <-changes:
			// Close the old controller and local session before publishing a
			// new generation, including when a malformed replacement stops us.
			join()
			if !ok {
				return remote.ErrProtocol
			}
			var id identity
			var pins spool.Pins
			if change.Credentials != nil {
				id, err = prepareIdentity(addr, *change.Credentials, time.Now())
				id.source = gateway
				if err != nil {
					return err
				}
				pins = spool.Pins{
					Client: sha256.Sum256(id.pair.Leaf.Raw), Controller: sha256.Sum256(id.pin.Raw),
					ClientKey: sha256.Sum256(id.pair.Leaf.RawSubjectPublicKeyInfo), ControllerKey: sha256.Sum256(id.pin.RawSubjectPublicKeyInfo)}
			}
			queue, e := registry.Apply(change.Action, change.Version, pins)
			if e != nil {
				return e
			}
			if queue == nil {
				return output.Encode(EnrollmentReceipt{change.Version, "revoked"})
			}
			worker, finish := context.WithDeadline(ctx, id.until)
			stop = finish
			done = make(chan error, 1)
			go func(result chan<- error) {
				e := superviseQueue(worker, addr, socket, scope, id, queue)
				queue.Close()
				result <- e
			}(done)
			if err = output.Encode(EnrollmentReceipt{change.Version, "registered"}); err != nil {
				return err
			}
		}
	}
}
