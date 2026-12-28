package controller

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/linkstate"
)

// The first frame comes from the trusted launcher. No following command
// can change the mapping, enable writes or select a different directory.
type Target struct {
	ID, Address, Scope, Directory string
	AllowSetPool                  bool
}
type Patch struct {
	ID, Ticket string
	DeadlineMS int64
	Edit       remote.Edit
}
type FleetCommand struct {
	Target     string
	Enrollment *Change
	Patch      *Patch
}
type Outcome struct {
	ID, Code string
	Revision uint64
	Replay   bool
}
type FleetEvent struct {
	Target  string
	Report  *Report  `json:",omitempty"`
	Ticket  string   `json:",omitempty"`
	Outcome *Outcome `json:",omitempty"`
}
type offer struct {
	ticket string
	input  chan Patch
	result chan Outcome
}
type endpoint struct {
	target  Target
	addr    netip.AddrPort
	reg     *linkstate.Registry
	cancel  context.CancelFunc
	done    chan struct{}
	current *offer
	pending string
}
type message struct {
	from    *endpoint
	epoch   chan struct{}
	report  Report
	window  *offer
	stopped bool
}

func (e *endpoint) join() {
	if e.cancel != nil {
		e.cancel()
		<-e.done
	}
	e.cancel = nil
	e.done = nil
}
func (e *endpoint) close() { e.join(); e.reg.Close() }
func (e *endpoint) finish(out *json.Encoder) error {
	old := e.current
	e.current = nil
	if e.pending == "" {
		return nil
	}
	result := Outcome{ID: e.pending, Code: "unknown"}
	select {
	case result = <-old.result:
	default:
	}
	e.pending = ""
	return out.Encode(FleetEvent{Target: e.target.ID, Outcome: &result})
}

func readLocal[T any](r *bufio.Reader) (T, error) {
	var v T
	line, err := r.ReadSlice('\n')
	defer clear(line)
	if err != nil || json.Unmarshal(line, &v) != nil {
		return v, remote.ErrProtocol
	}
	canonical, err := json.Marshal(v)
	defer clear(canonical)
	if err != nil || !bytes.Equal(line[:len(line)-1], canonical) {
		return v, remote.ErrProtocol
	}
	return v, nil
}

func openTargets(targets []Target) (map[string]*endpoint, error) {
	if len(targets) < 1 || len(targets) > 64 {
		return nil, remote.ErrProtocol
	}
	set := map[string]*endpoint{}
	ok := false
	defer func() {
		if !ok {
			for _, e := range set {
				e.close()
			}
		}
	}()
	for _, t := range targets {
		addr, err := netip.ParseAddrPort(t.Address)
		if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Is4In6() || addr.Addr().Zone() != "" || addr.Port() == 0 || addr.String() != t.Address ||
			!remote.ValidScope(t.ID) || !remote.ValidScope(t.Scope) || set[t.ID] != nil || !filepath.IsAbs(t.Directory) || filepath.Clean(t.Directory) != t.Directory {
			return nil, remote.ErrProtocol
		}
		for _, e := range set {
			other := e.target.Directory + "/"
			if addr == e.addr || strings.HasPrefix(t.Directory+"/", other) || strings.HasPrefix(other, t.Directory+"/") {
				return nil, remote.ErrProtocol
			}
		}
		// Separate namespace from the single-profile registry. Changing ID,
		// port or scope can never reopen another endpoint's history.
		data, _ := json.Marshal([]string{"controller-fleet-v1", t.ID, t.Address, t.Scope})
		reg, err := linkstate.OpenRegistry(t.Directory, sha256.Sum256(data))
		if err != nil {
			return nil, err
		}
		set[t.ID] = &endpoint{target: t, addr: addr, reg: reg}
	}
	ok = true
	return set, nil
}

func (e *endpoint) start(ctx context.Context, c Change, keys map[[32]byte]string, events chan<- message) (Report, error) {
	if (c.Action == "revoke") != (c.Credentials == nil) {
		return Report{}, remote.ErrProtocol
	}
	var id identity
	var err error
	if c.Credentials != nil {
		id, err = prepare(e.addr, *c.Credentials)
		if err != nil {
			return Report{}, err
		}
		// Do not admit the same client key on two profiles.
		if owner := keys[id.pins.ClientKey]; owner != "" && owner != e.target.ID {
			return Report{}, remote.ErrProtocol
		}
	}
	slot, err := e.reg.ApplyPrepared(c.Action, c.Version, id.pins, initialize)
	if err != nil {
		return Report{}, err
	}
	if slot == nil {
		return Report{Version: c.Version, State: "revoked"}, nil
	}
	keys[id.pins.ClientKey] = e.target.ID
	box, err := openInbox(slot)
	if err != nil {
		slot.Close()
		return Report{}, err
	}
	ln, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(e.addr))
	if err != nil {
		slot.Close()
		return Report{}, err
	}
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	e.cancel, e.done = cancel, done
	p := box.state.Data
	go func() {
		defer close(done)
		defer slot.Close()
		send := func(m message) {
			select {
			case events <- m:
			case <-worker.Done():
			}
		}
		serve(worker, ln, id, e.target.Scope, box, c.Version, e.target.AllowSetPool, func(r Report, w *offer) {
			send(message{e, done, r, w, false})
		})
		send(message{e, done, Report{Version: c.Version, State: "stopped"}, nil, true})
	}()
	return Report{Version: c.Version, State: "listening", Progress: &p}, nil
}

func (e *endpoint) submit(p Patch, out *json.Encoder) error {
	w := e.current
	left := time.Until(time.UnixMilli(p.DeadlineMS))
	valid := e.target.AllowSetPool && w != nil && p.Ticket == w.ticket && e.pending == "" && remote.ValidScope(p.ID) &&
		left > 0 && left <= remote.Idle && p.Edit.Expected <= remote.MaxRevision && p.Edit.Parallel > 0 && p.Edit.Parallel <= 64 && p.Edit.TimeoutMS > 0 && p.Edit.TimeoutMS <= 60000
	if !valid {
		id := p.ID
		if !remote.ValidScope(id) {
			id = ""
		}
		return out.Encode(FleetEvent{Target: e.target.ID, Outcome: &Outcome{ID: id, Code: "rejected"}})
	}
	e.pending = p.ID
	w.input <- p
	return nil
}

// Fleet receives no paths or role changes after startup. Each endpoint
// has a separate lock, TLS worker, private journal and single-use offers.
// Socket failures affect just that endpoint. EOF closes all workers.
func Fleet(parent context.Context, control io.ReadCloser, output io.Writer) error {
	defer control.Close()
	reader := bufio.NewReaderSize(control, 256<<10)
	targets, err := readLocal[[]Target](reader)
	if err != nil {
		return err
	}
	set, err := openTargets(targets)
	if err != nil {
		return err
	}
	defer func() {
		for _, e := range set {
			e.close()
		}
	}()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	commands := make(chan FleetCommand)
	go func() {
		defer close(commands)
		for {
			c, err := readLocal[FleetCommand](reader)
			if err != nil {
				return
			}
			select {
			case commands <- c:
			case <-ctx.Done():
				return
			}
		}
	}()
	events := make(chan message)
	keys := map[[32]byte]string{}
	out := json.NewEncoder(output)
	remaining := len(set)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case m := <-events:
			e := m.from
			if m.epoch != e.done {
				continue
			}
			if err = e.finish(out); err != nil {
				return err
			}
			if m.stopped {
				e.join()
			}
			e.current = m.window
			ev := FleetEvent{Target: e.target.ID, Report: &m.report}
			if m.window != nil {
				ev.Ticket = m.window.ticket
			}
			if err = out.Encode(ev); err != nil {
				return err
			}
		case c, ok := <-commands:
			if !ok {
				return remote.ErrProtocol
			}
			e := set[c.Target]
			if e == nil || (c.Patch == nil) == (c.Enrollment == nil) {
				if err = out.Encode(FleetEvent{Report: &Report{State: "failed"}}); err != nil {
					return err
				}
				continue
			}
			if c.Patch != nil {
				if err = e.submit(*c.Patch, out); err != nil {
					return err
				}
				continue
			}
			e.join()
			if err = e.finish(out); err != nil {
				return err
			}
			r, err := e.start(ctx, *c.Enrollment, keys, events)
			if err != nil {
				r = Report{Version: c.Enrollment.Version, State: "failed"}
			}
			if err = out.Encode(FleetEvent{Target: c.Target, Report: &r}); err != nil {
				return err
			}
			if r.State == "revoked" {
				remaining--
				if remaining == 0 {
					return nil
				}
			}
		}
	}
}
