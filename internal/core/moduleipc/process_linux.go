// Package moduleipc runs only the signed, local test probe. This pipe adapter
// is a handler for lifecycle or rpc.Client, which own caller authorization.
package moduleipc

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"sync"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
	"vpnguard/internal/core/moduleloader"
)

type Process struct {
	isolation Isolation
	exclusive bool
	observe   bool
	session   rpc.Request
	mu        sync.Mutex
	installed *moduleloader.Installed
	timeout   time.Duration
	version   string
	child     *child
	profile   string
	closed    bool
}

var _ rpc.Module = (*Process)(nil)

// New borrows the installation until Close. Each successful Start creates
// a fresh instance. A caller must Close even after failed lifecycle calls.
func New(installed *moduleloader.Installed, timeout time.Duration) (*Process, error) {
	if installed == nil || timeout <= 0 {
		return nil, rpc.Validation
	}
	spec := installed.Verified().Manifest()
	if spec.ModuleID != "probe" || spec.CompatibleV1() != nil {
		return nil, rpc.Incompatible
	}
	return &Process{installed: installed, timeout: timeout, version: spec.Version, observe: slices.Contains(spec.Permissions, manifest.PolicyObserve)}, nil
}

func (p *Process) Start(ctx context.Context, r rpc.Request) (rpc.Ready, error) {
	return p.call(ctx, rpc.Start, r)
}

func (p *Process) Health(ctx context.Context, r rpc.Request) (rpc.Ready, error) {
	return p.call(ctx, rpc.Health, r)
}

func (p *Process) Stop(ctx context.Context, r rpc.Request) error {
	_, err := p.call(ctx, rpc.Stop, r)
	return err
}

func (p *Process) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.discard()
	return nil
}

func (p *Process) discard() {
	if c := p.child; c != nil {
		c.abort()
		<-c.exited
		p.child = nil
		p.profile = ""
		p.session = rpc.Request{}
	}
}

func interrupted(ctx context.Context) error {
	switch ctx.Err() {
	case context.Canceled:
		return rpc.Canceled
	case context.DeadlineExceeded:
		return rpc.Timeout
	default:
		return nil
	}
}

func (p *Process) call(parent context.Context, method rpc.Method, r rpc.Request) (rpc.Ready, error) {
	if err := r.Validate(); err != nil {
		return rpc.Ready{}, err
	}
	if !p.mu.TryLock() {
		return rpc.Ready{}, rpc.Conflict
	}
	defer p.mu.Unlock()
	if r.ModuleID != "probe" || (p.profile != "" && p.profile != r.ProfileID) {
		return rpc.Ready{}, rpc.Denied
	}
	if p.closed {
		return rpc.Ready{}, rpc.Unavailable
	}
	ctx, cancel := context.WithTimeout(parent, p.timeout)
	defer cancel()
	if err := interrupted(ctx); err != nil {
		return rpc.Ready{}, err
	}
	if method == rpc.Start {
		if p.child != nil {
			return rpc.Ready{}, rpc.Conflict
		}
		// The lifetime of the process extends beyond the startup RPC.
		cmd, err := p.command()
		if err != nil {
			return rpc.Ready{}, rpc.Unavailable
		}
		p.child, err = launch(cmd)
		if err != nil {
			return rpc.Ready{}, rpc.Unavailable
		}
		p.profile = r.ProfileID
	}
	if p.child == nil {
		if method == rpc.Stop {
			return rpc.Ready{}, nil
		}
		return rpc.Ready{}, rpc.Unavailable
	}
	deadline, _ := ctx.Deadline()
	call := rpc.Invocation{Method: method, Request: r, DeadlineUnixNano: deadline.UnixNano()}
	if !p.stillIsolated() {
		p.discard()
		return rpc.Ready{}, rpc.Unavailable
	}
	reply, err := p.child.exchange(ctx, call, p.version)
	if err == nil && method != rpc.Stop && !p.stillIsolated() {
		p.discard()
		return rpc.Ready{}, rpc.Unavailable
	}
	if err == nil && method == rpc.Stop && reply.Error == "" && p.exclusive && !slotGroup(int(p.isolation.Cgroup.Fd()), 0) {
		// Acknowledging Stop requires a clean exit and an empty slot.
		err = rpc.Unavailable
	}
	if err != nil || (method == rpc.Stop && reply.Error == "") {
		p.discard()
	}
	if err != nil {
		return rpc.Ready{}, err
	}
	if reply.Error != "" {
		return rpc.Ready{}, reply.Error
	}
	if method == rpc.Start {
		p.session = r
	}
	return reply.Ready, nil
}

type child struct {
	cmd     *exec.Cmd
	in, out *os.File
	exited  chan struct{}
}

// Own both parent ends independently of cmd.Wait. A crashed child can be
// reaped immediately without losing its last buffered response.
func launch(cmd *exec.Cmd) (*child, error) {
	stdin, in, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer stdin.Close()
	out, stdout, err := os.Pipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	defer stdout.Close()
	cmd.Stdin, cmd.Stdout = stdin, stdout
	if err := cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	c := &child{cmd: cmd, in: in, out: out, exited: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(c.exited)
	}()
	return c, nil
}

func (c *child) abort() {
	_ = c.in.Close()
	_ = c.out.Close()
	_ = c.cmd.Process.Kill()
}

func (c *child) exchange(ctx context.Context, call rpc.Invocation, version string) (rpc.Receipt, error) {
	// Interrupt blocked writes, reads and the final wait. Disarm before
	// returning, so canceling a completed RPC cannot kill a healthy child.
	stop := context.AfterFunc(ctx, c.abort)
	reply, err := c.roundTrip(call, version)
	stop()
	if canceled := interrupted(ctx); canceled != nil {
		return rpc.Receipt{}, canceled
	}
	return reply, err
}

func (c *child) roundTrip(call rpc.Invocation, version string) (rpc.Receipt, error) {
	if err := rpc.WriteFrame(c.in, call); err != nil {
		return rpc.Receipt{}, err
	}
	reply, err := rpc.ReadFrame[rpc.Receipt](c.out)
	if err != nil {
		return rpc.Receipt{}, err
	}
	if err := reply.Validate(call, version); err != nil {
		return rpc.Receipt{}, err
	}
	if call.Method == rpc.Stop && reply.Error == "" {
		_ = c.in.Close()
		<-c.exited
		if !c.cmd.ProcessState.Success() {
			return rpc.Receipt{}, rpc.Unavailable
		}
	}
	return reply, nil
}
