package integration

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpnguard/contracts/remote"
	"vpnguard/internal/core/authn"
	"vpnguard/internal/core/management"
	"vpnguard/internal/core/pilot"
)

// Record successful live polls without collecting the session ID or payload.
// Offline sampling only asks for a snapshot.
type observedPoll struct {
	*net.UnixConn
	live bool
}

func (p *observedPoll) Write(b []byte) (int, error) {
	n, err := p.UnixConn.Write(b)
	var r remote.Reply
	if n == len(b) && err == nil && json.Unmarshal(b, &r) == nil && r.Code == "capabilities" && r.Ready && r.Capabilities != nil {
		p.live = true
	}
	return n, err
}

// Only the test harness opens a local socket. Two authenticated Gateway
// sessions must poll a disposable profile across a local revision change.
// The operator checks controller output independently on the second host.
func TestObserverLocalBench(t *testing.T) {
	if os.Getenv("VPNGUARD_OBSERVER_BENCH") != "1" {
		t.Skip("requires external gateway and controller")
	}
	opts, p := lab(t)
	o, stop, done := startPilot(t, opts, p)
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	account := authn.Account{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Kind: authn.Service, Name: "gateway", Profiles: map[string]authn.Role{opts.Scope: {Rights: pilot.ViewProfile}}}
	a, err := authn.New([]authn.Account{account})
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(updateDir(t), "observe.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	until, _ := ctx.Deadline()
	if err = ln.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	t.Logf("SOCKET=%s PROFILE=%s", socket, opts.Scope)
	for polls := 0; polls < 2; {
		c, e := ln.AcceptUnix()
		if e != nil {
			t.Fatal(e)
		}
		s, e := a.Bind(c, time.Minute)
		if e != nil {
			c.Close()
			t.Fatal(e)
		}
		f := sessionFleet(t, s.Access, o)
		stream := &observedPoll{UnixConn: c}
		_ = management.Serve(ctx, stream, f, opts.Scope)
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		if !stream.live {
			continue
		}
		polls++
		if polls == 1 {
			if result := <-submit(t, o, fleetEdit(t, o, 0)); result.Err != nil {
				t.Fatal(result.Err)
			}
			t.Log("first live session closed, local revision advanced to 1")
		}
	}
}
