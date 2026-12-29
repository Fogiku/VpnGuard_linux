package integration

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"vpnguard/internal/core/netrecovery"
	op "vpnguard/internal/core/operation"
	"vpnguard/internal/core/recovery"
	"vpnguard/internal/core/store"
	"vpnguard/internal/executor/broker"
	"vpnguard/internal/netapi"
)

// The simulated host survives the Core restart. Writes model the ordered
// route, rule, nft group. Each mutation changes one observable resource.
// Only Core uses SQLite. All executor commands travel over real Unix IPC.
type stagedNetwork struct {
	mu               sync.Mutex
	group            netrecovery.Group
	apply, undo      bool
	position, failAt int
	writes           string
	lost, stale      bool
}

func networkReceipt(q netapi.Command) netapi.Receipt {
	return netapi.Receipt{Kind: "broker.receipt", Version: 1, OperationID: q.OperationID, CorrelationID: q.CorrelationID, Epoch: q.Epoch, Phase: q.Phase, PlanDigest: q.PlanDigest, Status: "executed"}
}

func (n *stagedNetwork) Inspect(ctx context.Context, id string, phase netapi.Phase) (netapi.Receipt, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.lost || id != n.group.Apply.OperationID {
		return netapi.Receipt{}, netapi.ErrDenied
	}
	q, started, complete := n.group.Apply, n.apply, n.position == 3 || n.undo
	if phase == netapi.Compensate {
		q, started, complete = n.group.Undo, n.undo, n.position == 0
	}
	if !started {
		return netapi.Receipt{}, netapi.ErrNoAttempt
	}
	r := networkReceipt(q)
	if !complete {
		r.Status, r.Error = "unknown", "conflict"
		return r, netapi.ErrConflict
	}
	return r, nil
}

func (n *stagedNetwork) Execute(ctx context.Context, q netapi.Command) (netapi.Receipt, error) {
	return n.change(q, false)
}

func (n *stagedNetwork) Recover(ctx context.Context, q netapi.Command) (netapi.Receipt, error) {
	return n.change(q, true)
}

func (n *stagedNetwork) change(q netapi.Command, resume bool) (netapi.Receipt, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.lost {
		return netapi.Receipt{}, netapi.ErrDenied
	}
	forward := q == n.group.Apply
	if forward {
		if resume != n.apply || n.undo {
			return netapi.Receipt{}, netapi.ErrConflict
		}
		n.apply = true
	} else {
		if q != n.group.Undo || resume != n.undo || !n.apply {
			return netapi.Receipt{}, netapi.ErrConflict
		}
		n.undo = true
	}
	for forward && n.position < 3 || !forward && n.position > 0 {
		if forward {
			n.writes += string("abc"[n.position])
			n.position++
		} else {
			n.position--
			n.writes += string("ABC"[n.position])
		}
		if len(n.writes) == n.failAt {
			return netapi.Receipt{}, netapi.ErrTransport
		}
	}
	return networkReceipt(q), nil
}

func (n *stagedNetwork) read(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	gen := int64(2)
	if n.stale {
		gen--
	}
	return op.Evidence{ID: p.ID, Epoch: 7, Generation: gen, Verified: true, Fenced: !n.lost, Recorded: now, Expires: now.Add(time.Minute),
		Digest: op.Digest([]byte("abcd"[:n.position+1]))}, nil
}

func networkClient(t *testing.T, n *stagedNetwork) netapi.Client {
	t.Helper()
	path := filepath.Join(updateDir(t), "n")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	peer := netapi.Peer{UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), PID: int32(os.Getpid())}
	ctx, cancel := context.WithCancel(t.Context())
	joined := make(chan error, 1)
	go func() { joined <- broker.Serve(ctx, ln, peer, n) }()
	t.Cleanup(func() {
		cancel()
		if err := <-joined; !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	})
	return netapi.Client{Socket: path, Server: peer, Apply: n.group.Apply, Compensate: n.group.Undo}
}

func networkAdmission(t *testing.T, db *store.Store, scope string) (op.Record, netrecovery.Group) {
	t.Helper()
	ctx := t.Context()
	p := op.Plan{Epoch: 7, Generation: 2, Resources: []string{scope + "-route", scope + "-rule", scope + "-nft"}, Previous: []byte("a"), Target: []byte("abcd")}
	if err := db.InitScope(ctx, scope, p.Previous); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	q := op.Request{Key: op.Key{Actor: "admin", Scope: scope, Token: "intent"}, Deadline: now.Add(time.Minute)}
	stage := func(phase netapi.Phase) netapi.Plan {
		plan, err := netapi.Stage(phase, 7, 2, [32]byte{1}, netapi.Window{From: now.Unix() - 10, Until: now.Unix() + 180}, netapi.Linux|netapi.IPv4, []netapi.Resource{{Namespace: scope, Kind: "route", ID: "route"}, {Namespace: scope, Kind: "rule", ID: "rule"}, {Namespace: scope, Kind: "nft", ID: "table"}})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	a, u := stage(netapi.Apply), stage(netapi.Compensate)
	admit := func() (op.Record, bool, error) {
		return netrecovery.Admit(ctx, db, q, p, a, u, "link-1", now.Add(2*time.Minute))
	}
	r, created, err := admit()
	if err != nil || !created {
		t.Fatal(err)
	}
	if again, made, e := admit(); e != nil || made || again.ID != r.ID {
		t.Fatal("non-idempotent admission", e)
	}
	g, err := netrecovery.Commands(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Plan.Resources[0] = "different"
	if _, err := netrecovery.Commands(r); err == nil {
		t.Fatal("reservation substitution accepted")
	}
	r, err = db.Get(ctx, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	return r, g
}

func TestNetworkJournalContinuity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fail   int
		cancel bool
		want   op.Phase
		writes string
	}{
		{"accepted", 0, false, op.Compensated, ""},
		{"claimed", 0, false, op.Compensated, ""},
		{"partial", 1, false, op.Committed, "abc"},
		{"reply-lost", 3, false, op.Committed, "abc"},
		{"verify-lost", 0, false, op.Committed, "abc"},
		{"inverse-interrupted", 3, true, op.Compensated, "abcCBA"},
		{"inverse-reply-lost", 3, true, op.Compensated, "abcCBA"},
		{"normal", 0, false, op.Committed, "abc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			file := filepath.Join(t.TempDir(), "journal.db")
			db, err := store.Create(ctx, file)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if db != nil {
					db.Close()
				}
			}()
			r, g := networkAdmission(t, db, "home")
			n := &stagedNetwork{group: g, failAt: tc.fail}
			coordinator := netrecovery.Coordinator{Journal: db, Broker: networkClient(t, n), Verify: n.read}
			switch tc.name {
			case "accepted":
			case "claimed":
				if _, err = db.Advance(ctx, r.ID, op.Claim, op.Evidence{}); err != nil {
					t.Fatal(err)
				}
			default:
				if tc.name == "verify-lost" {
					calls := 0
					coordinator.Verify = func(ctx context.Context, p recovery.Probe) (op.Evidence, error) {
						calls++
						if calls == 2 {
							return op.Evidence{}, context.DeadlineExceeded
						}
						return n.read(ctx, p)
					}
				}
				result, e := coordinator.Dispatch(ctx, r.ID)
				if tc.name == "normal" {
					if e != nil || result.Phase != op.Committed {
						t.Fatal(result.Phase, e)
					}
				} else if e == nil || result.Terminal() {
					t.Fatal("false commit", result.Phase, e)
				}
			}
			restart := func() {
				t.Helper()
				if err = db.Close(); err != nil {
					t.Fatal(err)
				}
				db, err = store.Open(ctx, file)
				if err != nil {
					t.Fatal(err)
				}
				checkpoint, e := db.Get(ctx, r.ID)
				if e != nil {
					t.Fatal(e)
				}
				recovered, e := netrecovery.Commands(checkpoint)
				if e != nil || recovered != g {
					t.Fatal("stale group", e)
				}
				coordinator.Journal = db
				coordinator.Verify = n.read
			}
			restart()
			if tc.cancel {
				n.mu.Lock()
				n.failAt = 4
				if tc.name == "inverse-reply-lost" {
					n.failAt = 6
				}
				n.mu.Unlock()
				interrupted, e := coordinator.Resume(ctx, r.ID, true)
				if e == nil || interrupted.Terminal() || !interrupted.Cancelled {
					t.Fatal("missing durable cancellation", e)
				}
				restart()
			}
			done, e := coordinator.Resume(ctx, r.ID, false)
			if e != nil || done.Phase != tc.want {
				t.Fatal(done.Phase, e)
			}
			if again, e := coordinator.Resume(ctx, r.ID, true); e != nil || again.Phase != done.Phase {
				t.Fatal("replay", e)
			}
			n.mu.Lock()
			defer n.mu.Unlock()
			if n.writes != tc.writes {
				t.Fatal("wrong effect sequence", n.writes)
			}
			batch, e := db.PolicyBatch(ctx, "home", 1)
			if e != nil || done.Phase == op.Committed && (len(batch.Events) != 1 || batch.Events[0].ID != r.ID) || done.Phase == op.Compensated && len(batch.Events) != 0 {
				t.Fatal("outbox", batch, e)
			}
		})
	}
}

func TestNetworkJournalFence(t *testing.T) {
	ctx := t.Context()
	db, err := store.Create(ctx, filepath.Join(t.TempDir(), "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, g := networkAdmission(t, db, "home")
	n := &stagedNetwork{group: g, failAt: 1}
	client := networkClient(t, n)
	c := netrecovery.Coordinator{Journal: db, Broker: client, Verify: n.read}
	if _, err := c.Dispatch(ctx, r.ID); err == nil {
		t.Fatal("expected interruption")
	}
	n.mu.Lock()
	n.stale = true
	n.mu.Unlock()
	if _, err := c.Resume(ctx, r.ID, false); !errors.Is(err, op.ErrConflict) {
		t.Fatal("stale witness", err)
	}
	n.mu.Lock()
	n.lost, n.stale = true, false
	n.mu.Unlock()
	if _, err := c.Resume(ctx, r.ID, false); !errors.Is(err, netapi.ErrDenied) {
		t.Fatal("lost authority", err)
	}
	other, b := networkAdmission(t, db, "office")
	host := &stagedNetwork{group: b}
	cc := netrecovery.Coordinator{Journal: db, Broker: networkClient(t, host), Verify: host.read}
	if done, e := cc.Dispatch(ctx, other.ID); e != nil || done.Phase != op.Committed {
		t.Fatal("other scope blocked", e)
	}
	n.mu.Lock()
	n.lost = false
	n.mu.Unlock()
	if _, err := c.Resume(ctx, r.ID, true); !errors.Is(err, recovery.ErrPending) {
		t.Fatal("invalid cancellation", err)
	}
	if ids, e := db.Pending(ctx, ""); e != nil || len(ids) != 1 || ids[0] != r.ID {
		t.Fatal(ids, e)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.writes != "a" {
		t.Fatal("unexpected effect", n.writes)
	}
}
