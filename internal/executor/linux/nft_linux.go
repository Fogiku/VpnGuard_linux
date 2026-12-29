package linux

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"vpnguard/internal/netapi"
)

type nft struct{ namespace string }

// OpenLab is restricted to the test topology inside an empty network
// namespace created by the harness. Caller owns the namespace exclusively
// until teardown. Never enter another namespace on any executor thread.
func OpenLab(p Program, a netapi.Authority, dir string) (*Executor, error) {
	if p.script == "" {
		return nil, netapi.ErrInvalid
	}
	ns, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		return nil, err
	}
	b := nft{ns}
	if err = b.isolated(); err != nil {
		return nil, err
	}
	e := &Executor{backend: b, program: p, authority: a}
	if p.hold {
		ns = "guarded/" + ns
	}
	if err = e.openJournal(dir, ns); err != nil {
		return nil, err
	}
	return e, nil
}

func (n nft) isolated() error {
	initial, err := os.Readlink("/proc/1/ns/net")
	if err != nil || n.namespace == "" || n.namespace == initial {
		return netapi.ErrDenied
	}
	current, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil || current != n.namespace {
		return netapi.ErrDenied
	}
	links, err := net.Interfaces()
	if err != nil {
		return err
	}
	var names []string
	for _, iface := range links {
		names = append(names, iface.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"lo", "vglan", "vgouta", "vgoutb", "vgwg"}) {
		return netapi.ErrDenied
	}
	return nil
}

func (n nft) run(ctx context.Context, tool, input string, args ...string) (string, error) {
	if err := n.isolated(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/"+tool, args...)
	cmd.Env = []string{"LC_ALL=C", "TZ=UTC0"}
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("lab %s: %w: %.300s", tool, err, out)
	}
	return string(out), nil
}

type tableState uint8

const (
	absent tableState = iota
	guarded
	active
)

// With -nn, nft may print a single state bit as a hexadecimal mask.
// Only normalize the exact state expression, never a mark or a mixed mask.
func nftFields(text string) []string {
	fields := strings.Fields(text)
	for i := 2; i < len(fields); i++ {
		if fields[i-2] == "ct" && fields[i-1] == "state" {
			switch fields[i] {
			case "0x8":
				fields[i] = "new"
			case "0x2":
				fields[i] = "established"
			}
		}
	}
	return fields
}

func (n nft) tableState(ctx context.Context, p Program) (tableState, error) {
	list, err := n.run(ctx, "nft", "", "list", "tables")
	if err != nil {
		return absent, err
	}
	if strings.TrimSpace(list) == "" {
		return absent, nil
	}
	if strings.TrimSpace(list) != "table inet "+table {
		return absent, netapi.ErrConflict
	}
	text, err := n.run(ctx, "nft", "", "-nn", "-y", "-s", "list", "table", "inet", table)
	if err != nil {
		return absent, err
	}
	_, guard := render(nil, netapi.Window{})
	got := nftFields(text)
	if slices.Equal(got, strings.Fields(guard)) {
		return guarded, nil
	}
	want := strings.Fields(p.expected)
	if slices.Equal(got, want) {
		return active, nil
	}
	for i := 0; i < min(len(got), len(want)); i++ {
		if got[i] != want[i] {
			return absent, fmt.Errorf("%w: nft token %d got %q expected %q", netapi.ErrConflict, i, got[i], want[i])
		}
	}
	return absent, netapi.ErrConflict
}

func (n nft) state(ctx context.Context, p Program, ops []routeOp) (tableState, int, error) {
	s, err := n.tableState(ctx, p)
	if err != nil {
		return absent, 0, err
	}
	lists := map[string]string{}
	for _, o := range ops {
		key := o.Family + o.Kind
		if _, ok := lists[key]; ok {
			continue
		}
		args := []string{"-" + o.Family, "-o", o.Kind, "show"}
		if o.Kind == "route" {
			args = append(args, "table", "all")
		}
		lists[key], err = n.run(ctx, "ip", "", args...)
		if err != nil {
			return absent, 0, err
		}
	}
	k, err := routePrefix(ops, lists)
	if err != nil {
		return absent, 0, err
	}
	if s == absent && k != 0 || s == active && k != len(ops) {
		return absent, 0, netapi.ErrConflict
	}
	return s, k, nil
}
func (n nft) observe(ctx context.Context, p Program) (bool, error) {
	s, k, err := n.state(ctx, p, operations(p.features))
	if err != nil {
		return false, err
	}
	if s == guarded && k == 0 && p.hold {
		return false, nil
	}
	if s == guarded {
		return false, netapi.ErrConflict
	}
	return s == active, err
}

// A temporary forward guard surrounds the non-atomic iproute2 steps in
// both directions. After interruption, resume only an exact prefix under
// that guard. Caller holds the exclusive lab lease and durable intent.
func (n nft) change(ctx context.Context, p Program, phase netapi.Phase) error {
	ops := operations(p.features)
	s, k, err := n.state(ctx, p, ops)
	if err != nil {
		return err
	}
	if phase != netapi.Apply && phase != netapi.Compensate {
		return netapi.ErrInvalid
	}
	forward := phase == netapi.Apply
	if !forward && s == absent && p.hold {
		return netapi.ErrConflict
	}
	if forward && s == active || !forward && s == absent {
		return nil
	}
	const remove = "delete table inet " + table + "\n"
	if s != guarded {
		guard, _ := render(nil, netapi.Window{})
		if s == active {
			guard = remove + guard
		}
		if _, err = n.run(ctx, "nft", guard, "-f", "-"); err != nil {
			return err
		}
	}
	for forward && k < len(ops) || !forward && k > 0 {
		verb := "add"
		if !forward {
			verb = "del"
			k--
		}
		o := ops[k]
		args := append([]string{"-" + o.Family, o.Kind, verb}, strings.Fields(o.Args)...)
		if _, err = n.run(ctx, "ip", "", args...); err != nil {
			return err
		}
		if forward {
			k++
		}
	}
	state, count, err := n.state(ctx, p, ops)
	if err != nil {
		return err
	}
	if state != guarded || count != k {
		return netapi.ErrConflict
	}
	// Removing this chain even briefly would expose the main route.
	if !forward && p.hold {
		return nil
	}
	batch := remove
	if forward {
		batch += p.script
	}
	_, err = n.run(ctx, "nft", batch, "-f", "-")
	return err
}

// A fresh lab may start empty, but an absent table is never evidence
// of a successfully compensated guarded operation.
func (n nft) verifyGuard(ctx context.Context, p Program) error {
	s, k, err := n.state(ctx, p, operations(p.features))
	if err != nil {
		return err
	}
	if s != guarded || k != 0 {
		return netapi.ErrConflict
	}
	return nil
}

// ObserveGuardedLab reads a complete projection from the disposable namespace
// independently of the executor, its journal and its IPC response. The lab
// host must hold the exclusive writer lease during this read. Neither a
// missing table nor a partially restored route group is a safe baseline.
func ObserveGuardedLab(ctx context.Context, p Program) (netapi.Phase, error) {
	if !p.hold || p.script == "" {
		return "", netapi.ErrInvalid
	}
	ns, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		return "", err
	}
	s, k, err := (nft{ns}).state(ctx, p, operations(p.features))
	if err != nil {
		return "", err
	}
	if s == active {
		return netapi.Apply, nil
	}
	if s == guarded && k == 0 {
		return netapi.Compensate, nil
	}
	return "", netapi.ErrConflict
}
