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
func OpenLab(p Program, a netapi.Authority) (*Executor, error) {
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
	return &Executor{backend: b, program: p, authority: a}, nil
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

func (n nft) run(ctx context.Context, input string, args ...string) (string, error) {
	if err := n.isolated(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("lab nft: %w: %.300s", err, out)
	}
	return string(out), nil
}

func (n nft) observe(ctx context.Context, p Program) (bool, error) {
	list, err := n.run(ctx, "", "list", "tables")
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(list) == "" {
		return false, nil
	}
	if strings.TrimSpace(list) != "table inet "+table {
		return false, netapi.ErrConflict
	}
	text, err := n.run(ctx, "", "-nn", "-y", "-s", "list", "table", "inet", table)
	if err != nil {
		return false, err
	}
	if !slices.Equal(strings.Fields(text), strings.Fields(p.expected)) {
		return false, netapi.ErrConflict
	}
	return true, nil
}

func (n nft) change(ctx context.Context, p Program, phase netapi.Phase) error {
	var batch string
	switch phase {
	case netapi.Apply:
		batch = p.script
	case netapi.Compensate:
		batch = "delete table inet " + table + "\n"
	default:
		return netapi.ErrInvalid
	}
	_, err := n.run(ctx, batch, "-f", "-")
	return err
}
