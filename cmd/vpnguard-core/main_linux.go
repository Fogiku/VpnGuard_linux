// Command vpnguard-core runs the isolated Linux test runtime. It has no
// gateway configuration, listeners, network executor or application modules.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"vpnguard/internal/core/kernel"
)

func main() {
	// A disconnected reader must surface as an encoder error (exit 1),
	// including when it closes stdout between ready and stopped.
	signal.Ignore(syscall.SIGPIPE)
	args := os.Args[1:]
	var execute func(context.Context) error
	if len(args) == 1 && (args[0] == "--run" || args[0] == "--check") {
		execute = func(ctx context.Context) error { return run(ctx, args[0] == "--check") }
	} else {
		execute = parsePilot(args)
		// The SQLite VFS creates WAL/SHM with 0666 subject to umask.
		// Only change process-wide policy here, before any pilot worker.
		if execute != nil {
			syscall.Umask(0077)
		}
	}
	if execute == nil {
		fmt.Fprintln(os.Stderr, "usage: vpnguard-core --check | --run"+pilotUsage)
		os.Exit(2)
	}
	if err := isolated(execute); err != nil {
		fmt.Fprintln(os.Stderr, "vpnguard-core:", err)
		os.Exit(1)
	}
}

func isolated(execute func(context.Context) error) error {
	// PR_SET_NO_NEW_PRIVS is per Linux thread. Set it before readiness on
	// every Go thread so that future threads inherit the restriction too.
	const prSetNoNewPrivs = 38
	if _, _, errno := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("set no_new_privs: %w", errno)
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	if err := checkPrivileges(string(status)); err != nil {
		return err
	}
	if err := checkSockets(); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return execute(ctx)
}

func run(parent context.Context, check bool) error {
	ctx, stop := context.WithCancel(parent)
	defer stop()
	enc := json.NewEncoder(os.Stdout)
	return kernel.Run(ctx, func(state kernel.State) error {
		if err := enc.Encode(struct {
			Schema string       `json:"schema"`
			Mode   string       `json:"mode"`
			State  kernel.State `json:"state"`
		}{"vpnguard.core-runtime.v1", "isolated", state}); err != nil {
			return err
		}
		if check && state == kernel.Ready {
			stop()
		}
		return nil
	})
}
