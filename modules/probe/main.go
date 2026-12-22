// Command probe exercises a single module session without a service,
// external transport, network privileges or application workers.
package main

import (
	"context"
	"fmt"
	"os"

	"vpnguard/contracts/rpc"
	"vpnguard/sdk/v1"
)

// Set independently for each build with -ldflags "-X main.version=...".
var version = "1.0.0"

func main() {
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "--private-pipe-v1" {
			os.Exit(2)
		}
		if err := v1.NewSession("probe").ServePipe(os.Stdin, os.Stdout, version); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	ctx := context.Background()
	r := rpc.Request{
		APIVersion: 1, ModuleID: "probe", ProfileID: "local", Generation: 23,
		OperationID: "start-1", CorrelationID: "check-1",
	}
	session := v1.NewSession(r.ModuleID)
	if _, err := session.Start(ctx, r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	r.OperationID = "health-1"
	ready, err := session.Health(ctx, r)
	if err != nil || ready.Generation != r.Generation {
		fmt.Fprintln(os.Stderr, "probe not ready")
		os.Exit(1)
	}
	r.OperationID = "stop-1"
	if err := session.Stop(ctx, r); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%s %s sdk=%d generation=%d stopped\n", r.ModuleID, version, v1.Version, ready.Generation)
}
