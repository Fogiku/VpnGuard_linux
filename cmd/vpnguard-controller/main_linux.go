// Command vpnguard-controller is a separate loopback pilot.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"vpnguard/internal/controller"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--pilot-fleet" {
		if controller.Fleet(context.Background(), os.Stdin, os.Stdout) == nil {
			return
		}
	}
	if len(os.Args) == 5 && os.Args[1] == "--pilot" {
		addr, err := netip.ParseAddrPort(os.Args[2])
		if err == nil && controller.Manage(context.Background(), addr, os.Args[3], os.Args[4], os.Stdin, os.Stdout) == nil {
			return
		}
	}
	fmt.Fprintln(os.Stderr, "controller pilot stopped")
	os.Exit(1)
}
