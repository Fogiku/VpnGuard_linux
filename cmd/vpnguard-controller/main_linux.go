// Command vpnguard-controller is a standalone pilot with explicit enrollment.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"vpnguard/internal/controller"
)

func main() {
	if len(os.Args) == 6 && os.Args[1] == "--pilot-observe" {
		addr, e := netip.ParseAddrPort(os.Args[2])
		gw, g := netip.ParseAddr(os.Args[3])
		if e == nil && g == nil && controller.Observe(context.Background(), addr, gw, os.Args[4], os.Args[5], os.Stdin, observerOutput()) == nil {
			return
		}
	}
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
