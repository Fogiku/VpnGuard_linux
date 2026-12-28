// Command vpnguard-gateway is an outbound pilot, never a listener.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"

	"vpnguard/internal/gateway"
)

func run() bool {
	if len(os.Args) == 7 && os.Args[1] == "--pilot-observe" {
		addr, e := netip.ParseAddrPort(os.Args[3])
		gw, g := netip.ParseAddr(os.Args[4])
		return e == nil && g == nil && gateway.Observe(context.Background(), addr, gw, os.Args[2], os.Args[5], os.Args[6], os.Stdin, os.Stdout) == nil
	}
	managed := len(os.Args) == 6 && os.Args[1] == "--pilot-managed"
	withSpool := len(os.Args) == 6 && os.Args[1] == "--pilot-spool"
	if !managed && !withSpool && (len(os.Args) != 5 || os.Args[1] != "--pilot") {
		return false
	}
	addr, err := netip.ParseAddrPort(os.Args[3])
	if err != nil {
		return false
	}
	if managed {
		return gateway.Manage(context.Background(), addr, os.Args[2], os.Args[4], os.Args[5], os.Stdin, os.Stdout) == nil
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	var creds gateway.Credentials
	if err != nil || len(data) > limit || json.Unmarshal(data, &creds) != nil {
		return false
	}
	clear(data)
	if withSpool {
		return gateway.Supervise(context.Background(), addr, os.Args[2], os.Args[4], os.Args[5], creds) == nil
	}
	return gateway.Run(context.Background(), addr, os.Args[2], os.Args[4], creds) == nil
}
func main() {
	if !run() {
		fmt.Fprintln(os.Stderr, "gateway pilot session ended")
		os.Exit(1)
	}
}
