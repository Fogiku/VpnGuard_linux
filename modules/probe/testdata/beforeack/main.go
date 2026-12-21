// Test-only probe. The regular SDK updates its in-memory projection and
// constructs a valid receipt. Crash before that receipt reaches the host.
package main

import (
	"bytes"
	"os"

	"vpnguard/contracts/rpc"
	"vpnguard/sdk/v1"
)

type replies struct{ armed bool }

func (w *replies) Write(frame []byte) (int, error) {
	reply, err := rpc.ReadFrame[rpc.Receipt](bytes.NewReader(frame))
	if err != nil {
		return 0, err
	}
	if reply.Call.Method == rpc.Start {
		w.armed = reply.Call.Request.OperationID == "crash-before-ack"
	}
	if w.armed && reply.Call.Method == rpc.PolicyEvent && reply.Error == "" &&
		reply.Ack.Applied && reply.Ack.Position == reply.Call.Position() {
		os.Exit(73)
	}
	return os.Stdout.Write(frame)
}

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--private-pipe-v1" {
		os.Exit(2)
	}
	if err := v1.NewSession("probe").ServePipe(os.Stdin, &replies{}, "1.0.0"); err != nil {
		os.Exit(1)
	}
}
