// A signed lab fixture which crashes during the first periodic health
// request. Start and its initial readiness probe must both succeed.
package main

import (
	"os"
	"vpnguard/contracts/rpc"
)

func main() {
	health := false
	for {
		call, err := rpc.ReadFrame[rpc.Invocation](os.Stdin)
		if err != nil {
			os.Exit(1)
		}
		reply := rpc.Receipt{Call: call, Version: "1.0.0"}
		if call.Method == rpc.Health {
			if health {
				os.Exit(23)
			}
			health = true
		}
		if call.Method != rpc.Stop {
			reply.Ready.Generation = call.Request.Generation
		}
		if err := rpc.WriteFrame(os.Stdout, reply); err != nil {
			os.Exit(2)
		}
		if call.Method == rpc.Stop {
			return
		}
	}
}
