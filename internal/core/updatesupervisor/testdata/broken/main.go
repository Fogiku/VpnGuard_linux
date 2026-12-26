// Signed only with per-test keys. Fail after a successful launcher start.
package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

var failure string

func main() {
	if os.Args[1] == "--pilot-check-copy" && failure == "bad-copy" {
		fmt.Println("unverified")
		return
	}
	if os.Args[1] != "--pilot" {
		return
	}
	switch failure {
	case "timeout":
		_ = os.WriteFile("waiting", []byte("blocked"), 0600)
		time.Sleep(time.Minute)
	case "wrong":
		fmt.Println(`{"schema":"vpnguard.core-pilot.v1","state":"ready","revision":0,"generation":1}`)
	case "crash", "bad-copy":
		done := make(chan os.Signal, 1)
		signal.Notify(done, syscall.SIGTERM)
		fmt.Println(`{"schema":"vpnguard.core-pilot.v1","state":"ready","revision":1,"generation":2}`)
		<-done
		fmt.Println(`{"schema":"vpnguard.core-pilot.v1","state":"stopped","revision":1,"generation":2}`)
		if failure == "crash" {
			os.Exit(23)
		}
	}
}
