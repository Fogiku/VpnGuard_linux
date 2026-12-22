// A static signed test probe. Only serve IPC after the kernel actually
// prevents opening host files and creating a file, after the final exec.
package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"vpnguard/sdk/v1"
)

func main() {
	for _, path := range []string{"/etc/passwd", "/", "/proc/self/status"} {
		f, err := os.Open(path)
		if err == nil {
			f.Close()
			os.Exit(41)
		}
		if !errors.Is(err, syscall.EACCES) {
			os.Exit(42)
		}
	}
	f, err := os.CreateTemp("/tmp", "probe-landlock-")
	if err == nil {
		f.Close()
		os.Remove(f.Name())
		os.Exit(43)
	}
	if !errors.Is(err, syscall.EACCES) {
		os.Exit(44)
	}
	if err = v1.NewSession("probe").ServePipe(os.Stdin, os.Stdout, "1.0.9"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
