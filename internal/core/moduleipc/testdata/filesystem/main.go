// A static signed test probe. Only serve IPC after the kernel actually
// prevents opening host files and creating a file, after the final exec.
package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"

	"vpnguard/sdk/v1"
)

// Only the disposable limits service builds the pressure variant.
var exercise string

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
	// The combined fixture attests limits in the child, where the parent
	// need not have ptrace access across user namespaces.
	for resource, limit := range map[int]uint64{
		syscall.RLIMIT_NOFILE: 32, syscall.RLIMIT_CORE: 0, syscall.RLIMIT_FSIZE: 0,
	} {
		var got syscall.Rlimit
		if syscall.Getrlimit(resource, &got) != nil || got.Cur != limit || got.Max != limit {
			os.Exit(46)
		}
	}
	if exercise == "pressure" {
		// A short CPU burst followed by one bounded allocation just over
		// memory.max. Touch each page, even when the runtime lazily maps it.
		until := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(until) {
		}
		buf := make([]byte, 72<<20)
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		runtime.KeepAlive(buf)
		os.Exit(45)
	}
	if err = v1.NewSession("probe").ServePipe(os.Stdin, os.Stdout, "1.0.9"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
