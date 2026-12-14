package command

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestSupervisorDrainsAndRejectsLateCommands(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux process group")
	}
	s := NewSupervisor()
	ctx, leave := s.Bind(t.Context())
	started := make(chan struct{})
	done := make(chan int, 1)
	go func() {
		defer leave()
		_, _, code := Run(ctx, 30*time.Second, "", "sh", []string{"-c", "echo ready; sleep 20 & wait"}, false, func(line string) {
			if line == "ready" {
				close(started)
			}
		})
		done <- code
	}()
	deadline, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	select {
	case <-started:
	case <-deadline.Done():
		t.Fatal("helper failed to start")
	}
	if err := s.Close(deadline); err != nil {
		t.Fatal(err)
	}
	if <-done == 0 {
		t.Fatal("helper unexpectedly completed")
	}
	late, release := s.Bind(t.Context())
	defer release()
	if late.Err() == nil {
		t.Fatal("post-shutdown process admitted")
	}
	if err := s.Close(deadline); err != nil {
		t.Fatal(err)
	}
}
