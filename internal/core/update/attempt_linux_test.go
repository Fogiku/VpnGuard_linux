package update

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestAttemptInterruptedBeforePublication(t *testing.T) {
	d, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	i := Installer{AttemptDirectory: d.Name()}
	i.Backups.Receiver.Installation = "test"
	if err = i.publishAttempt(t.Context(), d, 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err = i.publishAttempt(ctx, d, 2); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err = i.checkAttempt(1); err != nil {
		t.Fatal(err)
	}
	if names, err := d.Readdirnames(-1); err != nil || len(names) != 1 || names[0] != attemptFile {
		t.Fatal(names, err)
	}
}
