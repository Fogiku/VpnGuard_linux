package pilot

import (
	"context"
	"errors"
	"testing"
	"time"

	op "vpnguard/internal/core/operation"
)

func TestAuthorizedFleetRejectsInvalidSession(t *testing.T) {
	o := &Owner{opts: Options{Scope: "p", Directory: "fleet"}, ready: make(chan struct{})}
	g := Access{Scope: "p", Actor: "operator", Revision: 1, Rights: ViewProfile, Expires: time.Now().Add(time.Minute)}
	var grant Access
	source := func(string) (Access, bool) { return grant, true }
	if _, err := NewAuthorizedFleet(nil, o); !errors.Is(err, op.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := NewAuthorizedFleet(source, nil); !errors.Is(err, op.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := NewAuthorizedFleet(source, o, o); !errors.Is(err, op.ErrConflict) {
		t.Fatal(err)
	}
	f, err := NewAuthorizedFleet(source, o)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"empty", "whitespace", "scope", "revision", "expired", "rights", "unknown"} {
		grant = g
		switch kind {
		case "empty":
			grant.Actor = ""
		case "whitespace":
			grant.Actor = " admin"
		case "scope":
			grant.Scope = "other"
		case "revision":
			grant.Revision = 0
		case "expired":
			grant.Expires = time.Now()
		case "rights":
			grant.Rights = ReadHistory
		case "unknown":
			grant.Rights = 255
		}
		if _, err := f.Status(t.Context(), "p"); !errors.Is(err, ErrDenied) {
			t.Fatal(kind, err)
		}
	}
	grant = g
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	if _, err := f.Status(cancelled, "p"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := f.Status(t.Context(), "p"); err != nil {
		t.Fatal(err)
	}
}
