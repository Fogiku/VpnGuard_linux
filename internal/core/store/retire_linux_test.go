package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"vpnguard/contracts/events"
)

func TestRetireScopedModuleCursor(t *testing.T) {
	s := create(t, filepath.Join(t.TempDir(), "state.db"))
	home := emit(t, s, "home", 1)
	guest := emit(t, s, "other", 1)
	id := "slot_" + strings.Repeat("a", 48)
	other := "slot_" + strings.Repeat("b", 48)
	for _, e := range []Event{home, guest} {
		for _, consumer := range []string{id, other} {
			q := subscriber(consumer)
			q.Profile = e.Scope
			q.Allowed = func(_ context.Context, c, p string, _ bool) bool { return p == e.Scope && c == consumer }
			receiveEvent(t, s, q, events.Position{ProfileID: e.Scope}, e, true)
		}
	}
	for _, bad := range []string{"", "policy", "slot_", id + ":", "subscriber.policy:home:" + id} {
		if err := s.RetireModuleCursor(t.Context(), "home", bad); !errors.Is(err, ErrReadDenied) {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := s.RetireModuleCursor(t.Context(), "home", id); err != nil {
			t.Fatal(err)
		}
	}
	count(t, s, "SELECT count(*) FROM streams WHERE stream='subscriber.policy:home:"+id+"'", 0)
	count(t, s, "SELECT count(*) FROM streams WHERE stream LIKE 'subscriber.policy:%'", 3)
	count(t, s, "SELECT count(*) FROM outbox", 2)
	count(t, s, "SELECT count(*) FROM revisions WHERE revision>0", 2)
}
