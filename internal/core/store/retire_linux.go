package store

import (
	"context"
	"regexp"

	"vpnguard/contracts/events"
)

// RetireModuleCursor is idempotent and only addresses an installation's
// private mailbox. The owner fences deliveries before invoking this method.
// Never alter the outbox, other subscriptions, or the policy commit log.
func (s *Store) RetireModuleCursor(ctx context.Context, scope, consumer string) error {
	if !events.ValidID(scope) || !moduleCursor.MatchString(consumer) {
		return ErrReadDenied
	}
	q := Subscription{Profile: scope, Consumer: consumer}
	_, err := s.db.ExecContext(ctx, "DELETE FROM streams WHERE stream=?", q.key())
	return err
}

var moduleCursor = regexp.MustCompile(`^slot_[a-f0-9]{48}$`)
