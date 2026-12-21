package routing

// Connection is an observation in the original direction. ID must identify
// this connection instance (not just the tuple, which can be reused).
type Connection struct {
	ID      string
	SrcPort uint16
	Flow    Flow
}

// Pin is a value owned by the connection tracker. It grants no authority
// to modify an actual connection. Expiry is absolute, never sliding.
type Pin struct {
	original         Connection
	fence            Fence
	digest           [32]byte
	decision         Decision
	checked, expires int64
}

type Change string

const (
	Keep      Change = "keep"
	Reconnect Change = "reconnect"
	Stop      Change = "stop"
)

// Tracking an exit requires independent evidence from the connection
// tracker. A policy preview alone cannot establish that the exit was used.
func (s Profiles) Track(current Fence, c Connection, actual Action, exit string, up map[string]bool, now, expires int64) (Pin, error) {
	if !id(c.ID) || c.SrcPort == 0 || now <= 0 || expires <= now || expires > maxCounter {
		return Pin{}, ErrInvalid
	}
	d, err := s.PreviewAt(current, c.Flow, up, now)
	if err != nil {
		return Pin{}, err
	}
	if d.Action == Block || d.Action != actual || d.Exit != exit {
		return Pin{}, ErrConflict
	}
	return Pin{c, current, s.plans[current.Scope].Digest(), d, now, expires}, nil
}

// Review compares an existing pin to a fresh policy. Only Keep issues a
// refreshed pin. Reconnect requires a new observed instance and Track.
// An error or Stop must never authorize continued forwarding.
func (s Profiles) Review(pin Pin, current Fence, c Connection, up map[string]bool, now int64) (Change, Decision, Pin, error) {
	deny := Decision{Action: Block}
	if now < pin.checked || now >= pin.expires || now <= 0 ||
		current.Scope != pin.fence.Scope || current.Epoch != pin.fence.Epoch ||
		current.Generation < pin.fence.Generation || current.Base < pin.fence.Base {
		return Stop, deny, Pin{}, ErrStale
	}
	// A trusted observation may refine the class of this same flow.
	expected := pin.original
	expected.Flow.Class = c.Flow.Class
	if c != expected {
		return Stop, deny, Pin{}, ErrConflict
	}
	d, err := s.PreviewAt(current, c.Flow, up, now)
	if err != nil {
		return Stop, deny, Pin{}, err
	}
	digest := s.plans[current.Scope].Digest()
	if current.Generation == pin.fence.Generation && digest != pin.digest {
		return Stop, deny, Pin{}, ErrStale
	}
	if d.Action == Block {
		return Stop, d, Pin{}, nil
	}
	if d.Action != pin.decision.Action || d.Exit != pin.decision.Exit {
		return Reconnect, d, Pin{}, nil
	}
	return Keep, d, Pin{c, current, digest, d, now, pin.expires}, nil
}
