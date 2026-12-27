package remote

// TelemetryALPN opts a controller into a second exchange after each successful
// snapshot. Neither these frames nor ACKs cross the local management socket.
const TelemetryALPN = "vpnguard-control/2"

// Sample is the complete allowlist for persistent data. No command, token,
// actor, address, payload or user-supplied text can enter this structure.
type Sample struct {
	Number               uint64
	AtMS                 int64
	Revision, Generation uint64
	Ready, Transition    bool
}

// Delivery describes a historical observation, not the current snapshot.
// Loss counters are cumulative over the lifetime of Stream. Zero Sample
// means no data and requires no acknowledgement.
type Delivery struct {
	Session, Stream                                   string
	Sequence, Watermark, LostSamples, LostTransitions uint64
	Stale                                             bool
	Sample                                            Sample
}

type Ack struct {
	Session, Stream  string
	Sequence, Number uint64
}

func (d Delivery) Receipt() Ack {
	return Ack{d.Session, d.Stream, d.Sequence, d.Sample.Number}
}
