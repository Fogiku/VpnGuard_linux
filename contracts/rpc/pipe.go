package rpc

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"

	"vpnguard/contracts/events"
)

// Invocation and Receipt are an experimental private pipe protocol for
// the local probe only. Echo the entire call, including its absolute
// deadline on the shared host clock, before accepting a reply.
type Invocation struct {
	Method           Method
	Request          Request
	DeadlineUnixNano int64
	Event            events.Policy `json:",omitzero"`
	Snapshot         Snapshot      `json:",omitzero"`
}

type Receipt struct {
	Call    Invocation
	Version string
	Ready   Ready
	Error   Code
	Ack     Ack `json:",omitzero"`
}

// Pipe frames are length-prefixed, compact Go JSON. Require the exact
// encoding on both ends to reject duplicate, omitted and unknown fields.
const maxFrame = 4096

func WriteFrame[T Invocation | Receipt](w io.Writer, value T) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) > maxFrame {
		return Validation
	}
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	frame = append(frame, data...)
	if n, err := w.Write(frame); err != nil || n != len(frame) {
		return Unavailable
	}
	return nil
}

func ReadFrame[T Invocation | Receipt](r io.Reader) (T, error) {
	var zero, value T
	var size uint32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return zero, Unavailable
	}
	if size == 0 || size > maxFrame {
		return zero, Validation
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return zero, Unavailable
	}
	if err := json.Unmarshal(data, &value); err != nil {
		return zero, Validation
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, data) {
		return zero, Validation
	}
	return value, nil
}

func (r Receipt) Validate(call Invocation, version string) error {
	if r.Call != call || r.Version != version {
		return Incompatible
	}
	if r.Error != "" {
		if publicError(r.Error) != r.Error || r.Ready.Generation != 0 || r.Ack != (Ack{}) {
			return Validation
		}
		return nil
	}
	if call.Method == PolicyEvent || call.Method == PolicySnapshot {
		if call.ValidatePayload() != nil || r.Ready.Generation != 0 || r.Ack.Position != call.Position() {
			return Validation
		}
		return nil
	}
	if r.Ack != (Ack{}) {
		return Validation
	}
	if call.Method == Stop {
		if r.Ready.Generation != 0 {
			return Validation
		}
	} else if r.Ready.Generation != call.Request.Generation {
		return Conflict
	}
	return nil
}
