// Package remote defines the experimental one-profile control link.
// Frames use canonical Go JSON with one trailing LF, never opaque payloads.
package remote

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const (
	ALPN     = "vpnguard-control/1"
	MaxFrame = 1024
	Idle     = 30 * time.Second
)

var ErrProtocol = errors.New("invalid remote exchange")

type Hello struct {
	Version        uint8
	Session, Scope string
}
type Edit struct {
	Expected  uint64
	Parallel  uint16
	TimeoutMS uint32
}
type Request struct {
	Session           string
	Sequence          uint64
	ID, Scope, Method string
	DeadlineMS        int64
	Change            *Edit
	After             uint64 `json:",omitempty"`
}
type Reply struct {
	Sequence             uint64
	ID, Code             string
	Ready, Replay        bool
	Revision, Generation uint64
	Capabilities         *Capabilities `json:",omitempty"`
	History              *Page         `json:",omitempty"`
}

func name(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// ValidScope checks the profile identifier before starting a supervisor.
func ValidScope(scope string) bool { return name(scope) }

func (h Hello) Valid(scope string) bool {
	return h.Version == 1 && len(h.Session) == 26 && name(h.Session) && name(scope) && h.Scope == scope
}
func (q Request) Valid(h Hello, next uint64, now time.Time) bool {
	left := time.UnixMilli(q.DeadlineMS).Sub(now)
	if next == 0 || q.Sequence != next || q.Session != h.Session || q.Scope != h.Scope || !name(q.ID) || left <= 0 || left > Idle {
		return false
	}
	if q.Method == "history" {
		return next > 1 && q.Change == nil && q.After <= MaxRevision
	}
	if q.After != 0 {
		return false
	}
	return (q.Method == "snapshot" || next > 1 && q.Method == "capabilities") && q.Change == nil ||
		next > 1 && (q.Method == "set_pool" && q.Change != nil || q.Method == "close" && q.Change == nil)
}
func (r Reply) Valid(q Request) bool {
	if r.ID != q.ID || r.Sequence != q.Sequence {
		return false
	}
	if (r.Code == "capabilities") != (r.Capabilities != nil) || (r.Code == "history") != (r.History != nil) {
		return false
	}
	switch r.Code {
	case "capabilities":
		return q.Method == "capabilities" && !r.Replay && r.Capabilities.valid()
	case "history":
		return q.Method == "history" && !r.Replay && r.History.valid(q.After)
	case "denied", "unavailable", "conflict":
		return q.Method == "history" && !r.Replay
	case "closed":
		return q.Method == "close" && !r.Replay
	case "snapshot":
		return q.Method == "snapshot" && !r.Replay
	case "committed", "rejected", "unknown":
		return q.Method == "set_pool"
	}
	return false
}

type frame interface {
	Hello | Request | Reply | Delivery | Ack
}

func Read[T frame](r *bufio.Reader) (T, error) {
	var v T
	line, err := r.ReadSlice('\n')
	if err != nil || len(line) > MaxFrame || json.Unmarshal(line, &v) != nil {
		return v, ErrProtocol
	}
	b, err := json.Marshal(v)
	if err != nil || !bytes.Equal(b, line[:len(line)-1]) {
		return v, ErrProtocol
	}
	return v, nil
}
func Write[T frame](w io.Writer, v T) error {
	b, err := json.Marshal(v)
	if err != nil || len(b) >= MaxFrame {
		return ErrProtocol
	}
	n, err := w.Write(append(b, '\n'))
	if err == nil && n != len(b)+1 {
		return io.ErrShortWrite
	}
	return err
}
