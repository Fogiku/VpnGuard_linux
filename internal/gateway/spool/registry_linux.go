package spool

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strconv"

	"golang.org/x/sys/unix"
)

// A pilot installation is pinned to one local endpoint and one profile.
// Keep all retired identities, never evict a revocation to make room.
const maximumIdentities = 24

type Pins struct {
	Client, Controller, ClientKey, ControllerKey [32]byte
}
type record struct {
	Endpoint [32]byte
	History  []Pins
	Revoked  bool
}
type sealed struct {
	Record record
	Digest [32]byte
}

type Registry struct {
	fd    int
	state record
}

func (r record) encode() []byte {
	data, _ := json.Marshal(r)
	b, _ := json.Marshal(sealed{r, sha256.Sum256(data)})
	return b
}
func (p Pins) valid() bool {
	var empty [32]byte
	return p.Client != empty && p.Controller != empty && p.ClientKey != empty && p.ControllerKey != empty && p.ClientKey != p.ControllerKey
}
func (r record) accepts(p Pins) bool {
	if !p.valid() || len(r.History) >= maximumIdentities {
		return false
	}
	for _, old := range r.History {
		// A still-active controller can stay pinned during a client rotation.
		// Once retired, neither role can be resurrected with a retired key.
		if p.ClientKey == old.ClientKey || p.ClientKey == old.ControllerKey || p.ControllerKey == old.ClientKey {
			return false
		}
		if p.ControllerKey == old.ControllerKey && p.Controller != r.History[len(r.History)-1].Controller {
			return false
		}
	}
	return true
}

func OpenRegistry(dir string, endpoint [32]byte) (*Registry, error) {
	fd, err := directory(dir)
	if err != nil {
		return nil, err
	}
	r := &Registry{fd: fd, state: record{Endpoint: endpoint}}
	data, err := readPrivate(fd, "enrollment.v1")
	if err == unix.ENOENT {
		return r, nil
	}
	var v sealed
	if err != nil || json.Unmarshal(data, &v) != nil || !bytes.Equal(data, v.Record.encode()) || v.Record.Endpoint != endpoint || len(v.Record.History) == 0 {
		r.Close()
		return nil, ErrSpool
	}
	for _, p := range v.Record.History {
		if !r.state.accepts(p) {
			r.Close()
			return nil, ErrSpool
		}
		r.state.History = append(r.state.History, p)
	}
	r.state.Revoked = v.Record.Revoked
	return r, nil
}
func (r *Registry) Close() {
	if r.fd >= 0 {
		unix.Close(r.fd)
		r.fd = -1
	}
}

// Apply must run after joining the previous worker. An acknowledged revoke
// permanently seals this installation. A restart can only resume the exact
// last registration or perform an explicitly authorized transition.
func (r *Registry) Apply(action string, version uint64, p Pins) (*Queue, error) {
	next := r.state
	n := uint64(len(next.History))
	if r.fd < 0 || next.Revoked {
		return nil, ErrSpool
	}
	switch action {
	case "resume":
		if n == 0 || version != n || p != next.History[n-1] {
			return nil, ErrSpool
		}
	case "register", "rotate":
		if (n == 0) != (action == "register") || version != n+1 || !next.accepts(p) {
			return nil, ErrSpool
		}
		next.History = append(next.History, p)
	case "revoke":
		if n == 0 || version != n+1 || p != (Pins{}) {
			return nil, ErrSpool
		}
		next.Revoked = true
	default:
		return nil, ErrSpool
	}
	if action != "resume" {
		if err := replacePrivate(r.fd, "enrollment.v1", "enrollment.pending", next.encode()); err != nil {
			r.Close()
			return nil, err
		}
		r.state = next
	}
	if next.Revoked {
		return nil, nil
	}
	fd, err := unix.FcntlInt(uintptr(r.fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, ErrSpool
	}
	q := &Queue{fd: fd, suffix: "." + strconv.FormatUint(version, 10)}
	if err = q.load(sha256.Sum256(next.encode())); err != nil {
		q.Close()
		return nil, err
	}
	return q, nil
}
