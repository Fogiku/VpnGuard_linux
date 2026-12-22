package netapi

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"slices"
)

// Features are requirements of this exact plan. There is deliberately
// no authorization for an accelerated path before equivalence testing.
type Features uint16

const (
	Linux Features = 1 << iota
	IPv4
	IPv6
	NAT
	Conntrack
	Tunnel
	Queue
	DNS
	all = Linux | IPv4 | IPv6 | NAT | Conntrack | Tunnel | Queue | DNS
)

// ID is a logical resource in a trusted local catalog. Mark allocations
// additionally need value/mask intersection checks, even across IDs.
type Resource struct {
	Namespace, Kind, ID string
	Mark, Mask          uint32
}

// Window bounds execution in UTC Unix seconds [From, Until). The trusted
// stager caps it at the next DNS transition and local authorization expiry.
type Window struct{ From, Until int64 }

type Plan struct {
	window            Window
	phase             Phase
	epoch, generation uint64
	required          Features
	hash, resources   [32]byte
}

// Stage freezes the policy and the resource set for a single execution
// phase. The caller must pass the digest of the local immutable policy,
// never the hash supplied in a command. Compensation uses its own plan.
func Stage(phase Phase, epoch, generation uint64, policy [32]byte, window Window, required Features, resources []Resource) (Plan, error) {
	if phase != Apply && phase != Compensate || epoch == 0 || epoch > maxCounter || generation == 0 || generation > maxCounter ||
		window.From <= 0 || window.Until <= window.From || window.Until > int64(maxCounter) || policy == [32]byte{} || required&Linux == 0 || required&(IPv4|IPv6) == 0 || required & ^all != 0 || len(resources) == 0 || len(resources) > 1024 {
		return Plan{}, ErrInvalid
	}
	items := slices.Clone(resources)
	slices.SortFunc(items, func(a, b Resource) int {
		return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID))
	})
	for i, r := range items {
		if !id.MatchString(r.Namespace) || !id.MatchString(r.ID) {
			return Plan{}, ErrInvalid
		}
		if i > 0 {
			prev := items[i-1]
			if prev.Namespace == r.Namespace && prev.Kind == r.Kind && prev.ID == r.ID {
				return Plan{}, ErrConflict
			}
		}
		if r.Kind != "mark" && (r.Mask != 0 || r.Mark != 0) {
			return Plan{}, ErrInvalid
		}
		switch r.Kind {
		case "route", "rule", "nft", "interface":
		case "tunnel":
			if required&Tunnel == 0 {
				return Plan{}, ErrInvalid
			}
		case "queue":
			if required&Queue == 0 {
				return Plan{}, ErrInvalid
			}
		case "mark":
			if r.Mask == 0 || r.Mark & ^r.Mask != 0 {
				return Plan{}, ErrInvalid
			}
			for _, other := range items[:i] {
				if other.Kind == "mark" && other.Namespace == r.Namespace && (other.Mark^r.Mark)&other.Mask&r.Mask == 0 {
					return Plan{}, ErrConflict
				}
			}
		default:
			return Plan{}, ErrInvalid
		}
	}
	data, err := json.Marshal(items)
	if err != nil {
		return Plan{}, ErrInvalid
	}
	p := Plan{window: window, phase: phase, epoch: epoch, generation: generation, required: required, resources: sha256.Sum256(append([]byte("resources/v1\x00"), data...))}
	header, err := json.Marshal([]any{"network/v1", phase, epoch, generation, policy, window, required, p.resources})
	if err != nil {
		return Plan{}, ErrInvalid
	}
	p.hash = sha256.Sum256(header)
	return p, nil
}
