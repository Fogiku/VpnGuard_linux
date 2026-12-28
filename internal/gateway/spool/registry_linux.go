package spool

import "vpnguard/internal/linkstate"

type Pins = linkstate.Pins
type Registry struct{ registry *linkstate.Registry }

func OpenRegistry(dir string, endpoint [32]byte) (*Registry, error) {
	reg, err := linkstate.OpenRegistry(dir, endpoint)
	if err != nil {
		return nil, err
	}
	return &Registry{reg}, nil
}
func (r *Registry) Close() { r.registry.Close() }
func (r *Registry) Apply(action string, version uint64, p Pins) (*Queue, error) {
	slot, err := r.registry.Apply(action, version, p)
	if err != nil || slot == nil {
		return nil, err
	}
	return fromSlot(slot)
}
