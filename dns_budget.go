package main

import (
	"net"
	"sync"
)

// Each transport and listener owns a bounded map containing active peers only.
type dnsBudget struct {
	mu                      sync.Mutex
	capacity, perIP, active int
	clients                 map[string]int
}

func (b *dnsBudget) acquire(ip net.IP) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	id := ip.String()
	if b.active >= b.capacity || (!ip.IsLoopback() && b.clients[id] >= b.perIP) {
		return false
	}
	if b.clients == nil {
		b.clients = make(map[string]int)
	}
	b.clients[id]++
	b.active++
	return true
}
func (b *dnsBudget) release(ip net.IP) {
	b.mu.Lock()
	defer b.mu.Unlock()
	id := ip.String()
	b.active--
	b.clients[id]--
	if b.clients[id] == 0 {
		delete(b.clients, id)
	}
}
