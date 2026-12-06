package main

import (
	"fmt"
	"regexp"
)

type Exit struct {
	TCPOnly    bool   `json:"tcpOnly,omitempty"`
	AutoRoutes bool   `json:"-"` // Дополнительный туннель запрашивает стабильные Mark и Table по ID модуля.
	Iface      string `json:"iface"`
	Table      int    `json:"table"` // таблица маршрутизации; 0 — основная
	Mark       int    `json:"mark"`
	Queue      bool   `json:"queue"` // трафик проходит через очередь nfqws2
	Block      bool   `json:"block"`
}

// EgressProvider is the contract for trusted, built-in exit adapters. The
// routing engine owns resource assignment and all changes to routing policy.
// Ready and Exit must return current observations without blocking on probes.
type EgressProvider interface {
	ID() string
	Name() string
	Exit() *Exit
	Ready() bool
}

type moduleEgress struct{ Module }

func (p moduleEgress) Ready() bool { return p.Status().Up }

func moduleProvider(m Module) EgressProvider {
	if p, ok := m.(EgressProvider); ok {
		return p
	}
	return moduleEgress{m}
}

var (
	registeredEgress []EgressProvider
	egressIDPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
)

// RegisterEgressProvider is called during startup before serving requests or
// starting background loops. Provider IDs are stable configuration keys.
func RegisterEgressProvider(p EgressProvider) error {
	id := p.ID()
	if !egressIDPattern.MatchString(id) || id == "zapret.raw" || findEgress(id) != nil {
		return fmt.Errorf("некорректный или занятый ID выхода %q", id)
	}
	registeredEgress = append(registeredEgress, p)
	return nil
}

func egressProviders() []EgressProvider {
	providers := make([]EgressProvider, 0, len(Mods)+len(registeredEgress))
	for _, m := range Mods {
		if olcVisible(m) {
			providers = append(providers, moduleProvider(m))
		}
	}
	return append(providers, registeredEgress...)
}

func findEgress(id string) EgressProvider {
	if m := mod(id); m != nil {
		return moduleProvider(m)
	}
	for _, p := range registeredEgress {
		if p.ID() == id {
			return p
		}
	}
	return nil
}

// These describe the declared routing mechanism. Availability and measured
// path quality are separate from transport support.
type egressCapabilities struct {
	Mode    string `json:"mode"`
	TCPOnly bool   `json:"tcpOnly"`
	IPv4    bool   `json:"ipv4"`
	IPv6    string `json:"ipv6"`
}

func (e Exit) capabilities() egressCapabilities {
	mode := "direct"
	switch {
	case e.Block:
		mode = "block"
	case e.Queue:
		mode = "packet-queue"
	case e.Table > 0 || e.AutoRoutes:
		mode = "interface"
	}
	return egressCapabilities{Mode: mode, TCPOnly: e.TCPOnly, IPv4: !e.Block, IPv6: "unknown"}
}
