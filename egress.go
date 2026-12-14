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

func (p moduleEgress) Ready() bool { return moduleDesiredReady(p.ID()) && p.Status().Up }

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

// RegisterEgressProvider is an optional extension point for non-Module adapters.
// Register only before serving requests or starting background loops.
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
		if moduleOperational(m) {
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
	Mode           string   `json:"mode"`
	TCPOnly        bool     `json:"tcpOnly"`
	IPv4           bool     `json:"ipv4"`
	IPv6           string   `json:"ipv6"`
	Transports     []string `json:"transports"`
	AutoAssignment bool     `json:"autoAssignment"`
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
	transports := []string{}
	switch {
	case e.Block:
	case e.TCPOnly:
		transports = append(transports, "tcp")
	default:
		transports = append(transports, "tcp", "udp", "icmp")
	}
	return egressCapabilities{Mode: mode, TCPOnly: e.TCPOnly, IPv4: !e.Block, IPv6: "blocked", Transports: transports, AutoAssignment: e.AutoRoutes}
}

// EgressDescriptor identifies the adapter family and the components that back
// it. Readiness, resource assignment and declared transport remain separate.
type EgressDescriptor struct {
	Adapter      string   `json:"adapter"`
	Dependencies []string `json:"dependencies,omitempty"`
}

type EgressDescriber interface {
	DescribeEgress() EgressDescriptor
}

// Optional exact executable versions for adapters whose contracts require them.
// A component must also be listed in the adapter's descriptor.
type EgressVersionRequirements interface {
	RequiredEgressVersions() map[string]string
}

func egressDescriptor(p EgressProvider) EgressDescriptor {
	if d, ok := p.(EgressDescriber); ok {
		return d.DescribeEgress()
	}
	switch p.ID() {
	case "direct":
		return EgressDescriptor{"direct", []string{"iproute2", "nftables"}}
	case "block":
		return EgressDescriptor{"block", []string{"nftables"}}
	case "meduza":
		return EgressDescriptor{"meduza", []string{"meduzavpn", "iproute2"}}
	case "awg":
		return EgressDescriptor{"amnezia-wireguard", []string{"amneziawg-tools", "iproute2"}}
	case "zapret":
		return EgressDescriptor{"packet-queue", []string{"nfqws2", "nftables"}}
	}
	return EgressDescriptor{Adapter: "external"}
}
