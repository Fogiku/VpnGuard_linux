// Package provider defines the boundary between exit adapters and routing policy.
package provider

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

// These describe the declared routing mechanism. Availability and measured
// path quality are separate from transport support.
type Capabilities struct {
	Mode           string   `json:"mode"`
	TCPOnly        bool     `json:"tcpOnly"`
	IPv4           bool     `json:"ipv4"`
	IPv6           string   `json:"ipv6"`
	Transports     []string `json:"transports"`
	AutoAssignment bool     `json:"autoAssignment"`
}

func (e Exit) Capabilities() Capabilities {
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
	return Capabilities{Mode: mode, TCPOnly: e.TCPOnly, IPv4: !e.Block, IPv6: "blocked", Transports: transports, AutoAssignment: e.AutoRoutes}
}
