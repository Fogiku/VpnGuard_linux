package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// The tunnel is managed by the administrator. VpnGuard only monitors it and routes clients.
type tunnelExit struct {
	base
	iface         string
	olcRTC        bool
	externalTUN   bool
	transport     string
	standbyActive atomic.Bool
	prewarmedAt   atomic.Int64
	failedProbes  atomic.Int32
	probeIdentity atomic.Pointer[string]
}

var extraIfaceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

func (*tunnelExit) NoPage() bool { return true }
func (m *tunnelExit) ID() string {
	if m.transport != "" {
		return m.transport + "-out-" + m.iface
	}
	if m.olcRTC {
		return "olcrtc-out-" + m.iface
	}
	if m.externalTUN {
		return "tun-out-" + m.iface
	}
	return "wg-out-" + m.iface
}
func (m *tunnelExit) Name() string {
	if m.transport == "awg" {
		return "AmneziaWG · " + m.iface
	}
	if m.transport == "xfrm" {
		return "IPsec XFRM · " + m.iface
	}
	if m.transport == "openvpn" {
		return "OpenVPN · " + m.iface
	}
	if m.transport == "openconnect" {
		return "OpenConnect · " + m.iface
	}
	if m.transport == "sstp" {
		return "SSTP · " + m.iface
	}
	if m.transport == "vti" {
		return "IPsec VTI · " + m.iface
	}
	if m.olcRTC {
		return "olcRTC · " + m.iface
	}
	if m.externalTUN {
		return "Внешний TUN · " + m.iface
	}
	return "WireGuard · " + m.iface
}
func (m *tunnelExit) Color() string { return "#68a8d6" }
func (m *tunnelExit) Exit() *Exit   { return &Exit{Iface: m.iface, AutoRoutes: true, TCPOnly: m.olcRTC} }
func (m *tunnelExit) Ready() bool {
	return moduleOperational(m) && m.eligible(m.Status().Up)
}

func (m *tunnelExit) eligible(up bool) bool {
	return up && (m.prewarmedAt.Load() == 0 || !m.standbyManaged())
}
func (m *tunnelExit) Tick() {
	m.tk.Lock()
	defer m.tk.Unlock()
	if !moduleOperational(m) {
		return
	}
	if m.interfaceConflict() {
		m.failedProbes.Store(0)
		m.setSt(2, false, "Конфликт интерфейса", "Интерфейс уже используется основным модулем шлюза")
		return
	}
	if m.standbyManaged() {
		state, _ := run("systemctl", "is-active", "wg-quick@"+m.iface+".service")
		state = strings.TrimSpace(state)
		up := state == "active" || state == "activating"
		m.standbyActive.Store(up)
		if !up {
			m.failedProbes.Store(0)
			m.setSt(1, false, "Холодный резерв", "Запуск разрешён при отказе основного и готовых резервов")
			return
		}
	}
	var peerIdentity string
	if m.transport == "xfrm" || m.transport == "vti" {
		output, code := run("ip", "-d", "-j", "link", "show", "dev", m.iface)
		var links []struct {
			Info struct {
				Kind string `json:"info_kind"`
			} `json:"linkinfo"`
		}
		if code != 0 || json.Unmarshal([]byte(output), &links) != nil || len(links) != 1 || links[0].Info.Kind != m.transport {
			m.setSt(2, false, "Нет интерфейса "+strings.ToUpper(m.transport), "Проверьте конфигурацию IPsec")
			return
		}
	} else if m.transport == "sstp" {
		raw, err := S.ReadFile("/sys/class/net/" + m.iface + "/type")
		if err != nil || strings.TrimSpace(raw) != "512" { // Linux ARPHRD_PPP.
			m.setSt(2, false, "Нет PPP-интерфейса", "Проверьте службу SSTP")
			return
		}
	} else if m.olcRTC || m.externalTUN || m.transport == "openvpn" || m.transport == "openconnect" {
		raw, err := S.ReadFile("/sys/class/net/" + m.iface + "/tun_flags")
		flags, parseErr := strconv.ParseUint(strings.TrimSpace(raw), 0, 32)
		if err != nil || parseErr != nil || flags&3 != 1 {
			m.setSt(2, false, "Нет TUN-интерфейса", "Проверьте службу, которая создаёт TUN")
			return
		}
	} else {
		tool := "wg"
		if m.transport == "awg" {
			tool = "awg"
		}
		peers, code := run(tool, "show", m.iface, "peers")
		keys := strings.Fields(peers)
		if code != 0 || len(keys) == 0 {
			m.countFailedStandbyProbe()
			m.setSt(2, false, "Туннель недоступен", "Проверьте интерфейс WireGuard и наличие пира")
			return
		}
		slices.Sort(keys)
		peerIdentity = strings.Join(keys, " ")
	}
	if !probe(m.iface, cfg("vpn.probeUrl", "https://1.1.1.1")) {
		m.countFailedStandbyProbe()
		m.setSt(2, false, "Нет трафика", "Проверка через туннель не прошла")
		return
	}
	m.failedProbes.Store(0)
	index, _ := S.ReadFile("/sys/class/net/" + m.iface + "/ifindex")
	identity := draftHash(m.ID() + "\x00" + strings.TrimSpace(index) + "\x00" + peerIdentity)
	m.probeIdentity.Store(&identity)
	var counters [][2]string
	if m.olcRTC || m.externalTUN {
		rx, _ := S.ReadFile("/sys/class/net/" + m.iface + "/statistics/rx_bytes")
		tx, _ := S.ReadFile("/sys/class/net/" + m.iface + "/statistics/tx_bytes")
		counters = append(counters, [2]string{"Принято через TUN", olcBytes(rx)}, [2]string{"Передано через TUN", olcBytes(tx)})
	}
	m.setSt(0, true, "Подключено", "", counters...)
}

func (m *tunnelExit) RecoveryStrategyIdentity() string {
	if identity := m.probeIdentity.Load(); identity != nil {
		return *identity
	}
	return ""
}

func (m *tunnelExit) interfaceConflict() bool {
	if m.iface == wgMod.iface() || m.iface == wanIface() || m.iface == cfg("awg.active", "awg0") {
		return true
	}
	mdz := mod("meduza")
	return mdz != nil && mdz.Exit() != nil && mdz.Exit().Iface == m.iface
}

type transportList struct{ key, value, transport string }

func extraTransportSettings() []transportList {
	return []transportList{{"vpn.extraAmneziaWG", cfg("vpn.extraAmneziaWG", ""), "awg"}, {"vpn.externalXFRM", cfg("vpn.externalXFRM", ""), "xfrm"},
		{"vpn.externalOpenVPN", cfg("vpn.externalOpenVPN", ""), "openvpn"},
		{"vpn.externalOpenConnect", cfg("vpn.externalOpenConnect", ""), "openconnect"},
		{"vpn.externalSSTP", cfg("vpn.externalSSTP", ""), "sstp"},
		{"vpn.externalVTI", cfg("vpn.externalVTI", ""), "vti"}}
}

func configuredTunnelExits(wireGuard, olcRTC, externalTUN string, extra ...transportList) ([]*tunnelExit, error) {
	var exits []*tunnelExit
	used := map[string]bool{wgMod.iface(): true, cfg("awg.active", "awg0"): true, cfg("net.wan", ""): true, "lo": true}
	for _, list := range append([]transportList{{"vpn.extraWireGuard", wireGuard, ""}, {"vpn.olcRTC", olcRTC, ""}, {"vpn.externalTUN", externalTUN, ""}}, extra...) {
		if strings.TrimSpace(list.value) == "" {
			continue
		}
		for _, field := range strings.Split(list.value, ",") {
			if len(exits) >= 96 {
				return nil, fmt.Errorf("%s: доступно не более 96 общих таблиц", list.key)
			}
			name := strings.TrimSpace(field)
			if !extraIfaceName.MatchString(name) || used[name] {
				return nil, fmt.Errorf("%s: недопустимый или занятый интерфейс %q", list.key, name)
			}
			used[name] = true
			exits = append(exits, &tunnelExit{iface: name, olcRTC: list.key == "vpn.olcRTC", externalTUN: list.key == "vpn.externalTUN", transport: list.transport})
		}
	}
	return exits, nil
}

func (m *tunnelExit) DescribeEgress() EgressDescriptor {
	if m.transport == "awg" {
		return EgressDescriptor{"amnezia-wireguard", []string{"amneziawg-tools", "iproute2"}}
	}
	if m.transport == "xfrm" {
		return EgressDescriptor{"ipsec-xfrm", []string{"iproute2", "nftables"}}
	}
	if m.transport == "openvpn" {
		return EgressDescriptor{"openvpn", []string{"openvpn", "iproute2"}}
	}
	if m.transport == "openconnect" {
		return EgressDescriptor{"openconnect", []string{"openconnect", "iproute2"}}
	}
	if m.transport == "sstp" {
		return EgressDescriptor{"sstp", []string{"sstp-client", "iproute2"}}
	}
	if m.transport == "vti" {
		return EgressDescriptor{"ipsec-vti", []string{"iproute2", "nftables"}}
	}
	if m.olcRTC {
		return EgressDescriptor{"olcrtc", []string{"olcrtc", "tun2socks", "iproute2"}}
	}
	if m.externalTUN {
		return EgressDescriptor{"external-tun", []string{"iproute2"}}
	}
	return EgressDescriptor{"wireguard", []string{"wireguard-tools", "iproute2"}}
}
