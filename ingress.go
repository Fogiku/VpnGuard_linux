package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const ingressConfigKey = "net.trustedIngress"
const ingressGuardTable = "vpnguard_ingress"

type IngressZone struct {
	Interface string   `json:"interface"`
	Role      string   `json:"role"`
	Sources   []string `json:"sources"`
	Shared    bool     `json:"shared,omitempty"`
	Managed   bool     `json:"managed,omitempty"`
}

type Ingress struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Interface string   `json:"interface"`
	Sources   []string `json:"sources,omitempty"`
	Shared    bool     `json:"shared,omitempty"`
	Managed   bool     `json:"managed"`
	Up        bool     `json:"up"`
}

func configuredIngress() ([]IngressZone, error) {
	return parseCurrentIngress(cfg(ingressConfigKey, ""))
}

func parseCurrentIngress(raw string) ([]IngressZone, error) {
	if !wgEnabled() {
		return parseIngress(raw, "", "")
	}
	return parseIngress(raw, wgMod.iface(), wgMod.subnet())
}

func parseIngress(raw, wgInterface, wgSubnet string) ([]IngressZone, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var zones []IngressZone
	if len(raw) > 65536 || json.Unmarshal([]byte(raw), &zones) != nil || len(zones) > 16 {
		return nil, fmt.Errorf("некорректный список управляемых входов LAN")
	}
	var networks []netip.Prefix
	if prefix, err := netip.ParsePrefix(wgSubnet + ".0/24"); err == nil {
		networks = append(networks, prefix)
	}
	names := map[string]bool{wgInterface: true, "lo": true}
	for _, zone := range zones {
		if !extraIfaceName.MatchString(zone.Interface) || names[zone.Interface] {
			return nil, fmt.Errorf("повторный или недопустимый интерфейс входа %q", zone.Interface)
		}
		names[zone.Interface] = true
		switch zone.Role {
		case "lan", "transit", "wireguard-server", "amneziawg-server":
		default:
			return nil, fmt.Errorf("%s: неизвестный тип доверенного входа %q", zone.Interface, zone.Role)
		}
		if zone.Shared && zone.Role != "lan" {
			return nil, fmt.Errorf("%s: общий порт поддерживает только LAN-устройства", zone.Interface)
		}
		if len(zone.Sources) == 0 || len(zone.Sources) > maxLANObjects {
			return nil, fmt.Errorf("%s: нужно от одной до %d разрешённых сетей", zone.Interface, maxLANObjects)
		}
		if unit, _ := zone.service(); zone.Managed && unit == "" {
			return nil, fmt.Errorf("%s: управление службой доступно только для входящего VPN", zone.Interface)
		}
		for _, raw := range zone.Sources {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil || !prefix.Addr().Is4() || prefix != prefix.Masked() || !privateIngressPrefix(prefix) {
				return nil, fmt.Errorf("%s: нужен канонический IPv4-префикс частной сети", zone.Interface)
			}
			for _, other := range networks {
				if other.Overlaps(prefix) {
					return nil, fmt.Errorf("%s: сеть %s пересекается с %s", zone.Interface, prefix, other)
				}
			}
			networks = append(networks, prefix)
		}
	}
	return zones, nil
}

func privateIngressPrefix(prefix netip.Prefix) bool {
	for _, raw := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		private := netip.MustParsePrefix(raw)
		if prefix.Bits() >= private.Bits() && private.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func ingressZoneFor(zones []IngressZone, raw string) string {
	address, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	for _, zone := range zones {
		for _, prefix := range zone.Sources {
			if netip.MustParsePrefix(prefix).Contains(address) {
				return zone.Interface
			}
		}
	}
	return ""
}

func ingressDefinitions(zones []IngressZone) []Ingress {
	var rows []Ingress
	if wgEnabled() {
		rows = []Ingress{{ID: "wg", Kind: "wireguard-server", Interface: wgMod.iface(), Sources: []string{wgMod.subnet() + ".0/24"}}}
	}
	for _, zone := range zones {
		rows = append(rows, Ingress{ID: zone.Interface, Kind: zone.Role, Interface: zone.Interface, Sources: zone.Sources,
			Shared: zone.Shared, Managed: zone.Managed, Up: ingressServiceUp(zone)})
	}
	return rows
}

func ingressInterfaces(zones []IngressZone) string {
	names := make([]string, 0, len(zones))
	for _, zone := range zones {
		names = append(names, fmt.Sprintf("%q", zone.Interface))
	}
	return "{ " + strings.Join(names, ", ") + " }"
}

const ingressUploadSet, ingressDownloadSet = "observed_lan_upload", "observed_lan_download"

func ingressAccountingRules(zones []IngressZone, wgInterface string) string {
	dedicated := make([]IngressZone, 0, len(zones))
	entries := zones
	var names []string
	if wgInterface != "" {
		names = append(names, fmt.Sprintf("%q", wgInterface))
		entries = append([]IngressZone{{Interface: wgInterface}}, zones...)
	}
	for _, zone := range zones {
		if !zone.Shared {
			dedicated = append(dedicated, zone)
			names = append(names, fmt.Sprintf("%q", zone.Interface))
		}
	}
	managed := "{ " + strings.Join(names, ", ") + " }"
	var b strings.Builder
	if len(zones) != 0 {
		for _, name := range []string{ingressUploadSet, ingressDownloadSet} {
			fmt.Fprintf(&b, "  set %s { type ipv4_addr; flags dynamic,timeout; timeout 15m; size 512; }\n", name)
		}
	}
	b.WriteString("  chain ingress_usage {\n    type filter hook forward priority 20; policy accept;\n")
	for _, entry := range entries {
		if entry.Shared {
			in, out := "", ""
			if len(names) != 0 {
				in, out = " iifname != "+managed, " oifname != "+managed
			}
			fmt.Fprintf(&b, "    %s%s ct direction original counter update @%s { ip saddr counter } comment %q\n",
				ingressSource(entry), out, ingressUploadSet, "upload."+entry.Interface)
			fmt.Fprintf(&b, "    oifname %q ip daddr %s%s ct direction reply counter update @%s { ip daddr counter } comment %q\n",
				entry.Interface, ingressAddresses(entry), in, ingressDownloadSet, "download."+entry.Interface)
			continue
		}
		fmt.Fprintf(&b, "    meta nfproto ipv4 iifname %q oifname != %s counter comment %q\n", entry.Interface, managed, "upload."+entry.Interface)
		fmt.Fprintf(&b, "    meta nfproto ipv4 oifname %q iifname != %s counter comment %q\n", entry.Interface, managed, "download."+entry.Interface)
	}
	if len(dedicated) != 0 {
		lan := ingressInterfaces(dedicated)
		fmt.Fprintf(&b, "    meta nfproto ipv4 iifname %s oifname != %s update @%s { ip saddr counter }\n", lan, managed, ingressUploadSet)
		fmt.Fprintf(&b, "    meta nfproto ipv4 oifname %s iifname != %s update @%s { ip daddr counter }\n", lan, managed, ingressDownloadSet)
	}
	b.WriteString("  }\n")
	return b.String()
}

func ingressSource(zone IngressZone) string {
	return fmt.Sprintf("iifname %q ip saddr %s", zone.Interface, ingressAddresses(zone))
}

func ingressAddresses(zone IngressZone) string {
	return "{ " + strings.Join(zone.Sources, ", ") + " }"
}

func ingressMarker(zones []IngressZone) string {
	raw, _ := json.Marshal(zones)
	return fmt.Sprintf("vg_sources_%x", sha256.Sum256(raw))
}

func ingressGuardRules(zones []IngressZone, wgInterface string) string {
	if len(zones) == 0 {
		return ""
	}
	table := ingressGuardTable
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %[1]s\ndelete table inet %[1]s\nadd table inet %[1]s\n", table)
	fmt.Fprintf(&b, "add set inet %s ready { type ifname; }\nadd chain inet %s %s\n", table, table, ingressMarker(zones))
	fmt.Fprintf(&b, "add chain inet %s forward { type filter hook forward priority 15; policy accept; }\n", table)
	if slices.ContainsFunc(zones, func(zone IngressZone) bool { return zone.Shared }) {
		fmt.Fprintf(&b, "add chain inet %s output { type filter hook output priority filter; policy accept; }\n", table)
	}
	for _, zone := range zones {
		fmt.Fprintf(&b, "add rule inet %[1]s forward iifname %[2]q meta nfproto ipv6 counter drop\n", table, zone.Interface)
		fmt.Fprintf(&b, "add rule inet %[1]s forward oifname %[2]q meta nfproto ipv6 counter drop\n", table, zone.Interface)
		if zone.Shared {
			fmt.Fprintf(&b, "add rule inet %s output oifname %q icmp type redirect counter drop\n", table, zone.Interface)
			fmt.Fprintf(&b, "add rule inet %s forward %s oifname %q iifname @ready ct direction original ct state { new, established, related } meta mark { 0x13, 0x14 } return\n",
				table, ingressSource(zone), zone.Interface)
			fmt.Fprintf(&b, "add rule inet %s forward iifname %q oifname %q ip daddr %s oifname @ready ct direction reply ct status snat ct state { established, related } return\n",
				table, zone.Interface, zone.Interface, ingressAddresses(zone))
			fmt.Fprintf(&b, "add rule inet %s forward %s oifname %q ip daddr %s oifname @ready ct direction reply ct state { established, related } return\n",
				table, ingressSource(zone), zone.Interface, ingressAddresses(zone))
		}
		fmt.Fprintf(&b, "add rule inet %[1]s forward iifname %[2]q oifname %[2]q counter drop\n", table, zone.Interface)
	}
	fmt.Fprintf(&b, "add chain inet %s outbound\n", table)
	managed := ingressInterfaces(zones)
	clientIfaces := managed
	if wgInterface != "" {
		clientIfaces = strings.Replace(managed, "{ ", fmt.Sprintf("{ %q, ", wgInterface), 1)
	}
	for _, zone := range zones {
		if zone.Shared {
			fmt.Fprintf(&b, "add rule inet %s forward iifname %q iifname @ready oifname %s meta nfproto ipv4 ct direction reply ct status snat ct state { established, related } return\n",
				table, zone.Interface, clientIfaces)
		}
	}
	fmt.Fprintf(&b, "add rule inet %s forward iifname %s goto outbound\n", table, managed)
	if wgInterface != "" {
		fmt.Fprintf(&b, "add rule inet %s forward iifname %q meta nfproto ipv4 meta mark != 0 return\n", table, wgInterface)
	}
	fmt.Fprintf(&b, "add rule inet %s forward oifname %s meta nfproto ipv4 ct direction reply ct state { established, related } return\n", table, clientIfaces)
	fmt.Fprintf(&b, "add rule inet %s forward counter drop\n", table)
	for _, zone := range zones {
		fmt.Fprintf(&b, "add rule inet %s outbound %s iifname @ready ct state { new, established, related } meta mark != 0 return\n", table, ingressSource(zone))
	}
	fmt.Fprintf(&b, "add rule inet %s outbound counter drop\n", table)
	return b.String()
}

func validateIngressRoles(zones []IngressZone, providers []EgressProvider) error {
	if len(zones) != 0 && !extraIfaceName.MatchString(cfg("net.wan", "")) {
		return fmt.Errorf("для LAN нужен явно назначенный интерфейс WAN")
	}
	return validateIngressInterfaces(zones, providers, wanIface())
}

func validateIngressInterfaces(zones []IngressZone, providers []EgressProvider, wan string) error {
	if len(zones) != 0 && !extraIfaceName.MatchString(wan) {
		return fmt.Errorf("не удалось определить WAN шлюза")
	}
	for _, zone := range zones {
		if zone.Shared && zone.Interface != wan {
			return fmt.Errorf("%s: общий порт должен быть действующим WAN", zone.Interface)
		}
		if zone.Interface == wan && !zone.Shared {
			return fmt.Errorf("%s одновременно назначен WAN и доверенным входом", zone.Interface)
		}
		for _, p := range providers {
			if zone.Shared && (p.ID() == "direct" || p.ID() == "zapret") {
				continue
			}
			if e := p.Exit(); e != nil && e.Iface == zone.Interface {
				return fmt.Errorf("%s одновременно назначен выходом %s и доверенным входом", zone.Interface, p.ID())
			}
		}
	}
	return nil
}

func checkIngressGuard(zones []IngressZone) error {
	out, code := S.Run(5*time.Second, "", "nft", "list", "chain", "inet", ingressGuardTable, ingressMarker(zones))
	if code != 0 {
		return fmt.Errorf("ранний guard LAN не подтверждён: %s", strings.TrimSpace(out))
	}
	return nil
}

func markIngressGuardReady() error {
	zones, err := configuredIngress()
	if err != nil || len(zones) == 0 || Sim {
		return err
	}
	if err = checkIngressGuard(zones); err != nil {
		return err
	}
	script := fmt.Sprintf("flush set inet %[1]s ready\nadd element inet %[1]s ready %[2]s\n", ingressGuardTable, ingressInterfaces(zones))
	if out, code := S.Run(5*time.Second, script, "nft", "-f", "-"); code != 0 {
		return fmt.Errorf("не удалось открыть guard LAN: %s", strings.TrimSpace(out))
	}
	return nil
}

func lanPolicyClients(model Routes, zones []IngressZone) []WgClient {
	var addresses []string
	for addr := range model.Clients {
		addresses = append(addresses, addr)
	}
	for addr := range model.Overrides {
		addresses = append(addresses, addr)
	}
	for id, object := range model.LAN {
		if object.Type == "device" && lanZoneCovers(zones, object.Interface, lanPrefix(id)) {
			addresses = append(addresses, id)
		}
	}
	slices.Sort(addresses)
	var clients []WgClient
	for _, addr := range slices.Compact(addresses) {
		if ingressZoneFor(zones, addr) != "" {
			clients = append(clients, WgClient{IP: addr})
		}
	}
	return clients
}
