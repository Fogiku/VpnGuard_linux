package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"time"

	"vpnguard/internal/command"
)

//go:embed deploy/core_paths.py
var corePathsScript string

// Collector rows are local only. Do not embed them in the transferable report.
type pathObservation struct {
	stunTarget                           bool
	Source, Ingress, Exit, Protocol, Tag string
	Destination                          string
	DestinationPort                      int
	Pin, Expected                        uint32
	Tx, Rx, Asymmetric                   int
}

type pathQueue struct {
	Bound    bool    `json:"bound"`
	Sequence *uint64 `json:"sequenceDelta"`
	Drops    *uint64 `json:"dropsDelta"`
}

type pathWindow struct {
	Queue200           *pathQueue `json:"queue200,omitempty"`
	Queue208           *pathQueue `json:"queue208,omitempty"`
	SocketFilter       bool       `json:"socketFilter"`
	ReceiveBufferBytes int        `json:"receiveBufferBytes"`
	SocketPackets      int        `json:"socketPackets"`
	HeadersRead        int        `json:"headersRead"`
	Duration           int        `json:"durationMs"`
	Drops              int        `json:"drops"`
	Capped             bool       `json:"capped"`
	Truncated          bool       `json:"truncated"`
	Unavailable        []int      `json:"unavailable"`
}

type clientPathReport struct {
	pathWindow
	SharedLAN bool         `json:"sharedLAN"`
	Status    string       `json:"status"`
	Ingress   []string     `json:"ingress"`
	Flows     []clientPath `json:"flows"`
}

type clientPath struct {
	STUNTarget  bool   `json:"stunTarget,omitempty"`
	Endpoint    int    `json:"endpoint,omitempty"`
	Client      int    `json:"client"`
	Profile     int    `json:"profile,omitempty"`
	Rule        int    `json:"rule,omitempty"`
	Ingress     string `json:"ingress"`
	Family      int    `json:"family"`
	Protocol    string `json:"protocol"`
	Expected    string `json:"currentPolicy,omitempty"`
	Pin         string `json:"pinnedExit,omitempty"`
	Actual      string `json:"observedInterface"`
	PolicyMatch *bool  `json:"policyInterfaceMatches,omitempty"`
	PinMatch    *bool  `json:"pinInterfaceMatches,omitempty"`
	Tx          int    `json:"forwardPairs"`
	Rx          int    `json:"returnPairs"`
	Asymmetric  int    `json:"otherReturnPairs"`
}

type pathTopology struct {
	Zones                []IngressZone
	WG, Subnet, Revision string
	Pin                  bool
	Interfaces           map[string]string
	Resources            []routeResource
}

func currentPathTopology(model Routes) (pathTopology, error) {
	zones, err := configuredIngress()
	if err != nil {
		return pathTopology{}, err
	}
	t := pathTopology{Zones: zones, WG: activeWGInterface(), Revision: routeRevision(model), Pin: cfgBool("net.pinFlows", false), Interfaces: map[string]string{}}
	if t.WG != "" {
		t.Subnet = wgMod.subnet() + ".0/24"
	}
	entries, saved, err := loadRouteAssignments()
	if err != nil {
		return t, err
	}
	if saved {
		if err := validateRouteResources(entries); err != nil {
			return t, err
		}
		t.Resources = entries
	}
	for _, p := range egressProviders() {
		if exit := p.Exit(); exit != nil && exit.Iface != "" {
			t.Interfaces[p.ID()] = exit.Iface
		}
	}
	return t, nil
}

func pathRole(z IngressZone) string {
	switch z.Role {
	case "wireguard-server":
		return "wg"
	case "amneziawg-server":
		return "awg"
	case "transit":
		return "transit"
	default:
		return "lan"
	}
}

func (t pathTopology) source(r pathObservation) (string, int) {
	addr, err := netip.ParseAddr(r.Source)
	if err != nil || addr.Is4In6() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || r.Ingress == "" {
		return "", 0
	}
	if r.Ingress == t.WG {
		if addr.Is6() {
			return "wg", 6
		}
		if prefix, err := netip.ParsePrefix(t.Subnet); err == nil && prefix.Contains(addr) {
			return "wg", 4
		}
		return "", 0
	}
	// Only IPv4 admission prefixes are configured. A shared LAN/WAN interface
	// cannot distinguish an IPv6 LAN source from an Internet host.
	for _, z := range t.Zones {
		if z.Interface != r.Ingress {
			continue
		}
		if addr.Is4() && ingressZoneFor(t.Zones, r.Source) == r.Ingress {
			return pathRole(z), 4
		}
		if addr.Is6() && !z.Shared {
			return pathRole(z), 6
		}
	}
	return "", 0
}

func (t pathTopology) describe(rows []pathObservation, model Routes) []clientPath {
	labels := map[string]string{}
	byMark := map[uint32]string{}
	for i, res := range t.Resources {
		if res.Mark > 255 {
			continue
		}
		name := res.Owner
		if i >= len(legacyRouteResources()) {
			name = "vpn-" + strconv.Itoa(i-len(legacyRouteResources())+1)
		}
		labels[res.Owner] = name
		byMark[res.Mark] = res.Owner
	}
	interfaces := map[string]string{}
	for owner, iface := range t.Interfaces {
		label := labels[owner]
		if owner == "direct" || owner == "zapret" {
			label = "wan"
		}
		if label == "" {
			label = "other"
		}
		if old := interfaces[iface]; old != "" && old != label {
			label = "shared"
		}
		interfaces[iface] = label
	}
	result := make([]clientPath, 0, len(rows))
	endpoints := map[string]int{}
	clients, rules := map[string]int{}, map[string]int{}
	ref := func(m map[string]int, key string) int {
		if key != "" && m[key] == 0 {
			m[key] = len(m) + 1
		}
		return m[key]
	}
	for _, r := range rows {
		role, family := t.source(r)
		if role == "" || r.Tx <= 0 || r.Exit == "" || (r.Protocol != "tcp" && r.Protocol != "udp") {
			continue
		}
		p := clientPath{
			STUNTarget: r.stunTarget, Client: ref(clients, r.Ingress+"/"+r.Source), Ingress: role, Family: family, Protocol: r.Protocol,
			Actual: interfaces[r.Exit], Tx: r.Tx, Rx: r.Rx, Asymmetric: r.Asymmetric,
		}
		if p.Actual == "" {
			p.Actual = "other"
		}
		match := func(mark uint32) (string, *bool) {
			owner := byMark[mark]
			if owner == "" {
				return "", nil
			}
			iface := t.Interfaces[owner]
			if iface == "" && owner != "block" {
				return labels[owner], nil
			}
			same := iface == r.Exit
			return labels[owner], &same
		}
		if family == 4 {
			// Per-report ordinal only. Neither address nor port leaves the gateway.
			if r.Destination != "" && r.DestinationPort > 0 {
				p.Endpoint = ref(endpoints, r.Destination+"/"+r.Protocol+"/"+strconv.Itoa(r.DestinationPort))
			}
			profile := lanProfile(model, t.Zones, r.Source)
			for i, item := range model.Profiles {
				if item.ID == profile {
					p.Profile = i + 1
					break
				}
			}
			p.Rule = ref(rules, r.Tag)
			p.Expected, p.PolicyMatch = match(r.Expected)
			if t.Pin {
				p.Pin, p.PinMatch = match(r.Pin)
			}
		}
		result = append(result, p)
	}
	return result
}

func pathModel() Routes {
	rtMu.Lock()
	defer rtMu.Unlock()
	return rt
}

func measureClientPaths(ctx context.Context, p *pairSession) *clientPathReport {
	report := &clientPathReport{Status: "unavailable"}
	model := pathModel()
	t, err := currentPathTopology(model)
	if err != nil {
		return report
	}
	var interfaces []string
	add := func(iface, role string) {
		interfaces = append(interfaces, iface)
		if !slices.Contains(report.Ingress, role) {
			report.Ingress = append(report.Ingress, role)
		}
	}
	for _, z := range t.Zones {
		if z.Shared && pathRole(z) == "lan" {
			report.SharedLAN = true
		}
		add(z.Interface, pathRole(z))
	}
	if t.WG != "" {
		add(t.WG, "wg")
	}
	if len(interfaces) == 0 {
		report.Status = "noIngress"
		return report
	}
	var filter, stun []string
	if p != nil {
		if p.validate(t, model, wgMod.Clients()) != nil {
			report.Status = "changed"
			return report
		}
		filter = p.peers[:]
		stun = p.stun
		report.Ingress = []string{"lan", "wg"}
	}
	input, _ := json.Marshal(map[string]any{"interfaces": interfaces, "selected": filter, "stun": stun})
	// Import the embedded reader without entering its CLI. No paths, filters,
	// program text, or time limits can be supplied by an HTTP client.
	// Keep the inventory reader in its own namespace. Both samples use the
	// same netlink counter semantics, but cover distinct time windows.
	script := "__name__='flow_snapshot'\n" + flowSnapshotScript + "\n" + corePathsScript +
		"\nfrom types import SimpleNamespace\ninv=SimpleNamespace(__name__='inventory')\nexec(" + strconv.Quote(coreSnapshotScript) + ",vars(inv))\n" +
		"print(json.dumps(measure(attrs=attributes, dump=conntrack_dump, classifier=installed_classifier, queues=(lambda: inv.probe(inv.queue_readings),inv.queue_status), **json.load(sys.stdin))))\n"
	raw, _, code := command.Run(ctx, 13*time.Second, string(input), "/usr/bin/python3", []string{"-I", "-B", "-c", script}, true, nil)
	var sample struct {
		pathWindow
		Rows []pathObservation
	}
	if code != 0 || len(raw) > 128<<10 || json.Unmarshal([]byte(raw), &sample) != nil || len(sample.Rows) > 64 {
		return report
	}
	next := pathModel()
	after, err := currentPathTopology(next)
	if err != nil || !reflect.DeepEqual(t, after) || (p != nil && p.validate(after, next, wgMod.Clients()) != nil) {
		report.Status = "changed"
		return report
	}
	report.pathWindow = sample.pathWindow
	if p != nil {
		selectedRows := sample.Rows[:0]
		for _, row := range sample.Rows {
			role, family := t.source(row)
			selected := (role == "lan" && row.Source == p.peers[0]) || (role == "wg" && row.Source == p.peers[1])
			target := row.Destination == "1.1.1.1" || row.Destination == "1.0.0.1"
			https := target && row.DestinationPort == 443
			udp := row.Protocol == "udp" && row.DestinationPort == 3478 && slices.Contains(p.stun, row.Destination)
			if selected && family == 4 && (https || udp) {
				row.stunTarget = udp
				selectedRows = append(selectedRows, row)
			}
		}
		sample.Rows = selectedRows
	}
	report.Flows = t.describe(sample.Rows, model)
	report.Status = "sample"
	return report
}
