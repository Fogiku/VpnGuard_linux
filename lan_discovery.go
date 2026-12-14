package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

const lanDiscoverySet = "lan_seen_sources"
const lanDiscoveryFile = "lan-discovery.json"
const maxLANObservations = 1024

type lanObservation struct {
	Interface     string `json:"interface"`
	IP            string `json:"ip"`
	LinkMAC       string `json:"linkMac,omitempty"`
	First         int64  `json:"first"`
	Last          int64  `json:"last"`
	Conflict      bool   `json:"conflict,omitempty"`
	ConflictUntil int64  `json:"conflictUntil,omitempty"`
	activity      string
	remaining     *int64
	packets       uint64
	revision      uint64
}

var lanDiscovery struct {
	sync.Mutex
	dir       string
	rows      map[string]lanObservation
	saved     time.Time
	dirty     bool
	paths     string
	seen      map[string]lanObservation
	reachable map[string]lanObservation
}

func lanEthernetInterfaces(zones []IngressZone) []string {
	rows, _ := enrollmentInterfaces(zones)
	var names []string
	for _, row := range rows {
		if row.Ethernet {
			names = append(names, fmt.Sprintf("%q", row.Name))
		}
	}
	slices.Sort(names)
	return names
}

func lanDiscoveryRules(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return fmt.Sprintf(`  set %[1]s { type ifname . ipv4_addr . ether_addr; flags dynamic,timeout; timeout 15m; size 1024; }
  chain lan_discovery {
    type filter hook prerouting priority -151; policy accept;
    iifname { %[2]s } ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } ct direction original update @%[1]s { iifname . ip saddr . ether saddr counter }
  }
`, lanDiscoverySet, strings.Join(names, ", "))
}

func readLANObservations(output string) []lanObservation {
	if len(output) > 4<<20 {
		return nil
	}
	var doc struct {
		Nftables []struct {
			Set     *ingressCounterElements `json:"set"`
			Element *ingressCounterElements `json:"element"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(output), &doc) != nil {
		return nil
	}
	var rows []lanObservation
	for _, entry := range doc.Nftables {
		for _, set := range []*ingressCounterElements{entry.Set, entry.Element} {
			if set == nil || set.Family != "inet" || set.Table != "vpnguard" || set.Name != lanDiscoverySet {
				continue
			}
			for _, raw := range set.Elements {
				var value struct {
					Element struct {
						Value struct {
							Concat []string `json:"concat"`
						} `json:"val"`
						Counter packetTotals `json:"counter"`
						Expires *int64       `json:"expires"`
					} `json:"elem"`
				}
				if json.Unmarshal(raw, &value) != nil {
					continue
				}
				fields := value.Element.Value.Concat
				if len(fields) == 3 && extraIfaceName.MatchString(fields[0]) &&
					lanPrefix(fields[1]).Bits() == 32 && privateIngressPrefix(lanPrefix(fields[1])) &&
					validLANMAC(fields[2]) && value.Element.Counter.Packets > 0 {
					rows = append(rows, lanObservation{Interface: fields[0], IP: fields[1], LinkMAC: fields[2], packets: value.Element.Counter.Packets, remaining: value.Element.Expires})
				}
			}
		}
	}
	return rows
}

func loadLANDiscovery() {
	if lanDiscovery.dir == DataDir && lanDiscovery.rows != nil {
		return
	}
	lanDiscovery.dir, lanDiscovery.saved, lanDiscovery.dirty, lanDiscovery.paths = DataDir, time.Time{}, false, ""
	var rows map[string]lanObservation
	if !loadJSON(lanDiscoveryFile, &rows) || len(rows) > maxLANObservations || rows == nil {
		rows = make(map[string]lanObservation)
	}
	lanDiscovery.rows, lanDiscovery.seen, lanDiscovery.reachable = rows, nil, nil
}

// Older records have only the conflict flag. Give them one activity
// window from the last recorded packet, never from the next refresh.
func (o lanObservation) conflictDeadline() int64 {
	if o.Conflict && o.ConflictUntil == 0 {
		return o.Last + lanActivitySeconds
	}
	return o.ConflictUntil
}

func lanObservationsAt(now int64) map[string]lanObservation {
	lanDiscovery.Lock()
	loadLANDiscovery()
	rows := maps.Clone(lanDiscovery.rows)
	lanDiscovery.Unlock()
	for key, row := range rows {
		if row.Conflict && row.conflictDeadline() < now {
			row.Conflict, row.ConflictUntil = false, 0
			rows[key] = row
		}
	}
	return rows
}

func storeLANObservations(rows []lanObservation, revision uint64, now time.Time) {
	lanDiscovery.Lock()
	defer lanDiscovery.Unlock()
	loadLANDiscovery()
	samples := make(map[string]lanObservation, len(rows))
	for _, row := range rows {
		key := row.Interface + "/" + row.IP
		macKey := key + "/" + row.LinkMAC
		row.revision = revision
		samples[macKey] = row
		past, seen := lanDiscovery.seen[macKey]
		if seen && past.revision == revision && past.packets == row.packets {
			continue
		}
		old, found := lanDiscovery.rows[key]
		row.Last = now.Unix()
		if row.remaining != nil && *row.remaining >= 0 && *row.remaining <= lanSetSeconds {
			row.Last -= lanSetSeconds - *row.remaining
		}
		row.First = row.Last
		if found {
			deadline := old.conflictDeadline()
			if old.Last > now.Unix()+2 {
				deadline = 0
			} else {
				// Keep the newest binding regardless of nft element order.
				// Only the less recent MAC limits how long both are live.
				if old.LinkMAC != row.LinkMAC {
					deadline = max(deadline, min(old.Last, row.Last)+lanActivitySeconds)
				}
				if old.Last > row.Last || old.Last == row.Last && old.LinkMAC < row.LinkMAC {
					row = old
				}
			}
			row.First = old.First
			row.Conflict, row.ConflictUntil = deadline >= now.Unix(), 0
			if row.Conflict {
				row.ConflictUntil = deadline
			}
		} else if len(lanDiscovery.rows) >= maxLANObservations {
			var oldest string
			for id, entry := range lanDiscovery.rows {
				if oldest == "" || entry.Last < lanDiscovery.rows[oldest].Last {
					oldest = id
				}
			}
			delete(lanDiscovery.rows, oldest)
		}
		lanDiscovery.rows[key] = row
		lanDiscovery.dirty = true
	}
	lanDiscovery.seen = samples
	if lanDiscovery.dirty && now.Sub(lanDiscovery.saved) >= time.Minute {
		if err := saveJSON(lanDiscoveryFile, lanDiscovery.rows); err != nil {
			Log("WARN", "Реестр LAN: %v", err)
		} else {
			lanDiscovery.dirty, lanDiscovery.saved = false, now
		}
	}
}

func checkLANReturnPaths() {
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	if len(model.LAN) == 0 {
		return
	}
	zones, err := configuredIngress()
	if err != nil {
		return
	}
	paths := lanPathSignature(model, currentLANTopology(zones))
	lanDiscovery.Lock()
	previous := lanDiscovery.paths
	lanDiscovery.Unlock()
	if previous != "" && previous != paths {
		applySoonWithHistory("изменился обратный маршрут LAN", false)
	}
}

func setAppliedLANPaths(paths string) {
	if Sim {
		return
	}
	lanDiscovery.Lock()
	defer lanDiscovery.Unlock()
	loadLANDiscovery()
	lanDiscovery.paths = paths
}
