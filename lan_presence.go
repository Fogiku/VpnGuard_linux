package main

import (
	"encoding/json"
	"time"
)

const lanActivitySeconds = 90

func recentLANActivity(last, now int64) bool {
	return last > 0 && last <= now+2 && now-last <= lanActivitySeconds
}

// Read only positive neighbour confirmations from Linux. No probes, no
// admission changes, and no use of ARP entries for nDPI ownership.
func collectLANNeighbours() {
	zones, err := configuredIngress()
	if err != nil || len(zones) == 0 {
		return
	}
	out, _, code := runJSONCommand(2*time.Second, "", "ip", "-4", "-j", "neigh", "show", "nud", "reachable")
	if code != 0 {
		return
	}
	now := time.Now().Unix()
	rows := reachableLANNeighbours(out, zones, now)
	lanDiscovery.Lock()
	defer lanDiscovery.Unlock()
	loadLANDiscovery()
	lanDiscovery.reachable = rows
}

func reachableLANNeighbours(raw string, zones []IngressZone, now int64) map[string]lanObservation {
	var list []struct {
		IP        string   `json:"dst"`
		Interface string   `json:"dev"`
		MAC       string   `json:"lladdr"`
		State     []string `json:"state"`
	}
	if len(raw) > 1<<20 || json.Unmarshal([]byte(raw), &list) != nil {
		return nil
	}
	rows := make(map[string]lanObservation)
	for _, n := range list {
		if len(n.State) != 1 || n.State[0] != "REACHABLE" || !validLANMAC(n.MAC) ||
			lanPrefix(n.IP).Bits() != 32 || !lanZoneCovers(zones, n.Interface, lanPrefix(n.IP)) {
			continue
		}
		rows[n.Interface+"/"+n.IP] = lanObservation{IP: n.IP, Interface: n.Interface, LinkMAC: n.MAC, Last: now, activity: "neighbor"}
		if len(rows) >= maxLANObservations {
			break
		}
	}
	return rows
}

// Build a single view for Home, Clients and Routing. Only activity from the
// matching ingress contributes to a device. Never overwrite persisted data.
func lanPresence(zones []IngressZone, traffic map[string]ingressClientTraffic, now int64) map[string]lanObservation {
	rows := lanObservationsAt(now)
	lanDiscovery.Lock()
	reachable := lanDiscovery.reachable // immutable after publication
	lanDiscovery.Unlock()
	for key, row := range rows {
		if row.Last > now+2 {
			row.Last = 0
		}
		row.activity = "packet"
		rows[key] = row
	}
	for key, n := range reachable {
		if n.Last > now+2 || now-n.Last > 25 || !lanZoneCovers(zones, n.Interface, lanPrefix(n.IP)) {
			continue
		}
		row, found := rows[key]
		if !found {
			rows[key] = n
			continue
		}
		if recentLANActivity(row.Last, now) && row.LinkMAC != "" && row.LinkMAC != n.LinkMAC {
			row.Conflict = true
		}
		if n.Last > row.Last {
			row.Last, row.activity, row.LinkMAC = n.Last, n.activity, n.LinkMAC
		}
		rows[key] = row
	}
	for ip, t := range traffic {
		iface := ingressZoneFor(zones, ip)
		if iface == "" || t.Last <= 0 || t.Last > now+2 {
			continue
		}
		key := iface + "/" + ip
		row := rows[key]
		if t.Last >= row.Last {
			// Per-IP counters do not identify the Ethernet sender.
			if !recentLANActivity(row.Last, now) && recentLANActivity(t.Last, now) {
				row.LinkMAC = ""
			}
			row.Interface, row.IP, row.Last, row.activity = iface, ip, t.Last, "traffic"
			rows[key] = row
		}
	}
	return rows
}
