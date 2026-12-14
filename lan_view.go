package main

import (
	"net/netip"
	"slices"
	"strings"
	"time"
)

type lanViewRow struct {
	ID            string    `json:"id"`
	Type          string    `json:"type"`
	Interface     string    `json:"interface"`
	Name          string    `json:"name,omitempty"`
	Network       string    `json:"network,omitempty"`
	Via           string    `json:"via,omitempty"`
	MAC           string    `json:"mac,omitempty"`
	Conflict      bool      `json:"conflict,omitempty"`
	First         int64     `json:"first,omitempty"`
	Last          int64     `json:"last,omitempty"`
	Active        bool      `json:"active"`
	Activity      string    `json:"activity,omitempty"`
	Registered    bool      `json:"registered"`
	Access        string    `json:"access,omitempty"`
	Profile       string    `json:"profile,omitempty"`
	ProfileSource string    `json:"profileSource,omitempty"`
	Policy        lanObject `json:"policy"`
	Upload        uint64    `json:"upload,omitempty"`
	Download      uint64    `json:"download,omitempty"`
}

func viewLAN(model Routes, zones []IngressZone, now time.Time, traffic map[string]ingressClientTraffic, observed map[string]lanObservation) []lanViewRow {
	topology := currentLANTopology(zones)
	view := lanDeviceViewContext{model: model, zones: zones, topology: topology, now: now}
	for _, entry := range orderedLANPolicies(model, zones) {
		if via, ok := topology.path(entry.Object.Interface, entry.Prefix); !ok || via != entry.Object.Via {
			view.invalid = append(view.invalid, entry)
		}
	}
	rows := make(map[string]lanViewRow)
	networks := registeredLANNetworks(model, zones)
	for _, zone := range zones {
		if zone.Role != "lan" && zone.Role != "transit" {
			continue
		}
		for _, raw := range zone.Sources {
			prefix := lanPrefix(raw)
			if prefix.Bits() < 32 {
				object := model.LAN[raw]
				if object.Type == "network" && object.Interface == zone.Interface {
					continue // already present in registeredLANNetworks
				}
				object.Type, object.Interface = "network", zone.Interface
				networks = append(networks, lanNetwork{raw, prefix, object})
				continue
			}
			addr := prefix.Addr().String()
			object := model.LAN[addr]
			if object.Type == "" {
				object.Type, object.Interface, object.Profile = "device", zone.Interface, model.Clients[addr]
			}
			rows[zone.Interface+"/"+addr] = view.device(observed[zone.Interface+"/"+addr], addr, zone.Interface, object, true)
		}
	}
	for id, object := range model.LAN {
		if object.Type != "network" {
			key := object.Interface + "/" + id
			rows[key] = view.device(observed[key], id, object.Interface, object, true)
		}
	}
	slices.SortFunc(networks, func(a, b lanNetwork) int {
		if a.Prefix.Bits() != b.Prefix.Bits() {
			return b.Prefix.Bits() - a.Prefix.Bits()
		}
		return strings.Compare(a.ID, b.ID)
	})
	for _, observation := range observed {
		key := observation.Interface + "/" + observation.IP
		if _, exists := rows[key]; !exists {
			rows[key] = view.device(observation, observation.IP, observation.Interface, lanObject{}, false)
		}
	}
	// Older counters can still show an enrolled client without L2 metadata.
	for ip := range traffic {
		if iface := ingressZoneFor(zones, ip); iface != "" {
			key := iface + "/" + ip
			if _, found := rows[key]; !found {
				rows[key] = view.device(lanObservation{}, ip, iface, lanObject{}, false)
			}
		}
	}
	for _, route := range topology.routes {
		id, iface := route.Gateway, route.Interface
		p := lanPrefix(id)
		key := iface + "/" + id
		if p.IsValid() && connectedLANPrefix(topology.interfaces[iface], p) {
			if _, exists := rows[key]; !exists {
				rows[key] = view.device(observed[key], id, iface, lanObject{Type: "router"}, false)
			}
		}
	}
	for key, row := range rows {
		ip, _ := netip.ParseAddr(row.ID)
		for _, network := range networks {
			if network.Object.Interface == row.Interface && network.Prefix.Contains(ip) {
				row.Network = network.ID
				break
			}
		}
		t := traffic[row.ID]
		if row.Interface != ingressZoneFor(zones, row.ID) {
			t = ingressClientTraffic{}
		}
		if t.Upload != nil {
			row.Upload = t.Upload.Bytes
		}
		if t.Download != nil {
			row.Download = t.Download.Bytes
		}
		rows[key] = row
	}
	for _, network := range networks {
		object := network.Object
		row := lanViewRow{ID: network.ID, Type: "network", Interface: object.Interface, Name: object.Name,
			Registered: true, Via: object.Via, Policy: object, Access: "allow", Profile: object.Profile}
		if via, ok := topology.path(object.Interface, network.Prefix); !ok || via != object.Via {
			row.Access = "route-missing"
		} else if object.Access == "block" {
			row.Access = "block"
		}
		for _, client := range rows {
			if client.Network == network.ID && client.Type != "network" {
				row.Active = row.Active || client.Active
				if client.Last > row.Last {
					row.Last, row.Activity = client.Last, client.Activity
				}
				row.Upload += client.Upload
				row.Download += client.Download
			}
		}
		rows[object.Interface+"/"+network.ID] = row
	}
	result := make([]lanViewRow, 0, len(rows))
	for _, row := range rows {
		result = append(result, row)
	}
	slices.SortFunc(result, func(a, b lanViewRow) int {
		return strings.Compare(a.Interface+"/"+a.ID, b.Interface+"/"+b.ID)
	})
	return result
}

type lanDeviceViewContext struct {
	model    Routes
	zones    []IngressZone
	topology lanTopology
	now      time.Time
	invalid  []lanNetwork
}

func (v lanDeviceViewContext) device(obs lanObservation, id, iface string, object lanObject, registered bool) lanViewRow {
	p := lanPrefix(id)
	local := connectedLANPrefix(v.topology.interfaces[iface], p)
	row := lanViewRow{ID: id, Interface: iface, Type: "remote", Name: object.Name, Via: object.Via, Policy: object,
		First: obs.First, Last: obs.Last, Active: recentLANActivity(obs.Last, v.now.Unix()), Activity: obs.activity, Registered: registered}
	if local {
		row.Type, row.MAC = "local", obs.LinkMAC
		row.Conflict = obs.Conflict || object.MAC != "" && obs.LinkMAC != "" && obs.LinkMAC != object.MAC
		if row.MAC == "" {
			row.MAC = object.MAC
		}
	}
	if object.Type == "router" || object.Type == "" && local && v.topology.isTransit(iface, id) {
		row.Type = "router"
	}
	if via, ok := v.topology.path(iface, p); ok {
		row.Via = via
	}
	if lanZoneCovers(v.zones, iface, p) {
		row.Access = "allow"
		row.Profile, row.ProfileSource = clientProfile(v.model, v.zones, id)
		// Registration moves an explicit per-IP assignment into the LAN
		// object. Keep inherited network and global policies inheritable.
		if row.Policy.Profile == "" && row.Type != "router" {
			row.Policy.Profile = v.model.Clients[id]
		}
		for _, entry := range v.invalid {
			if entry.Object.Interface == iface && entry.Prefix.Contains(p.Addr()) {
				row.Access = "route-missing"
				return row
			}
		}
		if local && row.Active && object.Type == "device" && object.MAC != "" && obs.LinkMAC != "" && obs.LinkMAC != object.MAC {
			row.Access = "mac-mismatch"
			return row
		}
		for _, item := range lanObjectChain(v.model, v.zones, p.Addr(), iface) {
			if item.Access != "" {
				row.Access = item.Access
				break
			}
		}
	}
	return row
}

func lanClientName(model Routes, address string) string {
	if name := model.LAN[address].Name; name != "" {
		return name
	}
	return address
}
