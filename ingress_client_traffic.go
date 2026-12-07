package main

import (
	"encoding/json"
	"net/netip"
	"time"
)

type ingressClientTraffic struct {
	Upload, Download       *packetTotals
	UploadBPS, DownloadBPS *float64
	Active                 bool
}

type ingressCounterElements struct {
	Family   string            `json:"family"`
	Table    string            `json:"table"`
	Name     string            `json:"name"`
	Elements []json.RawMessage `json:"elem"`
}

func parseIngressClientElements(set *ingressCounterElements, rows map[string]ingressClientTraffic) {
	if set == nil || set.Family != "inet" || set.Table != "vpnguard" ||
		set.Name != ingressUploadSet && set.Name != ingressDownloadSet {
		return
	}
	for _, raw := range set.Elements {
		var entry struct {
			Element *struct {
				Value   string        `json:"val"`
				Counter *packetTotals `json:"counter"`
			} `json:"elem"`
		}
		if json.Unmarshal(raw, &entry) != nil || entry.Element == nil || entry.Element.Counter == nil {
			continue
		}
		ip, err := netip.ParseAddr(entry.Element.Value)
		if err != nil || !ip.Is4() {
			continue
		}
		row := rows[ip.String()]
		if set.Name == ingressUploadSet {
			row.Upload = entry.Element.Counter
		} else {
			row.Download = entry.Element.Counter
		}
		rows[ip.String()] = row
	}
}

func currentIngressTraffic(now time.Time) map[string]ingressClientTraffic {
	networkTelemetry.Lock()
	defer networkTelemetry.Unlock()
	view := networkTelemetry.Counters
	if view.Error != "" || view.Revision != routeCounterRevision.Load() || view.At > now.Unix()+2 || now.Unix()-view.At > 25 {
		return nil
	}
	return view.Clients // Snapshots are replaced under the mutex.
}
