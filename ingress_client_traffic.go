package main

import (
	"encoding/json"
	"net/netip"
	"time"
)

type ingressClientTraffic struct {
	Upload, Download       *packetTotals
	UploadBPS, DownloadBPS *float64
	Last                   int64
	remaining              *int64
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
				Expires *int64        `json:"expires"`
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
		if expiry := entry.Element.Expires; entry.Element.Counter.Packets > 0 && expiry != nil && *expiry >= 0 && *expiry <= lanSetSeconds && (row.remaining == nil || *expiry > *row.remaining) {
			row.remaining = expiry
		}
		if set.Name == ingressUploadSet {
			row.Upload = entry.Element.Counter
		} else {
			row.Download = entry.Element.Counter
		}
		rows[ip.String()] = row
	}
}

// nft reports remaining seconds for our 15-minute dynamic sets.
// Never turn an old non-zero cumulative total into a new packet.
const lanSetSeconds = 15 * 60

func updateClientTraffic(previous, view ruleCountView) {
	for ip, current := range view.Clients {
		old := previous.Clients[ip]
		current.UploadBPS = zapretRate(previous, view, old.Upload, current.Upload)
		current.DownloadBPS = zapretRate(previous, view, old.Download, current.Download)
		if current.remaining != nil {
			current.Last = view.At - lanSetSeconds + *current.remaining
		}
		if previous.Revision == view.Revision && previous.At <= view.At {
			current.Last = max(current.Last, old.Last)
		}
		if current.UploadBPS != nil && *current.UploadBPS > 0 || current.DownloadBPS != nil && *current.DownloadBPS > 0 {
			current.Last = view.At
		}
		view.Clients[ip] = current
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
