package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPairSelectionAndSession(t *testing.T) {
	const lan, wg = "192.168.9.9", "10.1.1.2"
	topo := pathTopology{Zones: []IngressZone{{Interface: "privateLAN", Role: "lan", Sources: []string{"192.168.9.0/24"}}}, WG: "privateWG", Subnet: "10.1.1.0/24", Revision: "v1"}
	model := Routes{Profiles: []Profile{{ID: "one"}, {ID: "two"}}, Clients: map[string]string{wg: "one"}}
	peers := []WgClient{{IP: wg}}
	p := pairSession{peers: [2]string{lan, wg}, revision: "v1"}
	if err := p.validate(topo, model, peers); err != nil {
		t.Fatal(err)
	}
	model.Clients[wg] = "two"
	if p.validate(topo, model, peers) == nil {
		t.Fatal("different profiles")
	}
	model.Clients[wg] = "one"
	if p.validate(topo, model, nil) == nil || p.validate(topo, model, []WgClient{{IP: wg, Off: true}}) == nil {
		t.Fatal("unknown peer")
	}
	topo.Revision = "v2"
	if p.validate(topo, model, peers) == nil {
		t.Fatal("obsolete revision")
	}
	var m pairManager
	now := time.Now()
	if _, err := m.create("http://localhost", p.peers, "v1", now); err == nil {
		t.Fatal("local origin")
	}
	result, err := m.create("http://192.168.9.1:8765", p.peers, "v1", now)
	if err != nil {
		t.Fatal(err)
	}
	s := m.current
	raw, _ := json.Marshal(result)
	if !strings.Contains(string(raw), "data:image/svg+xml") || !strings.Contains(string(raw), "#"+s.tickets[1]) || s.tickets[0] == s.tickets[1] || s.id == s.tickets[0] {
		t.Fatal("links")
	}
	if _, err := m.create("http://192.168.9.1", p.peers, "v1", now); err == nil {
		t.Fatal("concurrent replacement")
	}
	call := func(ip, token string, forwarded bool) int {
		req := httptest.NewRequest("POST", "/core-join", nil)
		req.RemoteAddr = ip + ":4321"
		req.Header.Set("X-VG-Participant", token)
		if forwarded {
			req.Header.Set("X-Forwarded-For", lan)
		}
		w := httptest.NewRecorder()
		m.join(w, req)
		if strings.Contains(w.Body.String(), lan) || strings.Contains(w.Body.String(), s.id) {
			t.Fatal("participant leaked admin data")
		}
		return w.Code
	}
	if call(lan, s.tickets[1], false) != 403 || call(lan, s.id, false) != 403 || call(lan, s.tickets[0], true) != 403 || call(lan, s.tickets[0], false) != 200 {
		t.Fatal("wrong participant boundary")
	}
	args := map[string]json.RawMessage{"action": json.RawMessage(`"run"`), "id": json.RawMessage(`"` + s.id + `"`)}
	if _, err := m.admin(t.Context(), args); err == nil || s.running {
		t.Fatal("started before both browsers ready")
	}
	if m.touch(s.tickets[1], wg, now) != "waiting" || !s.ready(now, 1) || s.ready(now.Add(4*time.Second), 1) {
		t.Fatal("presence TTL")
	}
	s.running = true
	if m.touch(s.tickets[0], lan, now) != "start" || m.touch(s.tickets[0], lan, now) != "used" || m.touch(s.tickets[1], wg, s.expires) != "" {
		t.Fatal("ticket replay")
	}
	evidence := m.finish(s)
	if !evidence.LANStarted || evidence.WGStarted || call(lan, s.tickets[0], false) != 403 {
		t.Fatal("cleanup")
	}
}
