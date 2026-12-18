package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"vpnguard/internal/panelapi"
)

// One short-lived rendezvous per panel server. The admin owns the capture
// request and its context. Participants cannot initiate a capture or read data.
type pairManager struct {
	mu      sync.Mutex
	current *pairSession
}
type pairSession struct {
	id       string
	peers    [2]string
	tickets  [2]string
	seen     [2]time.Time
	expires  time.Time
	running  bool
	started  [2]bool
	revision string
}

type pairEvidence struct {
	LANStarted bool `json:"lanStarted"`
	WGStarted  bool `json:"wgStarted"`
}

func (p *pairSession) ready(now time.Time, i int) bool {
	return !p.seen[i].IsZero() && now.Sub(p.seen[i]) < 3*time.Second
}

func (p *pairSession) validate(t pathTopology, model Routes, peers []WgClient) error {
	lan, wg := p.peers[0], p.peers[1]
	invalid := errors.New("выберите действующих клиентов LAN и WireGuard одного профиля и обновите страницу при изменении настроек")
	if t.WG == "" || lan == wg || t.Revision != p.revision {
		return invalid
	}
	for i, iface := range []string{ingressZoneFor(t.Zones, lan), t.WG} {
		role, family := t.source(pathObservation{Source: p.peers[i], Ingress: iface})
		if family != 4 || role != [2]string{"lan", "wg"}[i] {
			return invalid
		}
	}
	if !slices.ContainsFunc(peers, func(c WgClient) bool { return !c.Off && c.IP == wg }) {
		return invalid
	}
	profile := lanProfile(model, t.Zones, lan)
	if profile == "" || profile != lanProfile(model, t.Zones, wg) || !slices.ContainsFunc(model.Profiles, func(v Profile) bool { return v.ID == profile }) {
		return invalid
	}
	return nil
}

func (m *pairManager) join(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	deny := func() {
		http.Error(w, "Недействительная ссылка или другой адрес клиента", http.StatusForbidden)
	}
	if r.Method != "POST" || r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" {
		deny()
		return
	}
	ip, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		deny()
		return
	}
	status := m.touch(r.Header.Get("X-VG-Participant"), ip.Addr().Unmap().String(), time.Now())
	if status == "" {
		deny()
		return
	}
	panelapi.JSON(w, map[string]string{"state": status})
}

func (m *pairManager) touch(ticket, ip string, now time.Time) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.current
	if p == nil || ticket == "" || !now.Before(p.expires) {
		return ""
	}
	for i, key := range p.tickets {
		if key != ticket || p.peers[i] != ip {
			continue
		}
		p.seen[i] = now
		if !p.running {
			return "waiting"
		}
		if p.started[i] {
			return "used"
		}
		p.started[i] = true
		return "start"
	}
	return ""
}

func (m *pairManager) create(base string, peers [2]string, revision string, now time.Time) (any, error) {
	u, err := url.Parse(base)
	if err != nil || len(base) > 300 || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || base != u.Scheme+"://"+u.Host || u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, errors.New("откройте панель по адресу шлюза, доступному обоим клиентам")
	}
	p := &pairSession{id: rand.Text(), tickets: [2]string{rand.Text(), rand.Text()}, peers: peers, revision: revision, expires: now.Add(3 * time.Minute)}
	m.mu.Lock()
	if m.current != nil && now.Before(m.current.expires) {
		m.mu.Unlock()
		return nil, errors.New("уже есть активная проверка, закройте её или дождитесь истечения трёх минут")
	}
	m.current = p
	m.mu.Unlock()
	links := make([]map[string]string, 2)
	for i, key := range p.tickets {
		link := base + "/core-join.html#" + key
		links[i] = map[string]string{"url": link, "qr": qrImage(link)}
	}
	return map[string]any{"id": p.id, "links": links}, nil
}

func (m *pairManager) finish(p *pairSession) *pairEvidence {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current == p {
		m.current = nil
	}
	return &pairEvidence{p.started[0], p.started[1]}
}

func (m *pairManager) admin(ctx context.Context, b map[string]json.RawMessage) (any, error) {
	if Sim {
		return nil, errors.New("для сравнения нужен работающий шлюз")
	}
	read := func(k string) string { var s string; _ = json.Unmarshal(b[k], &s); return s }
	action := read("action")
	if action == "create" {
		model := pathModel()
		t, err := currentPathTopology(model)
		if err != nil {
			return nil, errors.New("не удалось проверить настройки входов")
		}
		p := pairSession{peers: [2]string{read("lan"), read("wg")}, revision: t.Revision}
		if err := p.validate(t, model, wgMod.Clients()); err != nil {
			return nil, err
		}
		return m.create(read("_origin"), p.peers, t.Revision, time.Now())
	}
	now := time.Now()
	m.mu.Lock()
	p := m.current
	if p == nil || p.id != read("id") || !now.Before(p.expires) || p.running {
		m.mu.Unlock()
		return nil, errors.New("сеанс завершён или истёк, создайте новые ссылки")
	}
	lan, wg := p.ready(now, 0), p.ready(now, 1)
	switch action {
	case "cancel":
		m.current = nil
		m.mu.Unlock()
		return true, nil
	case "status":
		m.mu.Unlock()
		return map[string]bool{"lan": lan, "wg": wg}, nil
	case "run":
		if lan && wg {
			m.mu.Unlock()
			return collectReport(ctx, func(parent context.Context, report *coreReport) {
				// Signal participants only after reserving the collector.
				m.mu.Lock()
				now := time.Now()
				if m.current != p || !now.Before(p.expires) || !p.ready(now, 0) || !p.ready(now, 1) {
					if m.current == p {
						m.current = nil
					}
					m.mu.Unlock()
					report.ClientPaths = &clientPathReport{Status: "changed"}
					report.Pair = &pairEvidence{}
					return
				}
				p.running = true
				p.expires = now.Add(15 * time.Second)
				m.mu.Unlock()
				report.ClientPaths = measureClientPaths(parent, p)
				report.Pair = m.finish(p)
			})
		}
	}
	m.mu.Unlock()
	return nil, errors.New("оба клиента должны быть на связи")
}
