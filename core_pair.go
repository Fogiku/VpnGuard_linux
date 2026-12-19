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
	udp      bool
	stun     []string
	rtc      [2]bool
}

type pairEvidence struct {
	LANStarted   bool `json:"lanStarted"`
	WGStarted    bool `json:"wgStarted"`
	UDPRequested bool `json:"udpRequested"`
	STUNTargets  int  `json:"stunTargets"`
	LANWebRTC    bool `json:"lanWebRTC"`
	WGWebRTC     bool `json:"wgWebRTC"`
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

// Only a directly connected, authenticated panel may retrieve its own
// invitation. Reading it does not mark the device ready or start traffic.
func (m *pairManager) invitation(ip string, now time.Time) (string, string, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.current
	if p != nil && !p.running && now.Before(p.expires) {
		for i, peer := range p.peers {
			if peer == addr.Unmap().String() {
				return p.tickets[i], [2]string{"LAN", "WG"}[i], p.udp
			}
		}
	}
	return "", "", false
}

// Only the fixed service name is ever used by the browser. Restrict capture
// independently to public IPv4 answers observed by the gateway.
func stunTargets(ctx context.Context) []string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", "stun.cloudflare.com")
	var targets []string
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.Contains(targets, ip.String()) {
			targets = append(targets, ip.String())
			if len(targets) == 4 {
				break
			}
		}
	}
	return targets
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
	status, udp := m.participate(r.Header.Get("X-VG-Participant"), ip.Addr().Unmap().String(), time.Now(), r.Header.Get("X-VG-WebRTC") == "1")
	if status == "" {
		deny()
		return
	}
	panelapi.JSON(w, map[string]any{"state": status, "udp": udp})
}

func (m *pairManager) participate(ticket, ip string, now time.Time, rtc bool) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.current
	if p == nil || ticket == "" || !now.Before(p.expires) {
		return "", false
	}
	for i, key := range p.tickets {
		if key != ticket || p.peers[i] != ip {
			continue
		}
		p.seen[i] = now
		if !p.running {
			return "waiting", p.udp
		}
		if p.started[i] {
			return "used", false
		}
		p.started[i] = true
		p.rtc[i] = rtc
		return "start", p.udp && len(p.stun) > 0
	}
	return "", false
}

func (m *pairManager) create(base string, peers [2]string, revision string, now time.Time, udp bool, stun []string) (any, error) {
	u, err := url.Parse(base)
	if err != nil || len(base) > 300 || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || base != u.Scheme+"://"+u.Host || u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, errors.New("откройте панель по адресу шлюза, доступному обоим клиентам")
	}
	p := &pairSession{udp: udp, stun: stun, id: rand.Text(), tickets: [2]string{rand.Text(), rand.Text()}, peers: peers, revision: revision, expires: now.Add(3 * time.Minute)}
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
	return &pairEvidence{LANStarted: p.started[0], WGStarted: p.started[1], UDPRequested: p.udp, STUNTargets: len(p.stun), LANWebRTC: p.rtc[0], WGWebRTC: p.rtc[1]}
}

func (m *pairManager) admin(ctx context.Context, b map[string]json.RawMessage) (any, error) {
	if Sim {
		return nil, errors.New("для сравнения нужен работающий шлюз")
	}
	read := func(k string) string { var s string; _ = json.Unmarshal(b[k], &s); return s }
	action := read("action")
	if action == "mine" {
		ticket, role, udp := m.invitation(read("_directIP"), time.Now())
		return map[string]any{"ticket": ticket, "role": role, "udp": udp}, nil
	}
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
		udp := string(b["udp"]) == "true"
		var stun []string
		if udp {
			stun = stunTargets(ctx)
		}
		return m.create(read("_origin"), p.peers, t.Revision, time.Now(), udp, stun)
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
