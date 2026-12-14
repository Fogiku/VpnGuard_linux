package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"maps"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"vpnguard/internal/work"
)

type dnsEntry struct {
	Source    string
	Addresses map[string]time.Time
	Until     time.Time
	Seen      time.Time
}
type dnsEngine struct {
	private                map[string]*peerDNSCache
	rawScopes              rawDNSScopes
	serviceModel           Routes
	serviceZones           []IngressZone
	policyRevision         string
	capacityFailures       uint64
	queriesByName          work.KeyedFlight[dnsQueryKey, error]
	flowNames              map[string]dnsEntry
	videoHosts             map[string]time.Time
	peers                  map[dnsPeerKey]*dnsPeerStats
	mu                     sync.Mutex
	entries                map[string]dnsEntry
	serviceNames           serviceDomains
	applicationNames       map[string]bool
	autoApplications       bool
	tracked                map[string]time.Time
	retry                  map[string]time.Time
	now                    func() time.Time
	exchange               func([]byte) ([]byte, error)
	queries, failures      uint64
	refused                uint64
	droppedUDP, droppedTCP uint64
	generation             uint64
	lastError              string
}

var routingDNS *dnsEngine

func newDNSEngine(exchange func([]byte) ([]byte, error)) *dnsEngine {
	return &dnsEngine{entries: map[string]dnsEntry{}, tracked: map[string]time.Time{}, retry: map[string]time.Time{}, now: time.Now, exchange: exchange}
}
func dnsName(name string) string        { return strings.ToLower(strings.TrimSuffix(name, ".")) }
func dnsMatches(name, root string) bool { return name == root || strings.HasSuffix(name, "."+root) }
func (e *dnsEngine) watchedLocked(name string) bool {
	return e.serviceNames.matches(name) || e.sharedOnlyLocked(name)
}
func (e *dnsEngine) sharedOnlyLocked(name string) bool {
	if e.applicationNames[name] {
		return true
	}
	for root := range e.tracked {
		if dnsMatches(name, root) {
			return true
		}
	}
	return false
}

func (e *dnsEngine) applicationNameLocked(name string) bool {
	return e.applicationNames[name] || e.autoApplications && observableApplication(name) != ""
}

func dnsRequest(name string) ([]byte, error) {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, err
	}
	var id [2]byte
	if _, err = rand.Read(id[:]); err != nil {
		return nil, err
	}
	return (&dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
}
func dnsQuestion(packet []byte, response bool) (dnsmessage.Message, error) {
	var m dnsmessage.Message
	if len(packet) > 65535 || len(packet) < 12 {
		return m, fmt.Errorf("неверный размер DNS")
	}
	var p dnsmessage.Parser
	header, err := p.Start(packet)
	if err != nil {
		return m, err
	}
	if header.Truncated && response {
		questions, err := p.AllQuestions()
		if err != nil {
			return m, err
		}
		m = dnsmessage.Message{Header: header, Questions: questions}
	} else {
		if err := m.Unpack(packet); err != nil {
			return m, err
		}
	}
	if m.Response != response || m.OpCode != 0 || len(m.Questions) != 1 || m.Questions[0].Class != dnsmessage.ClassINET {
		return m, fmt.Errorf("нужен один обычный DNS-запрос IN")
	}
	return m, nil
}
func sameDNSQuestion(a, b dnsmessage.Question) bool {
	return dnsName(a.Name.String()) == dnsName(b.Name.String()) && a.Type == b.Type && a.Class == b.Class
}

// Учитываем только A из answer и цепочку CNAME, начинающуюся с вопроса.
// Не используем glue/additional, неподтверждённые имена и адреса с TTL=0.
func dnsAddresses(m dnsmessage.Message, now time.Time) (map[string]time.Time, time.Time) {
	addresses := map[string]time.Time{}
	until := now
	if m.Truncated || (m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError) || len(m.Questions) != 1 || m.Questions[0].Type != dnsmessage.TypeA {
		return addresses, until
	}
	name := dnsName(m.Questions[0].Name.String())
	pathTTL := uint32(3600)
	visited := map[string]bool{}
	// NXDOMAIN can carry a CNAME, but never establishes an address.
	for hop := 0; m.RCode == dnsmessage.RCodeSuccess && hop < 16; hop++ {
		if visited[name] {
			break
		}
		visited[name] = true
		var next string
		nextTTL := pathTTL
		for _, r := range m.Answers {
			if r.Header.Class != dnsmessage.ClassINET || dnsName(r.Header.Name.String()) != name {
				continue
			}
			switch body := r.Body.(type) {
			case *dnsmessage.CNAMEResource:
				next = dnsName(body.CNAME.String())
				nextTTL = min(nextTTL, r.Header.TTL)
			case *dnsmessage.AResource:
				ttl := min(pathTTL, r.Header.TTL)
				if ttl == 0 || len(addresses) > 64 {
					continue
				}
				ip := net.IP(body.A[:])
				if ip.IsUnspecified() || ip.IsMulticast() || ip.Equal(net.IPv4bcast) {
					continue
				}
				expiry := now.Add(time.Duration(ttl) * time.Second)
				key := ip.String()
				if old, ok := addresses[key]; !ok || expiry.Before(old) {
					addresses[key] = expiry
				}
			}
		}
		if next == "" {
			break
		}
		name, pathTTL = next, nextTTL
	}
	for _, expiry := range addresses {
		if until.Equal(now) || expiry.Before(until) {
			until = expiry
		}
	}
	if len(addresses) == 0 {
		for _, r := range m.Authorities {
			if soa, ok := r.Body.(*dnsmessage.SOAResource); ok && r.Header.Class == dnsmessage.ClassINET {
				zone := dnsName(r.Header.Name.String())
				if zone != "" && !dnsMatches(dnsName(m.Questions[0].Name.String()), zone) {
					continue
				}
				ttl := min(r.Header.TTL, soa.MinTTL, uint32(60))
				expiry := now.Add(time.Duration(ttl) * time.Second)
				if until.Equal(now) || expiry.Before(until) {
					until = expiry
				}
			}
		}
	}
	return addresses, until
}

func (e *dnsEngine) learn(m dnsmessage.Message, generation uint64, source string) bool {
	if len(m.Questions) != 1 || m.Questions[0].Type != dnsmessage.TypeA || m.Truncated || (m.RCode != 0 && m.RCode != dnsmessage.RCodeNameError) {
		return false
	}
	name := dnsName(m.Questions[0].Name.String())
	now := e.now()
	addresses, until := dnsAddresses(m, now)
	collectFlows := cfgBool("flows.enabled", false)
	e.mu.Lock()
	defer e.mu.Unlock()
	if generation != e.generation {
		return false
	}
	// A refused reply must not publish classification hints for a client
	// that never received the addresses.
	if e.watchedLocked(name) {
		if !e.storeLocked(e.entries, 512, name, dnsEntry{Addresses: addresses, Until: until, Seen: now, Source: source}) {
			return false
		}
		delete(e.retry, name)
	}
	if collectFlows && len(addresses) > 0 {
		if e.flowNames == nil {
			e.flowNames = make(map[string]dnsEntry)
		}
		if _, found := e.flowNames[name]; !found && len(e.flowNames) >= 512 {
			var oldest string
			for key, entry := range e.flowNames {
				if oldest == "" || entry.Seen.Before(e.flowNames[oldest].Seen) {
					oldest = key
				}
			}
			delete(e.flowNames, oldest)
		}
		observed := make(map[string]time.Time)
		for ip, expiry := range addresses {
			if len(observed) < 64 {
				observed[ip] = expiry
			}
		}
		for ip, expiry := range e.flowNames[name].Addresses {
			if old, ok := observed[ip]; expiry.After(now) && expiry.After(old) && (ok || len(observed) < 64) {
				observed[ip] = expiry
			}
		}
		e.flowNames[name] = dnsEntry{Addresses: observed, Seen: now}
	}
	return true
}
func (e *dnsEngine) query(name string) error {
	e.mu.Lock()
	generation := e.generation
	e.mu.Unlock()
	return e.queriesByName.Do(dnsQueryKey{name, generation}, func() error { return e.queryOnce(name, generation) })
}
func (e *dnsEngine) queryOnce(name string, generation uint64) error {
	packet, err := dnsRequest(name)
	if err == nil {
		var reply []byte
		reply, err = e.exchange(packet)
		if err == nil {
			var m dnsmessage.Message
			m, err = dnsQuestion(reply, true)
			request, _ := dnsQuestion(packet, false)
			if err == nil && (m.ID != request.ID || !sameDNSQuestion(m.Questions[0], request.Questions[0]) || m.Truncated) {
				err = fmt.Errorf("DNS-ответ не соответствует запросу")
			}
			if err == nil && m.RCode != 0 && m.RCode != dnsmessage.RCodeNameError {
				err = fmt.Errorf("DNS вернул код %d", m.RCode)
			}
			if err == nil {
				if !e.learn(m, generation, "Обновление шлюзом") {
					err = errDNSCapacity
				}
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.queries++
	// A completed request belongs to the resolver and policy that started
	// it. Never install a backoff or clear errors for a newer generation.
	if generation != e.generation {
		return fmt.Errorf("настройки DNS изменились во время запроса")
	}
	if err != nil {
		e.failures++
		e.lastError = err.Error()
		e.retry[name] = e.now().Add(5 * time.Second)
	} else {
		e.lastError = ""
		if entry := e.entries[name]; !entry.Until.After(e.now()) {
			e.retry[name] = e.now().Add(5 * time.Second)
		}
	}
	return err
}

// A live subdomain answer does not establish that the root still resolves.
func (e *dnsEngine) lookupCoverage(name string) ([]string, bool) {
	name = dnsName(name)
	if !reDomain.MatchString(name) {
		return nil, false
	}
	now := e.now()
	e.mu.Lock()
	_, known := e.tracked[name]
	if !known && len(e.tracked) >= 256 {
		e.lastError = "лимит 256 доменов маршрутизации"
		e.mu.Unlock()
		return nil, false
	}
	e.tracked[name] = now
	fresh := e.entries[name].Until.After(now) || e.retry[name].After(now)
	e.mu.Unlock()
	if !fresh {
		_ = e.query(name)
	}
	now = e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	set := map[string]bool{}
	root := false
	for key, entry := range e.entries {
		if dnsMatches(key, name) {
			for ip, expiry := range entry.Addresses {
				if expiry.After(now) {
					set[ip] = true
					root = root || key == name
				}
			}
		}
	}
	ips := make([]string, 0, len(set))
	for ip := range set {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return ips, root
}

// Keep discovered CDN names separate from configured routing roots. A name
// can contribute addresses only while a matching route is being watched.
func (e *dnsEngine) rememberVideoHosts(names []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if e.videoHosts == nil {
		e.videoHosts = make(map[string]time.Time)
	}
	e.expireVideoHostsLocked(now)
	for _, name := range names {
		if len(name) > 253 || !videoRouteHost.MatchString(name) {
			continue
		}
		if _, ok := e.videoHosts[name]; !ok && len(e.videoHosts) >= 16 {
			continue
		}
		e.videoHosts[name] = now.Add(6 * time.Hour)
	}
}

func (e *dnsEngine) expireVideoHostsLocked(now time.Time) {
	for name, until := range e.videoHosts {
		if !until.After(now) {
			delete(e.videoHosts, name)
			if _, tracked := e.tracked[name]; !tracked {
				delete(e.retry, name)
			}
		}
	}
}

func (e *dnsEngine) refresh() {
	now := e.now()
	e.mu.Lock()
	var roots []string
	for name, seen := range e.tracked {
		if now.Sub(seen) > 15*time.Minute {
			delete(e.tracked, name)
			delete(e.retry, name)
			continue
		}
		if !e.entries[name].Until.After(now) && !e.retry[name].After(now) {
			roots = append(roots, name)
		}
	}
	e.expireVideoHostsLocked(now)
	for name := range e.videoHosts {
		// Back off unmapped or unavailable cluster aliases instead of
		// retrying them at the five-second refresh interval.
		if next := e.retry[name]; !next.IsZero() && !e.entries[name].Until.After(now) && now.Before(next.Add(4*time.Minute+55*time.Second)) {
			continue
		}
		if _, explicit := e.tracked[name]; !explicit && e.watchedLocked(name) && !e.entries[name].Until.After(now) && !e.retry[name].After(now) {
			roots = append(roots, name)
		}
	}
	changed := false
	for name, entry := range e.entries {
		for _, expiry := range entry.Addresses {
			if !expiry.After(now) {
				entry.Addresses = maps.Clone(entry.Addresses)
				maps.DeleteFunc(entry.Addresses, func(_ string, t time.Time) bool { return !t.After(now) })
				e.entries[name] = entry
				if e.watchedLocked(name) {
					changed = true
				}
				break
			}
		}
		if len(entry.Addresses) == 0 && now.Sub(entry.Seen) > time.Hour {
			delete(e.entries, name)
		}
	}
	for ip, cache := range e.private {
		for host, entry := range cache.entries {
			for _, expiry := range entry.Addresses {
				if !expiry.After(now) {
					live := maps.Clone(entry.Addresses)
					maps.DeleteFunc(live, func(_ string, t time.Time) bool { return !t.After(now) })
					entry.Addresses = live
					cache.entries[host] = entry
					changed = true
					break
				}
			}
			if len(entry.Addresses) == 0 {
				delete(cache.entries, host)
			}
		}
		if len(cache.entries) == 0 {
			delete(e.private, ip)
		}
	}
	e.mu.Unlock()
	if changed && routeAgentRunning && !routesStarting.Load() {
		applySoon("DNS: истёк TTL")
	}
	changed = false
	for _, name := range roots {
		if workers.Context().Err() != nil {
			return
		}
		_ = e.query(name)
		changed = true
	}
	if changed && routeAgentRunning && !routesStarting.Load() {
		applySoon("DNS: обновление адресов и TTL")
	}
}

func validDNSUpstream(value string) bool {
	host, port, err := net.SplitHostPort(value)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	p, err := strconv.Atoi(port)
	return err == nil && p > 0 && p <= 65535 && strconv.Itoa(p) == port && ip != nil && ip.To4() != nil && !strings.Contains(host, ":") && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast) && !(ip.IsLoopback() && (p == 5353 || p == 15353))
}

// Используем DNS systemd-resolved, сохраняя выбор DNS MeduzaVPN и провайдера.
func exchangeDNS(packet []byte) ([]byte, error) {
	settings, err := currentSecureDNS()
	if err != nil {
		return nil, err
	}
	if settings.Default != nil {
		return exchangeSecureDNS(packet, *settings.Default)
	}

	upstream := cfg("dns.upstream", "127.0.0.53:53")
	if !validDNSUpstream(upstream) {
		return nil, fmt.Errorf("нужен IPv4-адрес DNS и числовой порт; петля к прокси запрещена")
	}
	request, err := dnsQuestion(packet, false)
	if err != nil {
		return nil, err
	}
	binding, err := selectedDNSBinding(cfg("dns.egress", ""), upstream)
	if err != nil {
		return nil, err
	}
	if Sim {
		return simulateDNS(request)
	}

	query := append([]byte(nil), packet...)
	var nonce [2]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	copy(query[:2], nonce[:])
	dialer, err := dnsUpstreamDialer(binding)
	if err != nil {
		return nil, err
	}
	c, err := dialer.Dial("udp4", upstream)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, err = c.Write(query)
	reply := make([]byte, 65535)
	var n int
	if err == nil {
		n, err = c.Read(reply)
	}
	c.Close()
	if err != nil {
		return nil, err
	}
	reply = reply[:n]
	validate := func(data []byte) (dnsmessage.Message, error) {
		m, err := dnsQuestion(data, true)
		if err == nil && (m.ID != binary.BigEndian.Uint16(nonce[:]) || !sameDNSQuestion(m.Questions[0], request.Questions[0])) {
			err = fmt.Errorf("DNS-ответ не соответствует запросу")
		}
		return m, err
	}
	m, err := validate(reply)
	if err != nil {
		return nil, err
	}
	if m.Truncated {
		c, err = dialer.Dial("tcp4", upstream)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(query)))
		_, err = c.Write(append(size[:], query...))
		if err == nil {
			_, err = io.ReadFull(c, size[:])
		}
		if err != nil {
			return nil, err
		}
		n = int(binary.BigEndian.Uint16(size[:]))
		if n < 12 {
			return nil, fmt.Errorf("неполный TCP DNS-ответ")
		}
		reply = make([]byte, n)
		if _, err = io.ReadFull(c, reply); err != nil {
			return nil, err
		}
		if m, err = validate(reply); err != nil || m.Truncated {
			return nil, fmt.Errorf("неполный или неверный TCP DNS-ответ")
		}
	}
	binary.BigEndian.PutUint16(reply[:2], request.ID)
	return reply, nil
}

func simulateDNS(request dnsmessage.Message) ([]byte, error) {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true, RecursionDesired: request.RecursionDesired}, Questions: request.Questions}
	if request.Questions[0].Type == dnsmessage.TypeA {
		for _, value := range S.Resolve(dnsName(request.Questions[0].Name.String())) {
			if ip := net.ParseIP(value).To4(); ip != nil {
				var a [4]byte
				copy(a[:], ip)
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: request.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: a}})
			}
		}
	}
	return m.Pack()
}
