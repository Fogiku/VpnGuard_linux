package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

type dnsModule struct {
	base
	stop        func()
	address     string
	clients     map[string]*dnsClientListener
	clientError string
}

var dnsMod = &dnsModule{}

func init()                                { Register(dnsMod) }
func (m *dnsModule) ID() string            { return "dns" }
func (m *dnsModule) Name() string          { return "DNS" }
func (m *dnsModule) Color() string         { return "#49b8e8" }
func (m *dnsModule) Order() int            { return 15 }
func (m *dnsModule) Period() time.Duration { return 10 * time.Second }
func dnsAddress() string {
	port := cfg("dns.loopbackPort", "")
	if port != "5353" && port != "15353" {
		port = "5353"
		if Sim {
			port = "15353"
		}
	}
	return "127.0.0.1:" + port
}

func initDNS() {
	routingDNS = newDNSEngine(exchangeDNS)
	workers.Every(5*time.Second, 5*time.Second, func() {
		if cfgBool("dns.enabled", true) && !routesStarting.Load() {
			routingDNS.refresh()
		}
	})
}
func (m *dnsModule) closeListeners() {
	m.tk.Lock()
	defer m.tk.Unlock()
	if m.stop != nil {
		m.stop()
		m.stop = nil
	}
	m.publishClients(map[string]*dnsClientListener{}, nil)
}
func (m *dnsModule) Tick() { m.TickContext(context.Background()) }
func (m *dnsModule) TickContext(ctx context.Context) {
	m.tk.Lock()
	defer m.tk.Unlock()
	if ctx.Err() != nil {
		return
	}
	m.tickLocked()
}
func dnsApplyAnswer() error {
	if routesStarting.Load() {
		return fmt.Errorf("маршруты ещё запускаются")
	}
	err := Apply("DNS: обновление адресов по ответу")
	if errors.Is(err, errRoutePending) {
		return pendingDNSCovered()
	}
	return err
}
func (m *dnsModule) tickLocked() {
	if routingDNS == nil {
		m.setSt(-1, false, "Не запущен", "")
		return
	}
	if !cfgBool("dns.enabled", true) {
		if m.stop != nil {
			m.stop()
			m.stop = nil
		}
		m.publishClients(map[string]*dnsClientListener{}, nil)
		m.clientError = ""
		m.setSt(-1, false, "Выключен", "")
		return
	}
	if m.stop == nil {
		stop, err := startDNSListener(dnsAddress(), routingDNS, dnsApplyAnswer)
		if err != nil {
			m.setSt(1, false, "Не удалось открыть DNS", err.Error())
			return
		}
		m.stop, m.address = stop, dnsAddress()
	}
	settings, clientErr := readDNSClientSettings(nil)
	if clientErr == nil {
		var plans []dnsClientPlan
		plans, clientErr = settings.plans(Sim)
		if clientErr == nil {
			if Sim {
				plans = nil
			}
			var staged map[string]*dnsClientListener
			staged, clientErr = m.prepareClients(plans)
			if clientErr == nil {
				m.publishClients(staged, plans)
			}
		}
	}
	m.clientError = ""
	if clientErr != nil {
		m.clientError = clientErr.Error()
	}
	routingDNS.mu.Lock()
	lastError := routingDNS.lastError
	count := len(routingDNS.entries)
	capacityFailures := routingDNS.capacityFailures
	privateClients, privateNames := len(routingDNS.private), 0
	for _, cache := range routingDNS.private {
		privateNames += len(cache.entries)
	}
	drops := fmt.Sprintf("%d / %d", routingDNS.droppedUDP, routingDNS.droppedTCP)
	routingDNS.mu.Unlock()
	level, state := 0, "DNS работает"
	if lastError != "" {
		level, state = 1, "Ошибка обновления DNS"
	}
	if m.clientError != "" {
		level, state, lastError = 1, "Не готов DNS для клиентов", m.clientError
	}
	m.setSt(level, true, state, lastError, [2]string{"Отказано из-за нагрузки UDP / TCP", drops}, [2]string{"UDP/TCP", m.address}, [2]string{"Кэш", fmt.Sprintf("%d / 512", count)}, [2]string{"Частный DNS · клиенты / имена", fmt.Sprintf("%d / %d", privateClients, privateNames)}, [2]string{"Отказы из-за лимита адресов", fmt.Sprint(capacityFailures)}, [2]string{"IPv6", "AAAA отклоняется; IPv6-маршрутизация не управляется"})
}
func (m *dnsModule) Fields() []Field {
	return []Field{
		fb("dns.loopbackPort", "Порт DNS на loopback", "select", strings.TrimPrefix(dnsAddress(), "127.0.0.1:"), "15353 освобождает порт 5353 для mDNS/WebRTC. DNS клиентов LAN и WG продолжает слушать порт 53.", Opt{"5353", "5353"}, Opt{"15353", "15353"}),
		fb("dns.enabled", "DNS и TTL-кэш", "bool", "true", "Общий выключатель локального и клиентского DNS. Отключение остановит DNS для использующих его клиентов."),
		fb("dns.upstream", "Вышестоящий DNS (IPv4:порт)", "text", "127.0.0.53:53", "По умолчанию системный resolved с настройками MeduzaVPN/провайдера. Кэш обновляет IPv4-адреса доменов в правилах; AAAA локальный прокси отклоняет."),
		fb("dns.secureResolvers", "DoH / DoT и политики клиентов", "textarea", "", "Объект JSON с default и clients. Нужны адрес резолвера, имя сертификата и явный выход. Формат приведён в документации."),
		fb("dns.egress", "Выход вышестоящего DNS", "text", "", "ID выхода для UDP и TCP DNS. Пусто — системная маршрутизация. Если указать выход, нужен внешний IPv4 DNS. При отказе запроса через другой выход не будет."),
		fb("dns.serveWG", "DNS для WireGuard-клиентов", "bool", "false", "Адрес сервера WG, порт 53. Запросы принимаются только через WG-интерфейс из его подсети."),
		fb("dns.zapretPublic", "Публичный DNS через DNS шлюза для zapret2", "bool", "false", "Запросы WG-клиентов к публичным DNS Google и Cloudflare по TCP/UDP 53 с маршрутом zapret2 обслуживает DNS шлюза. Требуется DNS для WireGuard-клиентов."),
		fb("dns.allowLAN", "Разрешённые LAN-подсети", "textarea", "", "Частные IPv4-подсети через запятую. Требуются для включения DNS на LAN-адресе."),
		fb("dns.lanAddress", "LAN-адрес DNS", "text", "", "Частный IPv4 этого ПК. Пусто — DNS для LAN выключен; служба привязывается к интерфейсу этого адреса."),
	}
}
func (m *dnsModule) Set(key, value string) error {
	if key == "dns.secureResolvers" {
		if _, err := decodeSecureDNS(value); err != nil {
			return err
		}
		m.tk.Lock()
		defer m.tk.Unlock()
		if err := setCfg(key, strings.TrimSpace(value)); err != nil {
			return err
		}
		if routingDNS != nil {
			routingDNS.mu.Lock()
			routingDNS.changeResolverLocked()
			routingDNS.mu.Unlock()
		}
		if routeAgentRunning {
			applySoon("DNS: изменение защищённых резолверов")
		}
		return nil
	}
	if key == "dns.zapretPublic" {
		if value != "true" && value != "false" {
			return fmt.Errorf("нужно логическое значение")
		}
		if err := setCfg(key, value); err != nil {
			return err
		}
		if routeAgentRunning {
			applySoon("DNS: публичный DNS клиентов zapret2")
		}
		return nil
	}
	if key == "dns.loopbackPort" {
		if value != "5353" && value != "15353" {
			return fmt.Errorf("допустимые порты: 5353 и 15353")
		}
		m.tk.Lock()
		defer m.tk.Unlock()
		addr := "127.0.0.1:" + value
		if m.stop == nil || m.address == addr {
			return setCfg(key, value)
		}
		stop, err := startDNSListener(addr, routingDNS, dnsApplyAnswer)
		if err != nil {
			return err
		}
		if err = setCfg(key, value); err != nil {
			stop()
			return err
		}
		m.stop()
		m.stop, m.address = stop, addr
		return nil
	}
	if key != "dns.enabled" && key != "dns.upstream" && key != "dns.egress" && key != "dns.serveWG" && key != "dns.allowLAN" && key != "dns.lanAddress" {
		return errNoField
	}
	value = strings.TrimSpace(value)
	m.tk.Lock()
	defer m.tk.Unlock()
	id, upstream := cfg("dns.egress", ""), cfg("dns.upstream", "127.0.0.53:53")
	switch key {
	case "dns.egress":
		id = value
	case "dns.upstream":
		upstream = value
	}
	if err := validateDNSBinding(id, upstream); err != nil {
		return err
	}
	settings, err := readDNSClientSettings(map[string]string{key: value})
	if err != nil {
		return err
	}
	if key == "dns.allowLAN" {
		value = settings.LANText
	}
	plans, err := settings.plans(Sim)
	if err != nil {
		return err
	}
	if Sim {
		plans = nil
	}
	var staged map[string]*dnsClientListener
	if routingDNS != nil {
		staged, err = m.prepareClients(plans)
		if err != nil {
			return err
		}
	}
	if err := setCfg(key, value); err != nil {
		m.discardClients(staged)
		return err
	}
	if routingDNS != nil {
		m.publishClients(staged, plans)
		m.clientError = ""
		m.tickLocked()
	}
	if routingDNS != nil && (key == "dns.enabled" || key == "dns.upstream" || key == "dns.egress") {
		routingDNS.mu.Lock()
		routingDNS.changeResolverLocked()
		routingDNS.mu.Unlock()
	}
	if routeAgentRunning && (key == "dns.enabled" || key == "dns.upstream" || key == "dns.egress" || key == "dns.serveWG") {
		applySoon("DNS: изменение настроек")
	}
	return nil
}
func (m *dnsModule) Actions() []Action {
	actions := []Action{{ID: "compare-address", Title: "Сверить адрес клиента с правилом", Args: []Field{{Key: "name", Title: "Домен", Type: "text"}, {Key: "ip", Title: "IPv4 на клиенте", Type: "text"}, {Key: "rule", Title: "Правило", Type: "select"}, {Key: "client", Title: "Адрес DNS-клиента (необязательно)", Type: "text"}}}, {ID: "lookup", Title: "Проверить локальный DNS", Args: []Field{{Key: "name", Title: "Домен", Type: "text", Value: "example.com"}}}}
	if wgEnabled() {
		actions = append(actions, Action{ID: "wg-profiles", Title: "DNS шлюза в экспортируемых WG-профилях"})
	}
	return actions
}
func (m *dnsModule) Do(id string, args map[string]string) (string, error) {
	if id == "compare-address" {
		return compareDNSAddress(args)
	}
	if id == "wg-profiles" {
		m.tk.Lock()
		defer m.tk.Unlock()
		settings, err := readDNSClientSettings(nil)
		if err != nil {
			return "", err
		}
		if !settings.Enabled || !settings.WG || !Sim && (m.clientError != "" || m.clients[net.JoinHostPort(settings.WGAddress, "53")+"@"+settings.WGInterface] == nil) {
			return "", fmt.Errorf("сначала включите и проверьте DNS для WireGuard")
		}
		if err := setCfg("wg.dns", settings.WGAddress); err != nil {
			return "", err
		}
		Decide("INFO", "DNS: экспортируемые WG-профили используют %s; существующие подключения не изменялись", settings.WGAddress)
		return "В экспортируемых WG-профилях DNS = " + settings.WGAddress + ". На уже подключённых устройствах обновите строку DNS или импортируйте профиль заново.", nil
	}
	if id != "lookup" {
		return "", errNoField
	}
	name := dnsName(strings.TrimSpace(args["name"]))
	if !reDomain.MatchString(name) {
		return "", fmt.Errorf("нужен домен без схемы и пути")
	}
	addresses, err := lookupLocalDNS(context.Background(), name)
	if err != nil {
		return "", err
	}
	var rows []string
	for ip, expiry := range addresses {
		rows = append(rows, fmt.Sprintf("%s (TTL до %d с)", ip, max(0, int(time.Until(expiry).Seconds()))))
	}
	sort.Strings(rows)
	if len(rows) == 0 {
		return name + ": IPv4-ответов с положительным TTL нет", nil
	}
	return name + " → " + strings.Join(rows, ", "), nil
}
func lookupLocalDNS(ctx context.Context, name string) (map[string]time.Time, error) {
	packet, err := dnsRequest(name)
	if err != nil {
		return nil, err
	}
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", dnsAddress())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(packet)))
	if _, err = c.Write(append(size[:], packet...)); err != nil {
		return nil, err
	}
	if _, err = io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, int(binary.BigEndian.Uint16(size[:])))
	if _, err = io.ReadFull(c, reply); err != nil {
		return nil, err
	}
	message, err := dnsQuestion(reply, true)
	if err != nil {
		return nil, err
	}
	if message.RCode != 0 {
		return nil, fmt.Errorf("DNS вернул код %d", message.RCode)
	}
	addresses, _ := dnsAddresses(message, time.Now())
	return addresses, nil
}

func (m *dnsModule) Metrics() map[string]float64 {
	if routingDNS == nil {
		return nil
	}
	routingDNS.mu.Lock()
	defer routingDNS.mu.Unlock()
	return map[string]float64{"private_clients": float64(len(routingDNS.private)), "capacity_failures": float64(routingDNS.capacityFailures), "cache_entries": float64(len(routingDNS.entries)), "queries": float64(routingDNS.queries), "errors": float64(routingDNS.failures), "refused": float64(routingDNS.refused), "udp_overload": float64(routingDNS.droppedUDP), "tcp_overload": float64(routingDNS.droppedTCP)}
}
func (m *dnsModule) Tables() []Table {
	if routingDNS == nil {
		return nil
	}
	clients := m.clientStatus()
	listenerRows := [][]string{{"Локальный", dnsAddress(), "loopback", "127.0.0.0/8"}}
	for _, listener := range clients["listeners"].([]dnsClientPlan) {
		listenerRows = append(listenerRows, []string{listener.Kind, listener.Address, listener.Interface, listener.Sources})
	}
	routingDNS.mu.Lock()
	defer routingDNS.mu.Unlock()
	now := routingDNS.now()
	var names []string
	for name := range routingDNS.entries {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 100 {
		names = names[:100]
	}
	var rows [][]string
	for _, name := range names {
		entry := routingDNS.entries[name]
		var values []string
		ttl := 3600
		for ip, expiry := range entry.Addresses {
			if expiry.After(now) {
				values = append(values, ip)
				ttl = min(ttl, int(expiry.Sub(now).Seconds()))
			}
		}
		sort.Strings(values)
		if len(values) == 0 {
			ttl = max(0, int(entry.Until.Sub(now).Seconds()))
		}
		rows = append(rows, []string{name, strings.Join(values, ", "), fmt.Sprint(ttl), entry.Source, entry.Seen.UTC().Format("2006-01-02 15:04:05")})
	}
	note := "Доступ из LAN разрешён для перечисленных подсетей. Запросы AAAA отклоняются."
	if profile, ok := clients["wgProfileDNS"].(string); ok {
		note += " DNS в экспортируемых WG-профилях — " + profile + ". Для уже импортированных профилей обновите строку DNS на устройствах."
	}
	return []Table{{Title: "Доступ к DNS", Cols: []string{"Вход", "UDP/TCP", "Интерфейс", "Разрешённые источники"}, Rows: listenerRows, Note: note}, {Title: "TTL-кэш маршрутизации · первые 100 имён", Cols: []string{"Домен", "IPv4", "Осталось, с", "Последний ответ", "Получен, UTC"}, Rows: rows, Note: "Кэш хранится в памяти: только A из совпадающих с запросом ответов для доменов правил и их поддоменов, до 512 имён и 64 адресов на имя. Записи с TTL=0 не удерживаются. Самостоятельной DNSSEC-валидации нет."}, routingDNS.peerTable()}
}

func dnsErrorReply(packet []byte, code dnsmessage.RCode) []byte {
	var request dnsmessage.Message
	_ = request.Unpack(packet)
	id := request.ID
	if len(packet) >= 2 {
		id = binary.BigEndian.Uint16(packet[:2])
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, Response: true, RecursionDesired: request.RecursionDesired, RecursionAvailable: true, RCode: code}, Questions: request.Questions}
	if len(m.Questions) > 1 {
		m.Questions = nil
	}
	reply, _ := m.Pack()
	return reply
}
func (e *dnsEngine) servePeerOn(packet []byte, apply func() error, peer net.IP, iface string) []byte {
	generation := e.queryGeneration()
	settings, err := currentSecureDNS()
	if err != nil {
		return dnsErrorReply(packet, dnsmessage.RCodeServerFailure)
	}
	resolver, configured := settings.Clients[peer.String()]
	access, country := "", ""
	if iface != "" {
		rtMu.Lock()
		model := rt
		rtMu.Unlock()
		if len(model.LAN) != 0 {
			zones, err := configuredIngress()
			if err != nil {
				return dnsErrorReply(packet, dnsmessage.RCodeServerFailure)
			}
			chain := lanObjectChain(model, zones, lanPrefix(peer.String()).Addr(), iface)
			resolver, configured, access, country = chooseLANDNS(chain, resolver, configured)
		}
	}
	if access == "block" {
		return dnsErrorReply(packet, dnsmessage.RCodeRefused)
	}
	if country != "" {
		if !configured && settings.Default != nil {
			resolver, configured = *settings.Default, true
		}
		if !configured || !lanDNSCountry(resolver, country) {
			return dnsErrorReply(packet, dnsmessage.RCodeServerFailure)
		}
	}
	if configured {
		return e.serveWithResolver(packet, apply, func(packet []byte) ([]byte, error) {
			return exchangeSecureDNS(packet, resolver)
		}, &peerDNSContext{ip: peer.String(), iface: iface, resolver: resolver}, generation)
	}
	return e.serveWithResolver(packet, apply, e.exchange, nil, generation)
}

func (e *dnsEngine) queryGeneration() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.generation
}

func (e *dnsEngine) serveWithResolver(packet []byte, apply func() error, exchange func([]byte) ([]byte, error), peer *peerDNSContext, generation uint64) []byte {
	request, err := dnsQuestion(packet, false)
	if err != nil {
		return dnsErrorReply(packet, dnsmessage.RCodeFormatError)
	}
	q := request.Questions[0]
	if q.Type == dnsmessage.TypeAAAA || q.Type == 251 || q.Type == 252 || q.Type == 255 {
		e.mu.Lock()
		e.refused++
		e.mu.Unlock()
		return dnsErrorReply(packet, dnsmessage.RCodeRefused)
	}
	host := dnsName(q.Name.String())
	if peer != nil {
		e.mu.Lock()
		blocked := generation != e.generation || e.peerBlockedLocked(*peer, host)
		bindOwner := !blocked && peer.iface == "" && e.privateServiceLocked(*peer, host)
		e.mu.Unlock()
		if bindOwner {
			for _, client := range wgMod.Clients() {
				if client.IP == peer.ip && !client.Off {
					peer.owner = client.Pub
					break
				}
			}
		}
		if blocked {
			return dnsErrorReply(packet, dnsmessage.RCodeServerFailure)
		}
	}
	reply, err := exchange(packet)
	e.mu.Lock()
	e.queries++
	if err != nil && generation == e.generation {
		e.failures++
		e.lastError = err.Error()
	}
	e.mu.Unlock()
	if err != nil {
		return dnsErrorReply(packet, dnsmessage.RCodeServerFailure)
	}
	m, err := dnsQuestion(reply, true)
	if err != nil || m.ID != request.ID || !sameDNSQuestion(m.Questions[0], q) || m.Truncated {
		return dnsErrorReply(packet, dnsmessage.RCodeServerFailure)
	}
	e.mu.Lock()
	valid := generation == e.generation
	watched := e.watchedLocked(host)
	if peer != nil {
		valid = valid && !e.peerBlockedLocked(*peer, host)
		watched = e.privateServiceLocked(*peer, host)
	}
	e.mu.Unlock()
	fail := func() []byte { return dnsErrorReply(packet, dnsmessage.RCodeServerFailure) }
	if !valid {
		return fail()
	}
	if q.Type == dnsmessage.TypeA && (m.RCode == 0 || m.RCode == dnsmessage.RCodeNameError) {
		if watched {
			// Do not advertise a longer TTL than the coverage retained locally.
			repack := false
			for i, r := range m.Answers {
				if r.Header.TTL > 3600 {
					m.Answers[i].Header.TTL = 3600
					repack = true
				}
			}
			if repack {
				reply, err = m.Pack()
				if err != nil {
					return fail()
				}
			}
		}
		if peer == nil {
			if !e.learn(m, generation, "Запрос через DNS-прокси") {
				return fail()
			}
		} else if watched {
			zones, err := configuredIngress()
			if err != nil || apply == nil || !peer.validSource(zones, wgMod.Clients()) {
				return fail()
			}
			now := e.now()
			addresses, until := dnsAddresses(m, now)
			if !e.learnPrivate(*peer, host, dnsEntry{Addresses: addresses, Until: until, Seen: now}, generation) {
				return fail()
			}
		}
		if watched && apply != nil {
			if err := apply(); err != nil {
				return fail()
			}
		}
		e.mu.Lock()
		valid = generation == e.generation
		e.mu.Unlock()
		if !valid {
			return fail()
		}
	}
	return reply
}

func startDNSListener(address string, e *dnsEngine, apply func() error) (func(), error) {
	udpAddress, err := net.ResolveUDPAddr("udp4", address)
	if err != nil || !udpAddress.IP.IsLoopback() {
		return nil, fmt.Errorf("DNS разрешён только на loopback")
	}
	return startDNSListenerWithAccess(address, "", "", newDNSAccessPolicy(func(ip net.IP) bool { return ip.IsLoopback() }), e, apply)
}
func startDNSListenerWithAccess(address, iface, kind string, policy *dnsAccessPolicy, e *dnsEngine, apply func() error) (func(), error) {
	udpAddress, err := net.ResolveUDPAddr("udp4", address)
	if err != nil || udpAddress.IP.To4() == nil || !udpAddress.IP.IsLoopback() && (!privateIPv4(udpAddress.IP) || iface == "") || policy == nil {
		return nil, fmt.Errorf("DNS: нужен loopback либо частный IPv4 с привязкой к интерфейсу и ACL")
	}
	config, err := dnsListenConfig(iface)
	if err != nil {
		return nil, err
	}
	packet, err := config.ListenPacket(workers.Context(), "udp4", address)
	if err != nil {
		return nil, err
	}
	udp, ok := packet.(*net.UDPConn)
	if !ok {
		packet.Close()
		return nil, fmt.Errorf("DNS UDP: неподдерживаемый сокет")
	}
	tcp, err := config.Listen(workers.Context(), "tcp4", address)
	if err != nil {
		udp.Close()
		return nil, err
	}
	udpSlots := dnsBudget{capacity: 24, perIP: 8}
	tcpSlots := dnsBudget{capacity: 8, perIP: 2}
	done := make(chan struct{})
	var once sync.Once
	workers.Go(func() {
		for {
			buffer := make([]byte, 4097)
			n, peer, err := udp.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			if n > 4096 {
				continue
			}
			if !policy.allows(peer.IP) {
				continue
			}
			packet := buffer[:n]
			if udpSlots.acquire(peer.IP) {
				workers.Go(func() {
					defer udpSlots.release(peer.IP)
					if !policy.allows(peer.IP) {
						return
					}
					dnsIface := ""
					if kind == "LAN" {
						dnsIface = iface
					}
					reply := e.servePeerOn(packet, apply, peer.IP, dnsIface)
					if len(reply) > 512 {
						request, _ := dnsQuestion(packet, false)
						short := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, RecursionDesired: request.RecursionDesired, RecursionAvailable: true, Truncated: true}, Questions: request.Questions}
						reply, _ = short.Pack()
					}
					select {
					case <-done:
						return
					default:
					}
					if policy.allows(peer.IP) {
						if n, err := udp.WriteToUDP(reply, peer); err == nil && n == len(reply) {
							e.sentDNS(kind, peer.IP.String(), false, reply)
						}
					}
				})
			} else {
				e.mu.Lock()
				e.droppedUDP++
				e.mu.Unlock()
			}
		}
	})
	workers.Go(func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			peer, ok := c.RemoteAddr().(*net.TCPAddr)
			if !ok || !policy.allows(peer.IP) {
				c.Close()
				continue
			}
			if tcpSlots.acquire(peer.IP) {
				workers.Go(func() {
					defer c.Close()
					defer tcpSlots.release(peer.IP)
					stop := context.AfterFunc(workers.Context(), func() { c.Close() })
					defer stop()
					end := time.Now().Add(20 * time.Second)
					deadline := func() time.Time {
						d := time.Now().Add(3 * time.Second)
						if d.After(end) {
							return end
						}
						return d
					}
					for queries := 0; queries < 64 && time.Now().Before(end); queries++ {
						_ = c.SetReadDeadline(deadline())
						var size [2]byte
						if _, err := io.ReadFull(c, size[:]); err != nil {
							return
						}
						n := int(binary.BigEndian.Uint16(size[:]))
						if n < 12 || n > 4096 {
							return
						}
						packet := make([]byte, n)
						if _, err := io.ReadFull(c, packet); err != nil {
							return
						}
						select {
						case <-done:
							return
						default:
						}
						if !policy.allows(peer.IP) {
							return
						}
						dnsIface := ""
						if kind == "LAN" {
							dnsIface = iface
						}
						reply := e.servePeerOn(packet, apply, peer.IP, dnsIface)
						select {
						case <-done:
							return
						default:
						}
						if !policy.allows(peer.IP) {
							return
						}
						binary.BigEndian.PutUint16(size[:], uint16(len(reply)))
						_ = c.SetWriteDeadline(deadline())
						if written, err := c.Write(append(size[:], reply...)); err != nil || written != len(reply)+2 {
							return
						}
						e.sentDNS(kind, peer.IP.String(), true, reply)
					}
				})
			} else {
				e.mu.Lock()
				e.droppedTCP++
				e.mu.Unlock()
				c.Close()
			}
		}
	})
	return func() { once.Do(func() { close(done); _ = udp.Close(); _ = tcp.Close() }) }, nil
}
