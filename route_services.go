package main

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// Services belong to the route revision. The shared flow catalogue supplies
// templates only. Updating a classifier must not silently change a live exit.
type routeService struct {
	Name      string   `json:"name"`
	Domains   []string `json:"domains,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Ports     []string `json:"ports,omitempty"`
}

func serviceTemplates() map[string]routeService {
	custom, _ := parseFlowCatalog(cfg("flows.catalog", ""))
	out := map[string]routeService{}
	add := func(key, name string) {
		id := fmt.Sprintf("svc-%x", sha256.Sum256([]byte(strings.ToLower(name))))[:20]
		s := out[id]
		if s.Name == "" || name < s.Name {
			s.Name = name
		}
		s.Domains = append(s.Domains, strings.TrimPrefix(key, "domain:"))
		out[id] = s
	}
	for key, name := range builtinFlowRules {
		if custom[key] == "" {
			add(key, name)
		}
	}
	for key, name := range custom {
		add(key, name)
	}
	for id, s := range out {
		slices.Sort(s.Domains)
		if strings.EqualFold(s.Name, "Telegram") {
			s.Addresses = strings.Split(presets["tg"][1], ", ")
		}
		out[id] = s
	}
	return out
}

func serviceID(r Rule) (string, bool) {
	return strings.CutPrefix(strings.TrimSpace(r.Match), "service:")
}

func validateServices(services map[string]routeService) error {
	names := map[string]bool{}
	total := 0
	for id, s := range services {
		name := strings.ToLower(strings.TrimSpace(s.Name))
		if !egressIDPattern.MatchString(id) || name == "" || len(s.Name) > 160 || strings.IndexFunc(s.Name, unicode.IsControl) >= 0 || names[name] {
			return fmt.Errorf("приложение %q: проверьте ID и уникальность названия", s.Name)
		}
		names[name] = true
		if len(s.Domains)+len(s.Addresses) == 0 {
			return fmt.Errorf("%s: добавьте домен, IPv4 или сеть", s.Name)
		}
		total += len(s.Domains) + len(s.Addresses) + len(s.Ports)
		if len(services) > 128 || total > 4096 || len(s.Ports) > 64 {
			return fmt.Errorf("допустимо до 128 приложений, 4096 условий и 64 диапазонов портов на приложение")
		}
		for _, d := range s.Domains {
			host := strings.TrimPrefix(d, "full:")
			if len(host) > 253 || !reDomain.MatchString(host) {
				return fmt.Errorf("%s: неверный домен %q", s.Name, d)
			}
			for _, label := range strings.Split(host, ".") {
				if !flowDomainLabel.MatchString(label) {
					return fmt.Errorf("%s: неверный домен %q", s.Name, d)
				}
			}
		}
		for _, a := range s.Addresses {
			ip, _ := netip.ParseAddr(a)
			prefix, _ := netip.ParsePrefix(a)
			if !ip.Is4() && (!prefix.Addr().Is4() || prefix.Masked() != prefix) {
				return fmt.Errorf("%s: нужен IPv4 или адрес сети CIDR без битов хоста, получено %q", s.Name, a)
			}
		}
		for _, p := range s.Ports {
			if !rePort.MatchString(p) {
				return fmt.Errorf("%s: нужен порт вида tcp:443 или udp:27000-27100", s.Name)
			}
			if _, _, err := parseMatch(p, false); err != nil {
				return fmt.Errorf("%s: %w", s.Name, err)
			}
		}
	}
	return nil
}

func (model Routes) condition(r Rule) string {
	if id, ok := serviceID(r); ok {
		s := model.Services[id]
		return strings.Join(slices.Concat(s.Domains, s.Addresses, s.Ports), ", ")
	}
	return matchText(r)
}

func (model Routes) activeServices() map[string]routeService {
	active := map[string]routeService{}
	add := func(rules []Rule) {
		for _, r := range rules {
			if id, ok := serviceID(r); ok && !r.Disabled {
				active[id] = model.Services[id]
			}
		}
	}
	for _, p := range model.Profiles {
		add(p.Rules)
	}
	for _, rules := range model.Overrides {
		add(rules)
	}
	return active
}

// Deliberately passive. A single template may contain hundreds of regional
// domains. Do not query all of them during a route transaction or bypass the
// normal DNS proxy's validation, TTL and apply-before-reply behaviour.
type serviceDomains map[string]bool

func (d serviceDomains) matches(host string) bool {
	if len(d) == 0 {
		return false
	}
	if d["full:"+host] {
		return true
	}
	for host != "" {
		if d[host] {
			return true
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return false
}

func (e *dnsEngine) watchServices(model Routes) {
	names := serviceDomains{}
	for _, s := range model.activeServices() {
		for _, d := range s.Domains {
			names[d] = true
		}
	}
	e.mu.Lock()
	e.serviceNames = names
	e.mu.Unlock()
}

func serviceAnswers(s routeService) map[string][]string {
	e := routingDNS
	if e == nil || len(s.Domains) == 0 || !cfgBool("dns.enabled", true) {
		return nil
	}
	names := serviceDomains{}
	for _, d := range s.Domains {
		names[d] = true
	}
	answers := map[string][]string{}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for host, entry := range e.entries {
		if !names.matches(host) {
			continue
		}
		for ip, expiry := range entry.Addresses {
			if expiry.After(now) {
				answers[host] = append(answers[host], ip)
			}
		}
		slices.Sort(answers[host])
	}
	return answers
}

func (s routeService) resolve() (addresses, ports, missing []string) {
	addresses, ports, _ = parseMatch(strings.Join(slices.Concat(s.Addresses, s.Ports), ", "), false)
	answers := serviceAnswers(s)
	for _, ips := range answers {
		addresses = append(addresses, ips...)
	}
	if len(s.Domains) > 0 && len(answers) == 0 {
		missing = []string{s.Name + " — нет действующих ответов DNS шлюза"}
	}
	slices.Sort(addresses)
	return slices.Compact(addresses), ports, missing
}
