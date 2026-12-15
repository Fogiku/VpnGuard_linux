// Package routing defines persisted routing policy. The application-specific
// payload is supplied by the gateway. This model never invokes a system command.
package routing

import (
	"strings"
	"vpnguard/internal/dnsmodel"
)

type Rule struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Preset   string `json:"preset,omitempty"`
	Match    string `json:"match,omitempty"` // домены, адреса, сети и порты (udp:27000-27100) через запятую
	Exit     string `json:"exit"`
	Last     bool   `json:"last,omitempty"` // «всё остальное»
	Disabled bool   `json:"disabled,omitempty"`
}
type Profile struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Rules []Rule `json:"rules"`
}
type ExitPolicy struct {
	Reserve  string   `json:"reserve"`
	IfDown   string   `json:"ifDown"` // block | direct
	Reserves []string `json:"reserves,omitempty"`
	Adaptive bool     `json:"adaptive,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
}

func (p ExitPolicy) ReserveIDs() []string {
	if len(p.Reserves) > 0 {
		return p.Reserves
	}
	if p.Reserve != "" {
		return []string{p.Reserve}
	}
	return nil
}

type Model[A any] struct {
	Profiles     []Profile             `json:"profiles"`
	Clients      map[string]string     `json:"clients"`   // IP клиента → профиль
	Overrides    map[string][]Rule     `json:"overrides"` // IP клиента → правила поверх профиля
	Policy       map[string]ExitPolicy `json:"policy"`
	Global       *GlobalEgressPolicy   `json:"global,omitempty"`
	Services     map[string]Service    `json:"services,omitempty"`
	Applications map[string]A          `json:"applications,omitempty"`
	LAN          map[string]LANObject  `json:"lan,omitempty"`
}

func (rt Model[A]) ProfileOf(ip string) string {
	if p, ok := rt.Clients[ip]; ok {
		for _, x := range rt.Profiles {
			if x.ID == p {
				return p
			}
		}
	}
	if len(rt.Profiles) == 0 {
		return ""
	}
	return rt.Profiles[0].ID
}

type LANObject struct {
	Type      string             `json:"type"`
	Interface string             `json:"interface"`
	Name      string             `json:"name,omitempty"`
	Profile   string             `json:"profile,omitempty"`
	Access    string             `json:"access,omitempty"`
	MAC       string             `json:"mac,omitempty"`
	Via       string             `json:"via,omitempty"`
	Country   string             `json:"country,omitempty"`
	DNS       *dnsmodel.Resolver `json:"dns,omitempty"`
	DNSAccess string             `json:"dnsAccess,omitempty"`
}

type Service struct {
	RouteML         bool     `json:"routeML,omitempty"`
	CorrectFallback bool     `json:"correctFallback,omitempty"`
	LearnDPI        string   `json:"learnDpi,omitempty"`
	TemplateVersion string   `json:"templateVersion,omitempty"`
	Name            string   `json:"name"`
	Domains         []string `json:"domains,omitempty"`
	Addresses       []string `json:"addresses,omitempty"`
	Ports           []string `json:"ports,omitempty"`
}

func (model Model[A]) ActiveServiceIDs() map[string]struct{} {
	active := make(map[string]struct{}, min(len(model.Services), 64))
	add := func(rules []Rule) {
		for _, r := range rules {
			if id, ok := r.ServiceID(); ok && !r.Disabled {
				active[id] = struct{}{}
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

func (model Model[A]) ActiveServices() map[string]Service {
	ids := model.ActiveServiceIDs()
	active := make(map[string]Service, len(ids))
	for id := range ids {
		active[id] = model.Services[id]
	}
	return active
}

type GlobalEgressPolicy struct {
	Order    []string `json:"order"`
	Mode     string   `json:"mode"`
	IfDown   string   `json:"ifDown"`
	Country  string   `json:"country,omitempty"`
	AutoApps bool     `json:"autoApps,omitempty"`
}

func (g *GlobalEgressPolicy) UsesMetrics() bool {
	return g != nil && (g.Mode == "latency" || g.Mode == "stability")
}

func (g *GlobalEgressPolicy) Fallback() ExitPolicy {
	policy := ExitPolicy{IfDown: g.IfDown}
	if g.Mode != "manual" && len(g.Order) > 1 {
		policy.Reserves = g.Order[1:]
	}
	return policy
}

func (g *GlobalEgressPolicy) StrictGeo() bool { return g != nil && g.Mode == "geo" }
func (r Rule) ServiceID() (string, bool) {
	return strings.CutPrefix(strings.TrimSpace(r.Match), "service:")
}
