package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const geoValidity = 45 * time.Second

var geoCountry = regexp.MustCompile(`^[A-Z]{2}$`)

type geoEndpoint struct {
	url  string
	addr string
}

type geoProof struct {
	Country string
	Iface   string
	Index   int
	Source  geoEndpoint
	Until   time.Time
}

var geoEvidence struct {
	sync.Mutex
	epoch uint64
	rows  map[string]geoProof
}

func (g *GlobalEgressPolicy) strictGeo() bool { return g != nil && g.Mode == "geo" }

func configuredGeoEndpoint() (geoEndpoint, error) {
	raw := os.Getenv("VPNGUARD_GEO_ENDPOINT")
	ip, err := netip.ParseAddr(os.Getenv("VPNGUARD_GEO_IPV4"))
	u, invalidURL := url.Parse(raw)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || invalidURL != nil ||
		u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return geoEndpoint{}, errors.New("настройте HTTPS endpoint и IPv4 проверяющего сервиса")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return geoEndpoint{u.String(), net.JoinHostPort(ip.String(), port)}, nil
}

func geoApproved(g *GlobalEgressPolicy, now time.Time) map[string]geoProof {
	if !g.strictGeo() {
		return nil
	}
	endpoint, err := configuredGeoEndpoint()
	if err != nil {
		return nil
	}
	geoEvidence.Lock()
	defer geoEvidence.Unlock()
	result := make(map[string]geoProof)
	for _, id := range g.Order {
		proof := geoEvidence.rows[id]
		link, err := net.InterfaceByName(proof.Iface)
		if proof.Source == endpoint && proof.Country == g.Country && now.Before(proof.Until) &&
			err == nil && link.Index == proof.Index {
			result[id] = proof
		}
	}
	return result
}

func geoGateRules(proofs map[string]geoProof, resources map[string]routeResource,
	available egressSnapshot, interfaces map[string]string) string {
	var lines strings.Builder
	keys := make([]string, 0, len(proofs))
	for id := range proofs {
		keys = append(keys, id)
	}
	slices.Sort(keys)
	for _, id := range keys {
		proof := proofs[id]
		r, assigned := resources[id]
		if assigned && r.Mark != 0 && available[id].up && interfaces[id] == proof.Iface {
			fmt.Fprintf(&lines, "    meta mark 0x%x oifname %q meta oif %d meta time < %q return\n",
				r.Mark, proof.Iface, proof.Index, proof.Until.Local().Format(time.DateTime))
		}
	}
	return lines.String()
}

func queryGeoCountry(ctx context.Context, endpoint geoEndpoint, binding dnsEgressBinding) (string, error) {
	dialer, err := dnsUpstreamDialer(binding)
	if err != nil {
		return "", err
	}
	transport := &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", endpoint.addr)
		}}
	client := http.Client{Timeout: 4 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var report struct{ Country, IP string }
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err == nil && len(data) <= 4096 && resp.StatusCode == http.StatusOK && json.Unmarshal(data, &report) == nil {
		ip, ipErr := netip.ParseAddr(report.IP)
		if geoCountry.MatchString(report.Country) && ipErr == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			return report.Country, nil
		}
	}
	return "", errors.New("ответ проверки страны не прошёл валидацию")
}

func collectGeoEvidence(ctx context.Context) {
	rtMu.Lock()
	model := rt
	policy, exitPolicy, applications := model.Global, model.Policy, model.Applications
	rtMu.Unlock()
	endpoint, err := configuredGeoEndpoint()
	appGeo := applicationGeoEnabled(applications) || lanGeoEnabled(model)
	if !policy.strictGeo() && !appGeo || err != nil || routesStarting.Load() || requireNoNetplanChange() != nil {
		return
	}
	resources, err := currentRouteResources()
	if err != nil {
		return
	}
	geoEvidence.Lock()
	epoch := geoEvidence.epoch
	geoEvidence.Unlock()
	found := make(map[string]geoProof)
	queue := make(chan routeResource, len(resources))
	for _, r := range resources {
		if (appGeo || slices.Contains(policy.Order, r.Owner)) && !exitPolicy[r.Owner].Disabled {
			queue <- r
		}
	}
	close(queue)
	var mu sync.Mutex
	var group sync.WaitGroup
	for i := 0; i < min(4, len(queue)); i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for r := range queue {
				p := findEgress(r.Owner)
				if p == nil || !p.Ready() || ctx.Err() != nil {
					continue
				}
				e := p.Exit()
				if e == nil || e.Block || !extraIfaceName.MatchString(e.Iface) || e.Iface == "lo" {
					continue
				}
				link, err := net.InterfaceByName(e.Iface)
				if err != nil {
					continue
				}
				observed := time.Now()
				country, err := queryGeoCountry(ctx, endpoint, dnsEgressBinding{iface: e.Iface, mark: r.Mark})
				if err == nil {
					mu.Lock()
					found[r.Owner] = geoProof{country, e.Iface, link.Index, endpoint, observed.Add(geoValidity)}
					mu.Unlock()
				}
			}
		}()
	}
	group.Wait()
	geoEvidence.Lock()
	if geoEvidence.epoch == epoch {
		geoEvidence.rows = found
	}
	geoEvidence.Unlock()
	applySoonWithHistory("обновилась проверка страны выходов", false)
}

func startGeoEvidence(ctx context.Context) {
	if Sim {
		return
	}
	Subscribe(func(event, id string) {
		if event == "exit.changed" {
			geoEvidence.Lock()
			geoEvidence.epoch++
			delete(geoEvidence.rows, id)
			geoEvidence.Unlock()
		}
	})
	workers.Go(func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				collectGeoEvidence(ctx)
			}
		}
	})
}
