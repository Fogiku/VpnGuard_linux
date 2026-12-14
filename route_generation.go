package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync/atomic"
	"time"
)

// Admission and rendering use the same policy generation. A metric sample may
// change the ranking, but cannot add a provider outside the effective policy.
type routeDecisions struct {
	controllers [2]adaptiveController
	resources   map[string]routeResource
	policies    map[string]ExitPolicy
	cache       [2]map[string]int
}

func newRouteDecisions(tcp, udp adaptiveController, resources map[string]routeResource, policies map[string]ExitPolicy) routeDecisions {
	return routeDecisions{controllers: [2]adaptiveController{tcp, udp}, resources: resources, policies: policies}
}
func (d *routeDecisions) mark(id string, udp bool) int {
	index := 0
	if udp {
		index = 1
	}
	cache := d.cache[index]
	if result, ok := cache[id]; ok {
		return result
	}
	if cache == nil {
		cache = make(map[string]int)
		d.cache[index] = cache
	}
	eff, _, _ := d.controllers[index].choose(id, d.policies[id])
	result := int(d.resources[eff].Mark)
	if result == 0 {
		result = int(d.resources["block"].Mark)
	}
	cache[id] = result
	return result
}

type routeInputs struct {
	reg      routeRegistry
	revision string
	owners   map[string]string
	exits    []compiledEgress
	geo      map[string]geoProof
	appGeo   map[string]map[string]geoProof
}

var routeStats struct {
	applied, skipped, stale atomic.Uint64
}

type routeApplyStats struct {
	Applied uint64 `json:"applied"`
	Skipped uint64 `json:"skipped"`
	Stale   uint64 `json:"stale"`
}

func routeStatistics() routeApplyStats {
	return routeApplyStats{routeStats.applied.Load(), routeStats.skipped.Load(), routeStats.stale.Load()}
}

var errStaleRoutePlan = errors.New("сетевой план устарел")

func staleRoutePlan(reason string) error {
	routeStats.stale.Add(1)
	return fmt.Errorf("%w: %s", errStaleRoutePlan, reason)
}
func routeOwners(clients []WgClient) map[string]string {
	owners := make(map[string]string, len(clients))
	for _, c := range clients {
		if !c.Off {
			owners[c.Pub] = c.IP
		}
	}
	return owners
}

// Called under applyMu and the route lease after DNS, nft preflight and
// conntrack inspection, immediately before the first kernel write.
func (p compiledRoutes) validateInputs() error {
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	if routeRevision(model) != p.inputs.revision || !maps.Equal(p.inputs.owners, routeOwners(wgMod.Clients())) {
		return staleRoutePlan("изменились политика или клиенты")
	}
	reg, err := resolveRouteRegistry(false)
	if err != nil {
		return err
	}
	if !slices.Equal(reg.active, p.inputs.reg.active) || !slices.Equal(reg.reserved, p.inputs.reg.reserved) {
		return staleRoutePlan("изменились назначения ресурсов")
	}
	return p.validateTransports()
}
func (p compiledRoutes) validateTransports() error {
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	byOwner := make(map[string]routeResource, len(p.inputs.reg.active))
	for _, r := range p.inputs.reg.active {
		byOwner[r.Owner] = r
	}
	now := time.Now()
	if !maps.Equal(p.inputs.geo, geoApproved(model.Global, now)) {
		return staleRoutePlan("изменилось подтверждение страны")
	}
	for country, approved := range p.inputs.appGeo {
		ids := make([]string, 0, len(approved))
		for id := range approved {
			ids = append(ids, id)
		}
		if !maps.Equal(approved, geoApproved(&GlobalEgressPolicy{Country: country, Mode: "geo", Order: ids}, now)) {
			return staleRoutePlan("изменилось подтверждение страны приложения")
		}
	}
	current, _, _ := snapshotRouteExits(model, byOwner, map[uint32]string{})
	if !slices.EqualFunc(current, p.inputs.exits, func(a, b compiledEgress) bool {
		return a.resource == b.resource && a.identity == b.identity && a.up == b.up &&
			(a.config == b.config || a.config != nil && b.config != nil && *a.config == *b.config)
	}) {
		return staleRoutePlan("изменились транспорт или доступность выхода")
	}
	return nil
}
