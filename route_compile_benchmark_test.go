package main

import (
	"fmt"
	"testing"
)

func BenchmarkCompileRoutePolicy(b *testing.B) {
	setup(b)
	old := Mods
	b.Cleanup(func() { Mods = old })
	model := defaultRoutes()
	model.Profiles[0].Rules = []Rule{
		{ID: "one", Exit: "meduza", Match: "198.18.0.0/16"},
		{ID: "two", Exit: "awg", Match: "udp:2000-2100"},
		{ID: "three", Exit: "direct", Match: "192.0.2.0/24"},
		{ID: "last", Exit: "block", Last: true},
	}
	clients := make([]WgClient, 64)
	for i := range clients {
		clients[i].IP = fmt.Sprintf("10.253.0.%d", i+2)
		clients[i].Pub = fmt.Sprintf("synthetic-peer-%d", i+2)
	}
	for i := range clients {
		if i%2 == 0 {
			model.Overrides[clients[i].IP] = []Rule{{ID: "local", Exit: "direct", Match: "192.0.2.0/24"}}
		}
	}
	reg := routeRegistry{active: legacyRouteResources(), reserved: legacyRouteResources()}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = compileRouteModel(reg, model, clients)
	}
}
