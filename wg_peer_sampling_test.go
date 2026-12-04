package main

import (
	"fmt"
	"testing"
)

func BenchmarkWGPeerAddresses(b *testing.B) {
	m := &wgServer{}
	for i := 0; i < 256; i++ {
		m.d.Clients = append(m.d.Clients, &WgClient{Pub: fmt.Sprintf("peer-%d", i), IP: fmt.Sprintf("10.2.0.%d", i)})
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		byKey := m.peerAddresses()
		if len(byKey) != 256 {
			b.Fatal(len(byKey))
		}
	}
}

func TestWGPeerAddressesSnapshot(t *testing.T) {
	m := &wgServer{}
	m.d.Clients = []*WgClient{{Pub: "first", IP: "10.1.0.2"}, {Pub: "second", IP: "10.1.0.3", Off: true}}
	before := m.peerAddresses()
	m.d.Clients[0].IP = "10.1.0.4"
	after := m.peerAddresses()
	if len(before) != 2 || before["first"] != "10.1.0.2" || after["first"] != "10.1.0.4" || after["second"] != "10.1.0.3" {
		t.Fatal("incorrect peer snapshot")
	}
}
