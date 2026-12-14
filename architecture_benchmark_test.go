package main

import (
	"fmt"
	"net"
	"slices"
	"testing"
	"time"
)

// A full cache with eight CDN suffix matches, including the tracked root.
// All answers are live, so no external network or resolver is required.
func BenchmarkDNSCoverage512(b *testing.B) {
	now := time.Unix(100000, 0)
	e := newDNSEngine(nil)
	e.now = func() time.Time { return now }
	for i := range 512 {
		name := fmt.Sprintf("n%d.unrelated.test", i)
		if i == 0 {
			name = "cdn.test"
		} else if i%64 == 0 {
			name = fmt.Sprintf("n%d.cdn.test", i)
		}
		e.entries[name] = dnsEntry{Until: now.Add(time.Hour), Addresses: map[string]time.Time{fmt.Sprintf("192.0.2.%d", i/64+1): now.Add(time.Hour)}}
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if got, root := e.lookupCoverage("cdn.test"); !root || len(got) != 8 {
				b.Errorf("unexpected coverage %v %t", got, root)
				return
			}
		}
	})
}

// Includes the agent's real UDP listener and a deterministic in-memory upstream.
func BenchmarkDNSLoopback(b *testing.B) {
	setup(b)
	e := newDNSEngine(func(q []byte) ([]byte, error) {
		return dnsTestResponse(q, dnsTestA("example.test", "192.0.2.1", 60)), nil
	})
	reserve, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	address := reserve.Addr().String()
	reserve.Close()
	stop, err := startDNSListener(address, e, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer stop()
	conn, err := net.Dial("udp4", address)
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()
	packet, _ := dnsRequest("example.test")
	buf := make([]byte, 512)
	samples := make([]time.Duration, b.N)
	b.ResetTimer()
	for i := range b.N {
		start := time.Now()
		conn.SetDeadline(start.Add(2 * time.Second))
		if _, err := conn.Write(packet); err != nil {
			b.Fatal(err)
		}
		n, err := conn.Read(buf)
		if err != nil || n <= len(packet) {
			b.Fatalf("reply bytes=%d error=%v", n, err)
		}
		samples[i] = time.Since(start)
	}
	b.StopTimer()
	slices.Sort(samples)
	b.ReportMetric(float64(samples[len(samples)*95/100].Nanoseconds())/1000, "us-p95")
}
