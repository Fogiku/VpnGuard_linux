package main

import (
	"testing"
	"time"
)

func TestVideoRouteRefresh(t *testing.T) {
	const root = "googlevideo.com"
	const host = "rr1---sn-abcd.googlevideo.com"
	q := 0
	e := newDNSEngine(func(b []byte) ([]byte, error) { q++; return dnsTestResponse(b, dnsTestA(host, "203.0.113.9", 60)), nil })
	now := time.Unix(200, 0)
	e.now = func() time.Time { return now }
	e.rememberVideoHosts([]string{host, host + ".other"})
	e.refresh()
	if q != 0 {
		t.Fatal("query without route")
	}
	e.tracked[root] = now
	e.entries[root] = dnsEntry{Seen: now, Until: now.Add(time.Hour)}
	e.refresh()
	e.refresh()
	if q != 1 || len(e.lookup(root)) != 1 {
		t.Fatal("missing or duplicate refresh", q)
	}
	now = now.Add(61 * time.Second)
	e.refresh()
	if q != 2 {
		t.Fatal("did not renew TTL")
	}
	e.retry[host] = now.Add(5 * time.Second)
	now = now.Add(7 * time.Hour)
	e.refresh()
	if len(e.videoHosts) != 0 || len(e.retry) != 0 {
		t.Fatal("retained stale CDN names")
	}
}
