package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

// Run explicitly with go test -run '^$' -bench BenchmarkPanelClients -benchtime=10x .
func BenchmarkPanelClients(b *testing.B) {
	setup(b)
	oldHistory, oldAddr := telemetry, listenAddr
	b.Cleanup(func() { telemetry = oldHistory; listenAddr = oldAddr })
	telemetry = &historyStore{}
	values := map[string]float64{}
	for i := range 32 {
		values[fmt.Sprintf("metric.%d", i)] = float64(i)
	}
	now := time.Now().Unix()
	for i := range 720 {
		telemetry.add(now-int64(719-i)*historyStep, values)
	}
	server := httptest.NewServer(webHandler("127.0.0.1:0"))
	defer server.Close()
	token := webToken()
	for _, page := range []string{"history", "state?page=routes"} {
		for _, n := range []int{1, 5, 20} {
			b.Run(fmt.Sprintf("%s/%d", page, n), func(b *testing.B) {
				clients := make([]*http.Client, n)
				for i := range clients {
					clients[i] = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{}}
					defer clients[i].CloseIdleConnections()
				}
				request := func(c *http.Client, check bool) error {
					req, err := http.NewRequest("GET", server.URL+"/api/"+page, nil)
					if err != nil {
						return err
					}
					req.Header.Set("X-VG-Token", token)
					r, err := c.Do(req)
					if err != nil {
						return err
					}
					defer r.Body.Close()
					if r.StatusCode != 200 {
						return fmt.Errorf("HTTP %d", r.StatusCode)
					}
					if check {
						var envelope struct {
							OK     bool
							Result json.RawMessage
						}
						if err = json.NewDecoder(r.Body).Decode(&envelope); err != nil || !envelope.OK || len(envelope.Result) == 0 {
							return fmt.Errorf("bad response: %v", err)
						}
						return nil
					}
					_, err = io.Copy(io.Discard, r.Body)
					return err
				}
				if err := request(clients[0], true); err != nil {
					b.Fatal(err)
				}
				var wg sync.WaitGroup
				lat := make([]int64, n*b.N)
				start := make(chan struct{})
				b.ResetTimer()
				for i, c := range clients {
					wg.Go(func() {
						<-start
						for j := range b.N {
							at := time.Now()
							if err := request(c, false); err != nil {
								b.Error(err)
								return
							}
							lat[i*b.N+j] = time.Since(at).Microseconds()
						}
					})
				}
				close(start)
				wg.Wait()
				b.StopTimer()
				slices.Sort(lat)
				b.ReportMetric(float64(lat[(len(lat)*95-1)/100]), "p95-us")
				b.ReportMetric(float64(lat[(len(lat)*99-1)/100]), "p99-us")
				b.ReportMetric(float64(len(lat))/b.Elapsed().Seconds(), "req/s")
			})
		}
	}
}
