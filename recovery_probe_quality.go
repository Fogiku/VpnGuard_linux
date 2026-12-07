package main

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"slices"
	"time"
)

const applicationSampleBytes = 256 << 10

type applicationProbeSample struct {
	Outcome   string `json:"outcome"`
	LatencyMS int64  `json:"latencyMs,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	BPS       int64  `json:"bps,omitempty"`
}

type applicationSearchQuality struct {
	Samples   int   `json:"samples"`
	Passed    int   `json:"passed"`
	ElapsedMS int64 `json:"elapsedMs"`
	MedianMS  int64 `json:"medianMs,omitempty"`
	SpreadMS  int64 `json:"spreadMs,omitempty"`
	MedianBPS int64 `json:"medianBps,omitempty"`
}

func applicationProbeRequest(ctx context.Context, target applicationTarget, sample *applicationProbeSample) (*http.Request, error) {
	method := http.MethodHead
	if sample != nil {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, target.policy.URL, nil)
	if err == nil && sample != nil {
		req.Header.Set("Range", "bytes=0-262143")
		req.Header.Set("Accept-Encoding", "identity")
	}
	return req, err
}

func finishApplicationProbe(response *http.Response, started time.Time, sample *applicationProbeSample) string {
	defer response.Body.Close()
	outcome := applicationHTTPOutcome(response.StatusCode)
	if sample != nil && outcome == "responding" {
		sample.LatencyMS = max(1, time.Since(started).Milliseconds())
		if response.StatusCode == http.StatusOK || response.StatusCode == http.StatusPartialContent {
			transfer := time.Now()
			n, err := io.Copy(io.Discard, io.LimitReader(response.Body, applicationSampleBytes))
			if err == nil && n >= 16<<10 {
				sample.Bytes = n
				elapsed := max(time.Since(transfer), time.Millisecond)
				sample.BPS = int64(float64(n*8) / elapsed.Seconds())
			} else if err != nil {
				outcome = "response-timeout"
			}
		}
	}
	return outcome
}

func measureApplicationQuality(ctx context.Context, target applicationTarget, binding dnsEgressBinding) applicationProbeSample {
	var sample applicationProbeSample
	started := time.Now()
	switch target.policy.Transport {
	case "quic":
		sample.Outcome = probeHTTP3Sample(ctx, target, binding, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: target.host}, &sample)
	case "", "https":
		sample.Outcome = probeHTTPSApplication(ctx, target, binding, &sample)
	default:
		sample.Outcome = probeApplication(ctx, target, binding)
		if sample.Outcome == "responding" {
			sample.LatencyMS = max(1, time.Since(started).Milliseconds())
		}
	}
	return sample
}

func summarizeApplicationSamples(samples []applicationProbeSample, elapsed time.Duration) *applicationSearchQuality {
	if len(samples) == 0 {
		return nil
	}
	view := &applicationSearchQuality{Samples: len(samples), ElapsedMS: elapsed.Milliseconds()}
	var latency, rates []int64
	for _, sample := range samples {
		if sample.Outcome == "responding" {
			view.Passed++
			if sample.LatencyMS > 0 {
				latency = append(latency, sample.LatencyMS)
			}
			if sample.BPS > 0 {
				rates = append(rates, sample.BPS)
			}
		}
	}
	slices.Sort(latency)
	slices.Sort(rates)
	if len(latency) > 0 {
		view.MedianMS = latency[len(latency)/2]
		view.SpreadMS = latency[len(latency)-1] - latency[0]
	}
	if len(rates) > 0 {
		view.MedianBPS = rates[len(rates)/2]
	}
	return view
}
