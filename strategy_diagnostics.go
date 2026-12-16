package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	testPass        = "PASS"
	testFail        = "FAIL"
	testTimeout     = "TIMEOUT"
	testError       = "ERROR"
	testSkipped     = "SKIPPED"
	testUnsupported = "UNSUPPORTED"
	testUnclear     = "INCONCLUSIVE"
)

// Only synthetic requests to public service resources enter these records.
// Request paths, bodies, credentials and client traffic are never persisted.
type serviceTrace struct {
	At                                                  time.Time
	Stage, Host, Address, IP, Protocol                  string
	Port                                                int
	Status, Code, Phase, DNS, TCP, TLS, SNI             string
	HTTP                                                int
	DNSms, TCPms, TLSms, FirstByteMs, DurationMs, Bytes int64
}

func (d *serviceTrace) failure(phase string, err error) {
	d.Phase = phase
	d.Status = testFail
	var cert *tls.CertificateVerificationError
	var name x509.HostnameError
	var alert tls.AlertError
	var ne net.Error
	var dns *net.DNSError
	switch {
	case errors.Is(err, context.Canceled):
		d.Status, d.Code = testUnclear, "TEST_ERROR"
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH):
		d.Status, d.Code = testUnclear, "NETWORK_UNAVAILABLE"
	case errors.Is(err, syscall.ECONNRESET):
		d.Code = "TCP_RESET"
	case errors.Is(err, syscall.ECONNREFUSED):
		d.Code = "TCP_REFUSED"
	case errors.As(err, &cert) || errors.As(err, &name):
		d.Code = "TLS_CERT_ERROR"
	case errors.As(err, &alert) || strings.Contains(err.Error(), "remote error: tls:"):
		d.Code = "TLS_ALERT"
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		d.Status = testTimeout
		d.Code = map[string]string{"DNS": "DNS_TIMEOUT", "TCP": "TCP_TIMEOUT", "TLS": "TLS_TIMEOUT", "HTTP": "HTTP_TIMEOUT", "QUIC": "QUIC_FAILURE", "WSS": "WEBSOCKET_FAILURE"}[phase]
	case phase == "DNS" || errors.As(err, &dns):
		d.Code = "DNS_FAILURE"
	case phase == "QUIC":
		d.Code = "QUIC_FAILURE"
	case phase == "WSS":
		d.Code = "WEBSOCKET_FAILURE"
	case phase == "HTTP":
		d.Code = "HTTP_ERROR"
	case phase == "CDN":
		d.Code = "CDN_FAILURE"
	case phase == "player":
		d.Code = "PLAYBACK_FAILURE"
	case phase == "stall":
		d.Code = "PLAYBACK_STALL"
	case phase == "tool":
		d.Code, d.Status = "TEST_ERROR", testError
	}
	if d.Code == "" {
		d.Code = "UNKNOWN_FAILURE"
	}
}
func (d *serviceTrace) resolve(ctx context.Context) string {
	start := time.Now()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, strings.ToLower(d.IP), d.Host)
	d.DNSms = time.Since(start).Milliseconds()
	for _, ip := range ips {
		if safeApplicationIPv4(ip.Unmap()) || d.IP == "IP6" && ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.Is4In6() {
			d.Address = ip.String()
			d.DNS = testPass
			return netip.AddrPortFrom(ip, 443).String()
		}
	}
	if err == nil {
		err = errors.New("нет внешнего адреса")
	}
	d.failure("DNS", err)
	d.DNS = d.Status
	return ""
}
func (d *serviceTrace) dial(ctx context.Context, addr string) (net.Conn, error) {
	t := time.Now()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	d.TCPms = time.Since(t).Milliseconds()
	if err != nil {
		d.failure("TCP", err)
		d.TCP = d.Status
		return nil, err
	}
	d.TCP = testPass
	d.Phase = "TLS"
	return c, nil
}

type serviceRequest struct{ stage, host, path, protocol string }

func measureService(ctx context.Context, q serviceRequest) (d serviceTrace) {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	start := time.Now()
	d = serviceTrace{At: start.UTC(), Stage: q.stage, Host: q.host, SNI: q.host, IP: "IP4", Port: 443, Protocol: q.protocol, Phase: "DNS", Status: testUnclear}
	defer func() { d.DurationMs = time.Since(start).Milliseconds() }()
	if q.protocol == "ipv6" {
		d.IP = "IP6"
	}
	addr := d.resolve(ctx)
	if addr == "" {
		return
	}
	request, err := http.NewRequestWithContext(ctx, "GET", "https://"+q.host+q.path, nil)
	if err != nil {
		d.failure("tool", err)
		return
	}
	var tr http.RoundTripper
	var tlsStart time.Time
	var traceMu sync.Mutex
	var tlsMS, firstMS int64
	var version string
	if q.protocol == "h3" {
		d.Phase = "QUIC"
		h3 := &http3.Transport{Dial: func(c context.Context, _ string, config *tls.Config, opts *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(c, addr, config, opts)
		}}
		defer h3.Close()
		tr = h3
	} else {
		config := &tls.Config{ServerName: q.host, MinVersion: tls.VersionTLS12}
		if q.protocol == "tls12" {
			config.MaxVersion = tls.VersionTLS12
		}
		if q.protocol == "tls13" {
			config.MinVersion = tls.VersionTLS13
		}
		conn, err := d.dial(ctx, addr)
		if err != nil {
			return
		}
		defer conn.Close()
		transport := &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 32768, ForceAttemptHTTP2: q.protocol != "tls12", TLSClientConfig: config,
			DialContext: func(c context.Context, _, _ string) (net.Conn, error) { return conn, nil }}
		defer transport.CloseIdleConnections()
		tr = transport
		request = request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
			TLSHandshakeStart: func() { traceMu.Lock(); defer traceMu.Unlock(); tlsStart = time.Now() },
			TLSHandshakeDone: func(state tls.ConnectionState, err error) {
				traceMu.Lock()
				defer traceMu.Unlock()
				tlsMS = time.Since(tlsStart).Milliseconds()
				if err == nil {
					version = tls.VersionName(state.Version)
				}
			},
			GotFirstResponseByte: func() { traceMu.Lock(); defer traceMu.Unlock(); firstMS = time.Since(start).Milliseconds() },
		}))
	}
	resp, err := tr.RoundTrip(request)
	traceMu.Lock()
	d.TLSms, d.FirstByteMs = tlsMS, firstMS
	if version != "" {
		d.Phase, d.TLS = "HTTP", version
	}
	traceMu.Unlock()
	if err != nil {
		if d.Code == "" {
			d.failure(d.Phase, err)
		}
		if (q.protocol == "tls12" || q.protocol == "tls13") && strings.Contains(err.Error(), "protocol version") {
			d.Code, d.Status = "PROTOCOL_UNSUPPORTED", testUnsupported
		}
		return
	}
	defer resp.Body.Close()
	if d.FirstByteMs == 0 {
		d.FirstByteMs = time.Since(start).Milliseconds()
	}
	if resp.TLS != nil {
		d.TLS = tls.VersionName(resp.TLS.Version)
	}
	d.HTTP = resp.StatusCode
	d.Protocol = resp.Proto
	limit := int64(128 << 10)
	if q.stage != "dc_api" && q.stage != "dc_cdn" {
		limit = 8192
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	d.Bytes = int64(len(body))
	if err != nil {
		d.failure("HTTP", err)
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 400 || d.Bytes == 0 {
		d.failure("HTTP", fmt.Errorf("HTTP %d", resp.StatusCode))
		if d.HTTP == 429 || d.HTTP >= 500 {
			d.Status = testUnclear
		}
		return
	}
	if q.stage == "dc_api" || q.stage == "dc_cdn" {
		if validateDiscordBody(resp.StatusCode, body, q.stage == "dc_api") != "" {
			d.failure("HTTP", errors.New("response"))
			if q.stage == "dc_cdn" {
				d.Code = "CDN_FAILURE"
			}
			return
		}
	}
	if q.protocol == "h3" && resp.ProtoMajor != 3 {
		d.Status, d.Code = testUnsupported, "PROTOCOL_UNSUPPORTED"
		return
	}
	d.Status, d.Phase = testPass, ""
	return
}

func serviceChecks(ctx context.Context, extra bool) []serviceTrace {
	list := []serviceRequest{{"control", "example.com", "/", "auto"}, {"dc_api", "discord.com", "/api/v10/gateway", "auto"}, {"dc_cdn", "cdn.discordapp.com", "/embed/avatars/0.png", "auto"}, {"yt_home", "www.youtube.com", "/", "auto"}}
	if extra {
		list = append(list, serviceRequest{"tls12", "discord.com", "/api/v10/gateway", "tls12"}, serviceRequest{"tls13", "www.youtube.com", "/", "tls13"}, serviceRequest{"yt_quic", "www.youtube.com", "/", "h3"})
		if c, err := net.Dial("udp6", "[2606:4700:4700::1111]:53"); err == nil {
			c.Close()
			list = append(list, serviceRequest{"ipv6", "discord.com", "/api/v10/gateway", "ipv6"})
		}
	}
	traces := make([]serviceTrace, len(list))
	var wg sync.WaitGroup
	// At most three simultaneous connections. HTTP redirects are not followed.
	for offset := 0; offset < min(3, len(list)); offset++ {
		wg.Go(func() {
			for i := offset; i < len(list); i += 3 {
				traces[i] = measureService(ctx, list[i])
			}
		})
	}
	wg.Wait()
	if extra && len(list) == 7 {
		traces = append(traces, serviceTrace{At: time.Now().UTC(), Stage: "ipv6", IP: "IP6", Status: testUnsupported, Code: "PROTOCOL_UNSUPPORTED"})
	}
	return traces
}
