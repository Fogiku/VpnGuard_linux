package main

import (
	"context"
	"crypto/tls"
	"errors"
	"golang.org/x/net/dns/dnsmessage"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	httpprobe "vpnguard/internal/probe"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func applicationHTTPOutcome(status int) string {
	switch {
	case status == http.StatusUnavailableForLegalReasons:
		return "http-451"
	case (httpprobe.HTTP{Status: status}).Available():
		return "responding"
	default:
		return "http-other"
	}
}

func applicationNetworkOutcome(err error) string {
	var network net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) && network.Timeout() {
		return "timeout"
	}
	if strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:") ||
		strings.Contains(err.Error(), "CRYPTO_ERROR") {
		return "tls"
	}
	var socket *net.OpError
	if errors.As(err, &socket) {
		return "connect"
	}
	return "unknown"
}

func probeQUICApplication(ctx context.Context, target applicationTarget, binding dnsEgressBinding) string {
	return probeHTTP3(ctx, target, binding, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: target.host})
}

func probeHTTP3(ctx context.Context, target applicationTarget, binding dnsEgressBinding, tlsConfig *tls.Config) string {
	return probeHTTP3Sample(ctx, target, binding, tlsConfig, nil)
}

func probeHTTP3Sample(ctx context.Context, target applicationTarget, binding dnsEgressBinding, tlsConfig *tls.Config, sample *applicationProbeSample) string {
	dialer, err := dnsUpstreamDialer(binding)
	if err != nil {
		return "binding"
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	listener := net.ListenConfig{Control: dialer.Control}
	packet, err := listener.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		return "binding"
	}
	defer packet.Close()
	udp := &quic.Transport{Conn: packet}
	defer udp.Close()
	transport := &http3.Transport{TLSClientConfig: tlsConfig,
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			return udp.Dial(ctx, net.UDPAddrFromAddrPort(target.addr), tlsCfg, cfg)
		}}
	defer transport.Close()
	request, err := applicationProbeRequest(ctx, target, sample)
	if err != nil {
		return "request"
	}
	// RoundTrip uses HTTP/3 only and does not follow redirects or retry via TCP.
	started := time.Now()
	reply, err := transport.RoundTrip(request)
	if err != nil {
		return applicationNetworkOutcome(err)
	}
	return finishApplicationProbe(reply, started, sample)
}

func probeUDPApplication(ctx context.Context, target applicationTarget, binding dnsEgressBinding) string {
	endpoint, err := url.Parse(target.policy.URL)
	if err != nil {
		return "request"
	}
	packet, err := dnsRequest(dnsName(strings.TrimPrefix(endpoint.Path, "/")))
	if err != nil {
		return "request"
	}
	socket, outcome := openProbeUDP(ctx, target, binding)
	if socket == nil {
		return outcome
	}
	defer socket.Close()
	if _, err := socket.Write(packet); err != nil {
		return applicationNetworkOutcome(err)
	}
	data := make([]byte, 4096)
	n, err := socket.Read(data)
	if err != nil {
		return applicationNetworkOutcome(err)
	}
	query, _ := dnsQuestion(packet, false)
	response, err := dnsQuestion(data[:n], true)
	if err != nil || query.ID != response.ID || !sameDNSQuestion(query.Questions[0], response.Questions[0]) || response.Truncated {
		return "unknown"
	}
	if response.RCode != dnsmessage.RCodeSuccess || len(response.Answers) == 0 {
		return "dns-error"
	}
	return "responding"
}

func openProbeUDP(ctx context.Context, target applicationTarget, binding dnsEgressBinding) (net.Conn, string) {
	dialer, err := dnsUpstreamDialer(binding)
	if err != nil {
		return nil, "binding"
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	socket, err := dialer.DialContext(ctx, "udp4", target.addr.String())
	if err != nil {
		return nil, applicationNetworkOutcome(err)
	}
	deadline, _ := ctx.Deadline()
	if err := socket.SetDeadline(deadline); err != nil {
		socket.Close()
		return nil, applicationNetworkOutcome(err)
	}
	return socket, ""
}
