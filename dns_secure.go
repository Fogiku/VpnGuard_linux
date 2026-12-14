package main

import (
	"context"
	"errors"
	"sync"
	"time"
	"vpnguard/internal/dnsmodel"
)

type secureResolver = dnsmodel.Resolver
type secureDNSSettings = dnsmodel.Settings

var secureDNSCache struct {
	sync.Mutex
	raw   string
	value secureDNSSettings
	err   error
}

func currentSecureDNS() (secureDNSSettings, error) {
	raw := cfg("dns.secureResolvers", "")
	secureDNSCache.Lock()
	defer secureDNSCache.Unlock()
	if raw != secureDNSCache.raw {
		secureDNSCache.value, secureDNSCache.err = decodeSecureDNS(raw)
		secureDNSCache.raw = raw
	}
	return secureDNSCache.value, secureDNSCache.err
}

func decodeSecureDNS(raw string) (secureDNSSettings, error) {
	return dnsmodel.Decode(raw, validateDNSBinding)
}

func exchangeSecureDNS(packet []byte, resolver secureResolver) ([]byte, error) {
	request, err := dnsQuestion(packet, false)
	if err != nil {
		return nil, err
	}
	binding, err := selectedDNSBinding(resolver.Egress, resolver.Address)
	if err != nil {
		return nil, err
	}
	if Sim {
		return simulateDNS(request)
	}
	dialer, err := dnsUpstreamDialer(binding)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(workers.Context(), 4*time.Second)
	defer cancel()
	reply, err := resolver.Query(ctx, packet, dialer, nil)
	if err != nil {
		return nil, err
	}
	response, err := dnsQuestion(reply, true)
	if err != nil || response.ID != request.ID || response.Truncated || !sameDNSQuestion(request.Questions[0], response.Questions[0]) {
		return nil, errors.New("DNS TLS: неверный или неполный ответ DNS")
	}
	return reply, nil
}
