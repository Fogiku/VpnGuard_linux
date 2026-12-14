// Package dnsmodel owns DNS data and wire semantics, independent of gateway configuration.
package dnsmodel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type Binding func(egress, address string) error

var domain = regexp.MustCompile(`^([a-z0-9-]+\.)+[a-z]{2,}$`)

type Resolver struct {
	Transport  string `json:"transport"`
	Address    string `json:"address"`
	ServerName string `json:"serverName"`
	Path       string `json:"path,omitempty"`
	Egress     string `json:"egress"`
}

type Settings struct {
	Default *Resolver           `json:"default,omitempty"`
	Clients map[string]Resolver `json:"clients,omitempty"`
}

func Decode(raw string, binding Binding) (Settings, error) {
	var settings Settings
	if strings.TrimSpace(raw) == "" {
		return settings, nil
	}
	if len(raw) > 65536 || !strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return settings, errors.New("DNS TLS: ожидается объект JSON до 64 КиБ")
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		return settings, fmt.Errorf("DNS TLS: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF || len(settings.Clients) > 256 {
		return settings, errors.New("DNS TLS: допустим один объект и не более 256 политик клиентов")
	}
	if settings.Default != nil {
		if err := settings.Default.Validate(binding); err != nil {
			return settings, err
		}
	}
	for addr, resolver := range settings.Clients {
		ip := net.ParseIP(addr)
		if ip == nil || !ip.IsPrivate() || ip.To4() == nil || ip.String() != addr {
			return settings, fmt.Errorf("DNS TLS: неверный адрес клиента %q", addr)
		}
		if err := resolver.Validate(binding); err != nil {
			return settings, fmt.Errorf("DNS TLS клиента %s: %w", addr, err)
		}
	}
	return settings, nil
}

func (r Resolver) Validate(binding Binding) error {
	if r.Transport != "dot" && r.Transport != "doh" {
		return errors.New("DNS TLS: транспорт должен быть doh или dot")
	}
	if !domain.MatchString(strings.ToLower(r.ServerName)) && net.ParseIP(r.ServerName).To4() == nil {
		return errors.New("DNS TLS: укажите имя или IPv4-адрес из сертификата")
	}
	if r.Path != "" {
		u, err := url.ParseRequestURI(r.Path)
		if err != nil || r.Transport != "doh" || !strings.HasPrefix(r.Path, "/") ||
			strings.HasPrefix(r.Path, "//") || u.Host != "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("DoH: путь должен быть абсолютным путём без параметров")
		}
	}
	if r.Egress == "" {
		return errors.New("DNS TLS: укажите явный выход")
	}
	if binding == nil {
		return errors.New("DNS TLS: отсутствует проверка выхода")
	}
	return binding(r.Egress, r.Address)
}

const maxDNSWireSize = 65535

func (r Resolver) Query(ctx context.Context, packet []byte, dialer net.Dialer, roots *x509.CertPool) ([]byte, error) {
	tlsConfig := &tls.Config{ServerName: r.ServerName, RootCAs: roots, MinVersion: tls.VersionTLS12}
	if r.Transport == "doh" {
		_, port, _ := net.SplitHostPort(r.Address)
		path := r.Path
		if path == "" {
			path = "/dns-query"
		}
		transport := &http.Transport{
			TLSClientConfig: tlsConfig,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", r.Address)
			},
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 << 10,
		}
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+net.JoinHostPort(r.ServerName, port)+path, bytes.NewReader(packet))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("Content-Type", "application/dns-message")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		content, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != http.StatusOK || content != "application/dns-message" {
			return nil, fmt.Errorf("DoH: неверный ответ HTTP %d", resp.StatusCode)
		}
		reply, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSWireSize+1))
		if err == nil && len(reply) > maxDNSWireSize {
			return nil, errors.New("DoH: превышен размер ответа DNS")
		}
		return reply, err
	}

	conn, err := (&tls.Dialer{NetDialer: &dialer, Config: tlsConfig}).DialContext(ctx, "tcp4", r.Address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if limit, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(limit)
	}
	wire := binary.BigEndian.AppendUint16(make([]byte, 0, len(packet)+2), uint16(len(packet)))
	if _, err := conn.Write(append(wire, packet...)); err != nil {
		return nil, err
	}
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err = io.ReadFull(conn, reply)
	return reply, err
}
