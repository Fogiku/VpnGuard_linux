package support

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
)

const tailDevice = "tailscale0"

var (
	tailRange     = netip.MustParsePrefix("100.64.0.0/10")
	ErrTailCert   = errors.New("сертификат не соответствует IPv4 Tailscale. Обновите сертификат шлюза")
	ErrTailnet    = errors.New("проверьте вход в Tailscale, интерфейс tailscale0 и его IPv4")
	ErrTailConfig = errors.New("для модуля Tailscale подготовьте каталог с параметром --tailscale и включите модуль в управлении модулями")
	ErrListen     = errors.New("не удалось открыть порты диагностики. Проверьте занятость портов, адреса и права привязки интерфейса")
)

type tailLink struct {
	index int
	addr  netip.Addr
}

// Never infer tailnet membership from an ISP's shared address range.
func currentLink() (tailLink, error) {
	dev, err := net.InterfaceByName(tailDevice)
	if err != nil || dev.Flags&net.FlagUp == 0 {
		return tailLink{}, ErrTailnet
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return tailLink{}, ErrTailnet
	}
	var link tailLink
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !tailRange.Contains(p.Addr()) {
			continue
		}
		if link.addr.IsValid() {
			return tailLink{}, ErrTailnet
		}
		link = tailLink{dev.Index, p.Addr()}
	}
	if !link.addr.IsValid() {
		return tailLink{}, ErrTailnet
	}
	return link, nil
}

func (l tailLink) valid() bool {
	if l.index == 0 {
		return true
	}
	now, err := currentLink()
	return err == nil && now == l
}

func (l tailLink) resolve(value string, private bool) (string, error) {
	v := strings.TrimSpace(value)
	port, symbolic := strings.CutPrefix(v, "tailscale:")
	if symbolic != (l.index != 0) {
		return "", ErrTailConfig
	}
	if !symbolic {
		return endpoint(v, private)
	}
	if !tailRange.Contains(l.addr) {
		return "", ErrTailnet
	}
	return endpoint(net.JoinHostPort(l.addr.String(), port), false)
}

func (l tailLink) listen(addr string) (net.Listener, error) {
	if l.index == 0 {
		return net.Listen("tcp", addr)
	}
	cfg := net.ListenConfig{Control: bindTailDevice}
	return cfg.Listen(context.Background(), "tcp4", addr)
}

func (s *Session) Endpoints() (string, string) {
	var sshAddr string
	if s.sshListener != nil {
		sshAddr = s.sshListener.Addr().String()
	}
	if s.https == nil {
		return "", sshAddr
	}
	return s.https.Addr().String(), sshAddr
}

func (s *Session) Tailscale() bool { return s.link.index != 0 }
