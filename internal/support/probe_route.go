package support

import (
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
)

// The agent installs a selector for this fixed Direct mark, never a mark
// provided by the HTTP client. The socket options die with this session.
const ProbeDirectMark = 0x14

var (
	ErrProbeInterface = errors.New("интерфейс проверки недоступен или изменился. Выберите его заново")
	ErrProbeRoute     = errors.New("не удалось закрепить ответ за выбранным выходом. Проверьте права службы и состояние интерфейса")
)

type ProbeInterface struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	IPv4 []string `json:"ipv4"`
}

func probeDeviceID(dev *net.Interface) string {
	return strconv.Itoa(dev.Index) + ":" + dev.Name
}

func probeAddresses(dev *net.Interface) []string {
	if dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 {
		return nil
	}
	addrs, err := dev.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, addr := range addrs {
		if p, err := netip.ParsePrefix(addr.String()); err == nil && p.Addr().Is4() && p.Addr().IsGlobalUnicast() {
			out = append(out, p.Addr().String())
		}
	}
	sort.Strings(out)
	return out
}

// Only the authenticated panel receives the interface inventory.
func ProbeInterfaces() []ProbeInterface {
	devs, _ := net.Interfaces()
	var out []ProbeInterface
	for _, dev := range devs {
		if ips := probeAddresses(&dev); len(ips) > 0 {
			out = append(out, ProbeInterface{probeDeviceID(&dev), dev.Name, ips})
		}
	}
	return out
}

type probeRoute struct {
	index     int
	name      string
	direct    bool
	tcp, http atomic.Uint64
}

func resolveProbeRoute(via string) (*probeRoute, error) {
	route := &probeRoute{direct: via != ""}
	if via == "" || via == "direct" {
		return route, nil
	}
	raw, _, ok := strings.Cut(via, ":")
	index, err := strconv.Atoi(raw)
	if !ok || err != nil || index <= 0 {
		return nil, ErrProbeInterface
	}
	dev, err := net.InterfaceByIndex(index)
	if err != nil || probeDeviceID(dev) != via || len(probeAddresses(dev)) == 0 {
		return nil, ErrProbeInterface
	}
	route.index, route.name = dev.Index, dev.Name
	return route, nil
}

func (r *probeRoute) valid() bool {
	if r == nil || r.index == 0 {
		return true
	}
	dev, err := net.InterfaceByIndex(r.index)
	return err == nil && dev.Name == r.name && len(probeAddresses(dev)) > 0
}

func (s *Session) ProbeStatus() (via string, tcp, http uint64) {
	if s.direct == nil || s.direct.probe == nil {
		return "", 0, 0
	}
	r := s.direct.probe
	via = "Авто · маршруты Linux"
	if r.name != "" {
		via = r.name + " · напрямую"
	} else if r.direct {
		via = "Напрямую · все интерфейсы"
	}
	return via, r.tcp.Load(), r.http.Load()
}
