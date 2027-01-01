package support

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// Each session owns its sockets. The public NAT address is only used for
// operator instructions and certificate verification, never for binding.
type DirectOptions struct {
	SSHUpgrade                             bool
	ownerUID                               string // only assigned after the local SSH ownership check
	Access                                 DiagnosticsAccess
	Login, SessionKey                      string
	Minutes                                int
	Mode, Bind, External, Digest, Operator string
	Hours, Port                            int
	ReplyVia                               string
}

type directAccess struct {
	sshUpgrade bool
	access     DiagnosticsAccess
	login      *systemLogin
	route      *replyRoute
	checkURL   string
	checkPort  int
	sealed     *sealedHTTP
	mode       string
	bind       netip.Addr
	device     int
	interfaces func() map[netip.Addr]int
}

func privateInterfaces() map[netip.Addr]int {
	result := make(map[netip.Addr]int)
	devices, _ := net.Interfaces()
	for _, dev := range devices {
		if dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 || dev.Name == tailDevice {
			continue
		}
		addrs, _ := dev.Addrs()
		for _, a := range addrs {
			p, e := netip.ParsePrefix(a.String())
			if e == nil && p.Addr().Is4() && p.Addr().IsPrivate() {
				result[p.Addr()] = dev.Index
			}
		}
	}
	return result
}

func publicIPv4(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !tailRange.Contains(ip) && ip.As4()[0] != 0 && ip.As4()[0] < 240
}

// ExternalIPv4Hint uses only a literal configured address. A VPN endpoint's
// UDP port and DNS resolution have no bearing on the report listener.
func ExternalIPv4Hint(endpoint string) string {
	if ap, err := netip.ParseAddrPort(endpoint); err == nil && ap.Port() != 0 {
		endpoint = ap.Addr().String()
	}
	ip, _ := netip.ParseAddr(endpoint)
	if publicIPv4(ip) {
		return ip.String()
	}
	return ""
}

func DirectAddresses() []string {
	out := []string{}
	for ip := range privateInterfaces() {
		out = append(out, ip.String())
	}
	return out
}

func (d *directAccess) valid() bool {
	// Never fall back to another device if the selected interface disappears.
	if !d.route.valid() || (d.login != nil && !d.login.permitted()) {
		return false
	}
	if d.mode == "probe" && d.bind == netip.IPv4Unspecified() {
		return d.checkPort >= 1024 && d.checkPort <= 65535
	}
	if d.mode == "http" {
		return d.bind == netip.MustParseAddr("127.0.0.1")
	}
	return d.device != 0 && d.interfaces()[d.bind] == d.device
}

func (s *Session) DirectMode() string {
	if s.direct == nil {
		return ""
	}
	return s.direct.mode
}
func (s *Session) webProtocol() string {
	if s.DirectMode() == "http" {
		return "HTTP"
	}
	return "HTTPS"
}

// Called under s.mu before TLS/SSH handshakes. Bound both the number of
// attempts per source and memory consumption under many different sources.
func (s *Session) admit(ip netip.Addr, now time.Time) bool {
	if s.direct == nil {
		return true
	}
	if s.direct.mode == "http" && !ip.IsLoopback() {
		return false
	}
	if !now.Before(s.window) {
		s.window = now.Add(10 * time.Second)
		s.attempts = make(map[netip.Addr]int)
		s.total = 0
	}
	if s.total >= 64 || s.attempts[ip] >= 12 {
		return false
	}
	s.total++
	s.attempts[ip]++
	return true
}

func StartDirect(o DirectOptions, report func(context.Context) ([]byte, error), audit func(string)) (*Session, PublicInfo, error) {
	return startDirect(o, report, audit, privateInterfaces, net.Listen)
}
func startDirect(o DirectOptions, report func(context.Context) ([]byte, error), audit func(string), interfaces func() map[netip.Addr]int, listen func(string, string) (net.Listener, error)) (*Session, PublicInfo, error) {
	var info PublicInfo
	ttl := time.Duration(o.Hours) * time.Hour
	pageOnly := o.Mode == "probe" && o.Port != 0 && o.Bind == "" && o.External == ""
	combined := o.Mode == "combined"
	if !combined && (o.SSHUpgrade || o.Minutes != 0 || o.SessionKey != "") {
		return nil, info, ErrConfig
	}
	if combined {
		if o.Minutes < 1 || o.Minutes > 1440 || o.Hours != 0 || o.Login == "" || len(o.SessionKey) > 128 || o.SessionKey == "" || o.Operator == "" {
			return nil, info, ErrConfig
		}
		ttl = time.Duration(o.Minutes) * time.Minute
	} else if o.Mode == "openssh" {
		if o.Hours != 1 || o.Operator != "" || o.Digest != "" || o.Login == "" {
			return nil, info, ErrConfig
		}
	} else if o.Login != "" {
		return nil, info, ErrConfig
	}
	routable := combined || o.Mode == "openssh" || pageOnly || o.Mode == "https" || o.Mode == "ssh" || o.Mode == "sealed"
	if o.ReplyVia != "" && !routable {
		return nil, info, ErrConfig
	}
	if o.Mode == "probe" {
		if o.Hours != 0 || o.Digest != "" || o.Operator != "" {
			return nil, info, ErrConfig
		}
		ttl = 15 * time.Minute
		report = nil
	} else if o.Port != 0 || report == nil || !combined && (o.Hours != 1 && o.Hours != 6 && o.Hours != 24) {
		return nil, info, ErrConfig
	}
	if audit == nil {
		return nil, info, ErrConfig
	}
	if (o.Access.Read != nil || o.Access.Check != nil) && o.Mode != "ssh" && o.Mode != "sealed" && !combined {
		return nil, info, ErrConfig
	}
	if o.Access.Check != nil && (o.Access.Read == nil || (!combined && o.Hours != 1)) {
		return nil, info, ErrConfig
	}
	d := &directAccess{mode: o.Mode, interfaces: interfaces, access: o.Access}
	s := &Session{direct: d, until: time.Now().Add(ttl), done: make(chan struct{}), active: make(map[*tracked]bool), report: report, audit: audit}
	var external netip.Addr
	port := "38473"
	switch o.Mode {
	case "http":
		if o.Bind != "" || o.External != "" {
			return nil, info, ErrConfig
		}
		d.bind = netip.MustParseAddr("127.0.0.1")
		info.Network = "loopback"
		info.HTTP = net.JoinHostPort(d.bind.String(), port)
	case "probe":
		info.Network = "direct"
		if o.Bind == "" && o.External == "" {
			if o.Port < 1024 || o.Port > 65535 {
				return nil, info, ErrConfig
			}
			// Only this static page may listen on all IPv4 interfaces.
			d.bind = netip.IPv4Unspecified()
			port = strconv.Itoa(o.Port)
			d.checkPort = o.Port
			break
		}
		// Preserve the narrower binding requested by a cached 1.9.193 panel.
		if o.Port != 0 {
			return nil, info, ErrConfig
		}
		d.checkPort = 38473
		fallthrough
	case "https", "ssh", "sealed", "openssh", "combined":
		d.bind, _ = netip.ParseAddr(o.Bind)
		d.device = d.interfaces()[d.bind]
		if !d.bind.Is4() || !d.bind.IsPrivate() || d.device == 0 {
			return nil, info, errors.New("выберите действующий частный IPv4 интерфейса шлюза")
		}
		external, _ = netip.ParseAddr(o.External)
		if o.External == "" && o.Mode != "probe" {
			// Keep the TLS identity verifiable even when the operator supplies
			// the NAT destination separately at connection time.
			external = d.bind
			info.LocalTarget = true
		} else if !publicIPv4(external) {
			return nil, info, errors.New("укажите внешний IPv4 маршрутизатора без порта")
		}
		info.Network = "direct"
		if !info.LocalTarget && (o.Mode == "probe" || o.Mode == "sealed" || combined) {
			d.checkURL = "http://" + net.JoinHostPort(external.String(), port) + "/"
			info.CheckURL = d.checkURL
		}
	default:
		return nil, info, ErrConfig
	}
	if routable {
		route, err := resolveReplyRoute(o.ReplyVia)
		if err != nil {
			return nil, info, err
		}
		// Reports always bind a single private IPv4. A device constraint
		// must match its owner, even for a stale or forged panel request.
		if !pageOnly && route.index != 0 && route.index != d.device {
			return nil, info, ErrReplyInterface
		}
		d.route = route
		if route.direct {
			listen = route.listen
		}
	}
	var cert *tls.Certificate
	var config *ssh.ServerConfig
	var e error
	if o.Mode == "sealed" || combined {
		if !combined && o.Digest != "" {
			return nil, info, ErrConfig
		}
		d.sealed, info.ServerKey, e = newSealedHTTP(o.Operator)
		if e != nil {
			return nil, info, e
		}
		info.Sealed = net.JoinHostPort(external.String(), port)
	}
	if o.Mode == "openssh" {
		port = "38474"
		d.login, info.HostKey, e = prepareLogin(o.Login)
		if e != nil {
			return nil, info, e
		}
		info.Login = o.Login
		info.SSH = net.JoinHostPort(external.String(), port)
	} else if o.Mode == "ssh" {
		if o.Digest != "" {
			return nil, info, ErrConfig
		}
		pub, host, err := operatorKeys(o.Operator)
		if err != nil {
			return nil, info, err
		}
		config, e = configureSSH(host.private, ssh.MarshalAuthorizedKey(pub))
		if e != nil {
			return nil, info, e
		}
		port = "38474"
		info.HostKey = host.public

		info.SSH = net.JoinHostPort(external.String(), port)
	} else if o.Mode != "probe" && o.Mode != "sealed" {
		s.digest, e = hex.DecodeString(o.Digest)
		if e != nil || len(s.digest) != 32 || (!combined && o.Operator != "") {
			return nil, info, ErrConfig
		}
		if o.Mode == "https" || combined {
			key, crt, err := webCertificate(external, ttl)
			if err != nil {
				return nil, info, err
			}
			pair, err := tls.X509KeyPair(crt, key)
			if err != nil {
				return nil, info, err
			}
			cert = &pair
			info.Certificate = string(crt)
			info.HTTPS = net.JoinHostPort(external.String(), port)
		}
	}
	l, err := listen("tcp4", net.JoinHostPort(d.bind.String(), port))
	if err != nil {
		if d.login != nil {
			d.login.remove()
		}
		if errors.Is(err, ErrReplyRoute) {
			return nil, PublicInfo{}, ErrReplyRoute
		}
		return nil, PublicInfo{}, ErrListen
	}
	if !d.valid() {
		if d.login != nil {
			d.login.remove()
		}
		l.Close()
		return nil, PublicInfo{}, ErrConfig
	}
	if combined {
		d.login, info.HostKey, e = prepareSessionLogin(o.Login, o.SessionKey, o.ownerUID)
		if e != nil {
			l.Close()
			return nil, PublicInfo{}, e
		}
		second, err := listen("tcp4", net.JoinHostPort(d.bind.String(), "38474"))
		if err != nil || !d.valid() {
			if second != nil {
				second.Close()
			}
			d.login.remove()
			l.Close()
			return nil, PublicInfo{}, ErrListen
		}
		s.https = l
		s.sshListener = second
		d.sshUpgrade, info.SSHUpgrade = o.SSHUpgrade, o.SSHUpgrade
		info.Login = o.Login
		info.SSH = net.JoinHostPort(external.String(), "38474")
	} else if config != nil || d.login != nil {
		s.sshListener = l
	} else {
		s.https = l
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	if o.Access.Read != nil {
		info.DiagnosticCommands = s.DiagnosticCommands()
	}
	info.ExpiresAt = s.until.UTC()
	info.CheckPort = d.checkPort
	info.ReplyVia = o.ReplyVia
	s.run(config, cert)
	return s, info, nil
}
