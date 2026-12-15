package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A public Gateway Hello and two synthetic traffic rates are diagnostics.
// This type deliberately carries neither a Discord session nor a media proof.
type strategySample struct {
	Plan                           screenPlan
	Peak                           float64
	GatewayRetry                   bool
	Issue                          string
	Hello                          bool
	Windows, Replies, Light, Video int
	RTT, Jitter                    float64
}

const labWindows = 12

func (s strategySample) good() bool {
	p := s.Plan
	if p == 0 || p&^screenNetwork != 0 || s.Windows != p.windows() || s.Issue != "" {
		return false
	}
	return (p&screenGateway == 0 || s.Hello) &&
		(p&screenSTUN == 0 || s.Replies == s.Windows && s.RTT > 0 && s.RTT <= 250 && s.Jitter >= 0 && s.Jitter <= 60) &&
		(p&screenLight == 0 || s.Light == labWindows/2) && (p&screenVideo == 0 || s.Video == labWindows/2)
}

func (s strategySample) description() string {
	var lines []string
	if s.Plan&screenGateway != 0 {
		gateway := "Gateway не ответил Hello"
		if s.Hello {
			gateway = "Gateway Hello"
		}
		if s.GatewayRetry {
			gateway += " (повтор)"
		}
		lines = append(lines, gateway)
	}
	if s.Plan&screenSTUN != 0 {
		timing := fmt.Sprintf("STUN %d/%d, без ответа %d", s.Replies, s.Windows, s.Windows-s.Replies)
		if s.Replies > 0 {
			timing += fmt.Sprintf(", RTT %.1f мс, максимум %.1f мс", s.RTT, s.Peak)
		}
		if s.Replies > 1 {
			timing += fmt.Sprintf(", джиттер %.1f мс", s.Jitter)
		}
		if s.RTT > 250 {
			timing += " · задержка выше 250 мс"
		}
		if s.Jitter > 60 {
			timing += " · джиттер выше 60 мс"
		}
		if s.Plan == screenSTUN {
			timing += " · проверен только путь UDP"
		}
		lines = append(lines, timing)
	}
	if s.Plan&screenLight != 0 {
		lines = append(lines, fmt.Sprintf("HTTP/3 малая нагрузка %d/6", s.Light))
	}
	if s.Plan&screenVideo != 0 {
		lines = append(lines, fmt.Sprintf("HTTP/3 видео %d/6", s.Video))
	}
	if s.Issue != "" {
		lines = append(lines, s.Issue)
	}
	return strings.Join(lines, " · ")
}

func gatewayHello(raw []byte) bool {
	var hello struct {
		Op int
		D  struct {
			Heartbeat float64 `json:"heartbeat_interval"`
		}
	}
	return json.Unmarshal(raw, &hello) == nil && hello.Op == 10 && hello.D.Heartbeat > 0 && hello.D.Heartbeat <= 1<<53
}

func labAddress(ctx context.Context, host string, port uint16) (string, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err == nil {
		for _, ip := range ips {
			if safeApplicationIPv4(ip.Unmap()) {
				return netip.AddrPortFrom(ip.Unmap(), port).String(), nil
			}
		}
	}
	return "", fmt.Errorf("нет внешнего IPv4 для %s", host)
}

func labHello(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	addr, err := labAddress(ctx, "gateway.discord.gg", 443)
	if err != nil {
		return false
	}
	d := websocket.Dialer{NetDialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp4", addr)
	}}
	ws, response, err := d.DialContext(ctx, "wss://gateway.discord.gg/?v=10&encoding=json", nil)
	if response != nil {
		defer response.Body.Close()
	}
	if err != nil {
		return false
	}
	defer ws.Close()
	ws.SetReadLimit(16384)
	deadline, _ := ctx.Deadline()
	ws.SetReadDeadline(deadline)
	kind, raw, err := ws.ReadMessage()
	return err == nil && kind == websocket.TextMessage && gatewayHello(raw)
}

// One binding request per window on the same socket. Ignore delayed responses
// whose transaction ID belongs to an earlier window.
func labBinding(conn net.Conn, deadline time.Time) time.Duration {
	if conn == nil {
		return 0
	}
	var request [20]byte
	binary.BigEndian.PutUint16(request[:2], 1)
	binary.BigEndian.PutUint32(request[4:8], 0x2112a442)
	rand.Read(request[8:])
	if conn.SetDeadline(deadline) != nil {
		return 0
	}
	start := time.Now()
	if _, err := conn.Write(request[:]); err != nil {
		return 0
	}
	var packet [1500]byte
	for {
		n, err := conn.Read(packet[:])
		if err != nil {
			return 0
		}
		if validSTUNBindingReply(packet[:n], request[:]) {
			return time.Since(start)
		}
	}
}

// Only HTTP/3 over UDP, with no redirects, fallback to TCP or unbounded reads.
func labDownload(ctx context.Context, transport http.RoundTripper, size int64) bool {
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size), nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept-Encoding", "identity")
	response, err := transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || response.ProtoMajor != 3 {
		return false
	}
	n, err := io.Copy(io.Discard, io.LimitReader(response.Body, size+1))
	return err == nil && n == size
}

func sampleNetwork(ctx context.Context, step time.Duration, conn net.Conn, transport http.RoundTripper, plan screenPlan) strategySample {
	s := strategySample{Plan: plan}
	var last, sum, delta float64
	start := time.Now()
	for i := range plan.windows() {
		end := start.Add(time.Duration(i+1) * step)
		if ctx.Err() != nil || !time.Now().Before(end) {
			break
		}
		part, cancel := context.WithDeadline(ctx, end)
		video := plan&screenLight == 0 || i >= labWindows/2
		var downloaded chan bool
		if plan&(screenVideo|screenLight) != 0 && transport != nil {
			size := int64(40000)
			if video {
				size = 625000
			}
			downloaded = make(chan bool, 1)
			go func() { downloaded <- labDownload(part, transport, size) }()
		}
		var rtt time.Duration
		if plan&screenSTUN != 0 {
			rtt = labBinding(conn, end)
		}
		if rtt > 0 {
			ms := float64(rtt) / float64(time.Millisecond)
			if last > 0 {
				delta += math.Abs(ms - last)
			}
			s.Peak = max(s.Peak, ms)
			last = ms
			sum += ms
			s.Replies++
		}
		if downloaded != nil && <-downloaded {
			if !video {
				s.Light++
			} else {
				s.Video++
			}
		}
		<-part.Done()
		cancel()
		if ctx.Err() != nil {
			break
		}
		s.Windows++
	}
	if s.Replies > 0 {
		s.RTT = sum / float64(s.Replies)
	}
	if s.Replies > 1 {
		s.Jitter = delta / float64(s.Replies-1)
	}
	return s
}

func probeStrategy(plan screenPlan) isolatedResult {
	if plan == 0 || plan&^screenNetwork != 0 {
		return isolatedResult{Detail: "Не выбран сетевой этап"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var hello, retry bool
	if plan&screenGateway != 0 {
		hello = labHello(ctx)
		if !hello {
			retry = true
			hello = labHello(ctx)
		}
	}
	resolve, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	var conn net.Conn
	var transport http.RoundTripper
	var issues []string
	if plan&screenSTUN != 0 {
		if stun, err := labAddress(resolve, "stun.cloudflare.com", 3478); err == nil {
			conn, _ = (&net.Dialer{}).DialContext(resolve, "udp4", stun)
		}
		if conn != nil {
			defer conn.Close()
		} else {
			issues = append(issues, "STUN · адрес или UDP недоступен")
		}
	}
	if plan&(screenLight|screenVideo) != 0 {
		speed, err := labAddress(resolve, "speed.cloudflare.com", 443)
		if err != nil {
			issues = append(issues, err.Error())
		} else {
			tr := &http3.Transport{Dial: func(ctx context.Context, _ string, config *tls.Config, options *quic.Config) (*quic.Conn, error) {
				return quic.DialAddr(ctx, speed, config, options)
			}}
			defer tr.Close()
			transport = tr
		}
	}
	if len(issues) > 0 && conn == nil && transport == nil {
		return isolatedResult{Detail: strings.Join(issues, " · ")}
	}
	s := sampleNetwork(ctx, 5*time.Second, conn, transport, plan)
	s.Hello, s.GatewayRetry, s.Issue = hello, retry, strings.Join(issues, " · ")
	return isolatedResult{Measured: s.Windows == plan.windows(), Passed: s.good(), Detail: s.description(), Screen: &s}
}
