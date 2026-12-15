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
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A public Gateway Hello and two synthetic traffic rates are diagnostics.
// This type deliberately carries neither a Discord session nor a media proof.
type strategySample struct {
	Hello                          bool
	Windows, Replies, Light, Video int
	RTT, Jitter                    float64
}

const labWindows = 12

func (s strategySample) good() bool {
	return s.Hello && s.Windows == labWindows && s.Replies == labWindows &&
		s.Light == labWindows/2 && s.Video == labWindows/2 && s.RTT > 0 && s.RTT <= 250 && s.Jitter >= 0 && s.Jitter <= 60
}

func (s strategySample) description() string {
	hello := "нет Hello"
	if s.Hello {
		hello = "Hello"
	}
	timing := "нет ответов"
	if s.Replies > 0 {
		timing = fmt.Sprintf("RTT %.1f мс", s.RTT)
	}
	if s.Replies > 1 {
		timing += fmt.Sprintf(", джиттер %.1f мс", s.Jitter)
	}
	return fmt.Sprintf("Gateway %s · STUN %d/%d, без ответа %d, %s · HTTP/3 малая нагрузка %d/6, видео %d/6", hello, s.Replies, labWindows, labWindows-s.Replies, timing, s.Light, s.Video)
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

func sampleNetwork(ctx context.Context, step time.Duration, conn net.Conn, transport http.RoundTripper) strategySample {
	var s strategySample
	var last, sum, delta float64
	start := time.Now()
	for i := range labWindows {
		end := start.Add(time.Duration(i+1) * step)
		if ctx.Err() != nil || !time.Now().Before(end) {
			break
		}
		part, cancel := context.WithDeadline(ctx, end)
		size := int64(40000)
		if i >= labWindows/2 {
			size = 625000
		}
		downloaded := make(chan bool, 1)
		go func() { downloaded <- labDownload(part, transport, size) }()
		rtt := labBinding(conn, end)
		if rtt > 0 {
			ms := float64(rtt) / float64(time.Millisecond)
			if last > 0 {
				delta += math.Abs(ms - last)
			}
			last = ms
			sum += ms
			s.Replies++
		}
		if <-downloaded {
			if i < labWindows/2 {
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

func probeStrategy() isolatedResult {
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Second)
	defer cancel()
	hello := labHello(ctx)
	resolve, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	stun, _ := labAddress(resolve, "stun.cloudflare.com", 3478)
	speed, err := labAddress(resolve, "speed.cloudflare.com", 443)
	if err != nil {
		return isolatedResult{Detail: err.Error()}
	}
	var conn net.Conn
	if stun != "" {
		conn, _ = (&net.Dialer{}).DialContext(resolve, "udp4", stun)
		if conn != nil {
			defer conn.Close()
		}
	}
	transport := &http3.Transport{Dial: func(ctx context.Context, _ string, config *tls.Config, options *quic.Config) (*quic.Conn, error) {
		return quic.DialAddr(ctx, speed, config, options)
	}}
	defer transport.Close()
	s := sampleNetwork(ctx, 5*time.Second, conn, transport)
	s.Hello = hello
	return isolatedResult{Measured: s.Windows == labWindows, Passed: s.good(), Detail: s.description(), Screen: &s}
}
