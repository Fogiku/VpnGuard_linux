package main

import (
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	authWindowDuration = 10 * time.Second
	authPeerAttempts   = 8
	authTotalAttempts  = 64
	authLimitMessage   = "слишком много попыток, повторите позже"
)

func authLimitHeaders(w http.ResponseWriter, retry int) {
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	w.Header().Set("Cache-Control", "no-store")
}

// Skip net/http's HTTP/1 body drain when denying a request before reading it.
func closeOnAuthRejection(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 && r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
}

type authWindow struct {
	until time.Time
	total int
	peers map[netip.Addr]int
}

// authThrottle counts failed and in-flight credential checks. Successful
// checks release their slot. At most authTotalAttempts peers are kept.
type authThrottle struct {
	mu     sync.Mutex
	window *authWindow
}

type authAttempt struct {
	window *authWindow
	peer   netip.Addr
}

// begin returns the remaining wait in whole seconds if the check is denied.
func (g *authThrottle) begin(remoteAddr string, now time.Time) (authAttempt, int) {
	addr, _ := netip.ParseAddrPort(remoteAddr)
	peer := addr.Addr().Unmap().WithZone("")
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.window == nil || !now.Before(g.window.until) {
		g.window = &authWindow{until: now.Add(authWindowDuration), peers: make(map[netip.Addr]int)}
	}
	w := g.window
	if w.total >= authTotalAttempts || w.peers[peer] >= authPeerAttempts {
		wait := (w.until.Sub(now) + time.Second - 1) / time.Second
		return authAttempt{}, int(wait)
	}
	w.total++
	w.peers[peer]++
	return authAttempt{window: w, peer: peer}, 0
}

func (g *authThrottle) succeeded(a authAttempt) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if a.window != g.window {
		return
	}
	g.window.total--
	g.window.peers[a.peer]--
	if g.window.peers[a.peer] == 0 {
		delete(g.window.peers, a.peer)
	}
}
