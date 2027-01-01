package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

func TestOwnerSingleUse(t *testing.T) {
	p := newOwnerPortal()
	var binding [32]byte
	makeBox := func() ownerEnvelope {
		server, err := p.issue(binding)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := base64.StdEncoding.DecodeString(server)
		client, secret, _ := box.GenerateKey(rand.Reader)
		var nonce [24]byte
		rand.Read(nonce[:])
		data := box.Seal(nil, []byte(`{"password":"fixture"}`), &nonce, (*[32]byte)(pub), secret)
		return ownerEnvelope{"confirm", server, client[:], nonce[:], data}
	}
	e := makeBox()
	if _, ok := p.unpack([32]byte{1}, e); ok {
		t.Fatal("different panel session")
	}
	if a, ok := p.unpack(binding, e); !ok || a.Password != "fixture" {
		t.Fatal("valid proof")
	}
	if _, ok := p.unpack(binding, e); ok {
		t.Fatal("replay")
	}
	e = makeBox()
	e.Box[0] ^= 1
	if _, ok := p.unpack(binding, e); ok {
		t.Fatal("tamper")
	}
	e.Box[0] ^= 1
	if _, ok := p.unpack(binding, e); ok {
		t.Fatal("invalid proof not consumed")
	}
	e = makeBox()
	p.mu.Lock()
	p.grants[e.Challenge].expires = time.Now().Add(-time.Second)
	p.mu.Unlock()
	if _, ok := p.unpack(binding, e); ok {
		t.Fatal("expired")
	}
	for _, a := range []ownerAction{{Login: "root"}, {Mode: "ssh"}, {Minutes: "1441"}, {Confirm: "combined-login"}} {
		if _, err := a.options(); err == nil {
			t.Fatal("invalid options")
		}
	}
}

func TestOwnerPanelBoundaries(t *testing.T) {
	setup(t)
	t.Setenv("VPNGUARD_SUPPORT_DIR", "")
	t.Setenv("VPNGUARD_INSECURE_LOOPBACK_NO_AUTH", "1")
	if err := setCfg("web.token", "test-owner"); err != nil {
		t.Fatal(err)
	}
	h := newOwnerPortal()
	for _, c := range []struct {
		origin, remote string
		cookie         bool
		want           string
	}{
		{"http://127.0.0.1", "127.0.0.1:5000", false, "войдите"},
		{"https://evil.invalid", "127.0.0.1:5000", true, "адрес страницы"},
		{"http://127.0.0.1", "203.0.113.7:1234", true, "адрес страницы"},
		{"http://127.0.0.1", "127.0.0.1:5000", true, "симуляторе"},
	} {
		req := httptest.NewRequest("POST", ownerPath, strings.NewReader(`{"operation":"challenge"}`))
		req.Host = "127.0.0.1"
		req.RemoteAddr = c.remote
		req.Header.Set("Origin", c.origin)
		req.Header.Set("X-VG", "1")
		req.Header.Set("X-VG-Token", "test-owner")
		if c.cookie {
			req.AddCookie(&http.Cookie{Name: "vg", Value: sessionCookie("test-owner", strconv.FormatInt(time.Now().Unix()+300, 10))})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if !strings.Contains(w.Body.String(), c.want) {
			t.Fatal(w.Body.String())
		}
	}
	if len(h.grants) != 0 {
		t.Fatal("unexpected challenge")
	}
}

// Disposable VM in a private network namespace. The SSH daemon at 127.0.0.1
// is the fixture there. No panel user fixture or password is reused elsewhere.
func TestHostedOwner(t *testing.T) {
	if os.Getenv("VG202_HOSTED") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated hosted runner only")
	}
	setup(t)
	Sim = false
	defer func() { Sim = true }()
	t.Setenv("VPNGUARD_SUPPORT_DIR", "")
	if err := setCfg("web.token", "owner-test"); err != nil {
		t.Fatal(err)
	}
	p := newOwnerPortal()
	expires := strconv.FormatInt(time.Now().Unix()+300, 10)
	sequence := 0
	call := func(body []byte) map[string]any {
		sequence++
		req := httptest.NewRequest("POST", ownerPath, bytes.NewReader(body))
		// Routed clients on a different subnet reach the panel by name.
		// Each request may arrive from a different proxy socket.
		req.Host = "gateway.lan:8765"
		req.RemoteAddr = "10.23.1." + strconv.Itoa(sequence) + ":5041"
		req.Header.Set("X-Forwarded-For", "192.168.3.15")
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.ParseIP("192.168.10.5"), Port: 8765}))
		req.Header.Set("Origin", "http://"+req.Host)
		req.Header.Set("X-VG", "1")
		req.AddCookie(&http.Cookie{Name: "vg", Value: sessionCookie("owner-test", expires)})
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		var response map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	var secret [32]byte
	rand.Read(secret[:])
	password := hex.EncodeToString(secret[:])
	passwd := exec.Command("/usr/sbin/chpasswd")
	passwd.Stdin = strings.NewReader("vgtestother:" + password + "\n")
	if err := passwd.Run(); err != nil {
		t.Fatal(err)
	}
	defer exec.Command("/usr/bin/passwd", "-l", "vgtestother").Run()
	js := `import {ownerEnvelope} from './web/owner.js';
 import {combinedKeys} from './web/combined.js';
 const keys=combinedKeys(crypto);
 let input='';for await(const chunk of process.stdin)input+=chunk;
 const [password,seed]=JSON.parse(input);
 const confirm=password?'owner-once':'owner-resume';
 console.log(JSON.stringify(ownerEnvelope(process.argv[1],{...keys.request,confirm,mode:'combined',operation:'open',minutes:'11',bind:'192.168.10.5',external:'',login:'vgtestother'},password,Buffer.from(seed,'hex'))))`
	rand.Read(secret[:])
	device := hex.EncodeToString(secret[:])
	for i, pass := range []string{"wrong-test-password", password, "", ""} {
		if i == 2 {
			p = newOwnerPortal()
		}
		if i == 3 {
			if call([]byte(`{"operation":"forget"}`))["error"] != nil {
				t.Fatal("revoke")
			}
		}
		j := call([]byte(`{"operation":"challenge"}`))
		if j["error"] != nil {
			t.Fatal(j["error"])
		}
		id := j["result"].(map[string]any)["challenge"].(string)
		cmd := exec.Command(os.Getenv("VG201_NODE"), "--input-type=module", "-e", js, id)
		body, _ := json.Marshal([]string{pass, device})
		cmd.Stdin = bytes.NewReader(body)
		cmd.Stderr = os.Stderr
		envelope, err := cmd.Output()
		if err != nil || bytes.Contains(envelope, []byte(password)) || bytes.Contains(envelope, []byte(device)) {
			t.Fatal("browser sealing", err)
		}
		reply := call(envelope)
		if i == 0 || i == 3 {
			if reply["error"] == nil || supportRunning() {
				t.Fatal("bad password or revoked browser accepted")
			}
			continue
		}
		if reply["error"] != nil {
			t.Fatal(reply["error"])
		}
		s := activeSupport.Load()
		if s == nil {
			t.Fatal("missing session")
		}
		defer s.Close()
		web, ssh := s.Endpoints()
		if web != "192.168.10.5:38473" || ssh != "192.168.10.5:38474" {
			t.Fatal("endpoints")
		}
		if _, err := os.Stat("/home/vgtestother/.ssh/vpnguard-allow-session"); !os.IsNotExist(err) {
			t.Fatal("permanent delegation")
		}
		s.Close()
		for n := 0; n < 100 && supportRunning(); n++ {
			time.Sleep(20 * time.Millisecond)
		}
		if supportRunning() || call(envelope)["error"] == nil {
			t.Fatal("replay or teardown")
		}
	}
}

func TestOwnerOriginAcrossRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, host, origin, fetch string
		want                      bool
	}{
		{"private IP", "192.168.1.66:8765", "http://192.168.1.66:8765", "", true},
		{"hostname", "gateway.lan:8765", "http://gateway.lan:8765", "", true},
		{"forwarded port", "gateway.lan:9080", "http://gateway.lan:9080", "", true},
		{"default port", "gateway.lan:80", "http://gateway.lan", "", true},
		{"IPv6", "[fd00::17]", "http://[fd00::17]", "", true},
		{"tailnet", "100.88.1.9", "http://100.88.1.9", "", true},
		{"proxy", "127.0.0.1:8765", "https://gateway.example", "same-origin", true},
		{"privacy mode", "gateway.example", "null", "same-origin", true},
		{"foreign site", "gateway.lan", "https://other.example", "", false},
		{"different port", "gateway.lan:8765", "http://gateway.lan", "", false},
		{"spoofed proxy", "gateway.lan", "https://other.example", "cross-site", false},
		{"other origin", "gateway.lan", "http://gateway.lan", "same-site", false},
		{"missing evidence", "gateway.lan", "", "", false},
		{"opaque", "gateway.lan", "null", "", false},
		{"invalid protocol", "gateway.lan", "file://gateway.lan", "", false},
		{"userinfo", "gateway.lan", "https://x@gateway.lan", "", false},
		{"bad path", "gateway.lan", "https://gateway.lan/sub", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", ownerPath, nil)
			r.Host = tc.host
			r.RemoteAddr = "10.12.14.50:5567"
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("X-Forwarded-Host", "other.example")
			r.Header.Set("X-Forwarded-For", "10.74.5.1")
			r.Header.Set("X-Real-IP", "192.168.1.12")
			r.Header.Set("Forwarded", "host=other.example")
			if tc.fetch != "" {
				r.Header.Set("Sec-Fetch-Site", tc.fetch)
			}
			if got := ownerOrigin(r); got != tc.want {
				t.Fatal("wrong origin decision", got)
			}
		})
	}
}
func TestOwnerBindingFollowsSession(t *testing.T) {
	r := httptest.NewRequest("POST", ownerPath, nil)
	r.Header.Set("Origin", "https://vpn.example")
	before := ownerBinding(r, "fixture-a")
	r.RemoteAddr = "10.51.1.9:4653"
	if before != ownerBinding(r, "fixture-a") || before == ownerBinding(r, "fixture-b") {
		t.Fatal("wrong panel binding")
	}
	r.Header.Set("Origin", "https://other.example")
	if before == ownerBinding(r, "fixture-a") {
		t.Fatal("cross-origin binding")
	}
	r.Header.Add("Origin", "https://vpn.example")
	if ownerOrigin(r) {
		t.Fatal("multiple origins")
	}
}
