package support

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestExternalHTTP(t *testing.T) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := private.PublicKey().Bytes()
	o := DirectOptions{Mode: "sealed", Hours: 1, Operator: base64.StdEncoding.EncodeToString(pub), External: "203.0.113.8", Bind: "192.168.11.6"}
	var calls atomic.Int32
	report := []byte(`{"test":"report is private"}`)
	s, info, err := startDirect(o, func(context.Context) ([]byte, error) { calls.Add(1); return report, nil }, func(string) {},
		func() map[netip.Addr]int { return map[netip.Addr]int{netip.MustParseAddr(o.Bind): 4} },
		func(network, address string) (net.Listener, error) {
			if address != o.Bind+":38473" {
				t.Fatal(address)
			}
			return net.Listen("tcp4", "127.0.0.1:0")
		})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr, ssh := s.Endpoints()
	if ssh != "" || info.SSH != "" || info.HTTP != "" || info.HTTPS != "" || info.Certificate != "" || info.Sealed != o.External+":38473" {
		t.Fatal("unexpected access")
	}
	if info.CheckURL != "http://203.0.113.8:38473/" {
		t.Fatal("missing external check URL")
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
	root, err := client.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	page, err := io.ReadAll(root.Body)
	root.Body.Close()
	if err != nil || root.StatusCode != 200 || !bytes.Contains(page, []byte("Шлюз доступен")) || bytes.Contains(page, report) || calls.Load() != 0 {
		t.Fatal("public page")
	}
	if _, tcp, reports := s.ReplyStatus(); tcp != 1 || reports != 0 {
		t.Fatal("public page counted as report", tcp, reports)
	}
	keys := operatorKeysForTest(t, private, info.ServerKey)
	get := func(header string, status int) []byte {
		t.Helper()
		r, _ := http.NewRequest("GET", "http://"+addr+Path, nil)
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != status || bytes.Contains(data, report) || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("unexpected external HTTP response", res.StatusCode, err)
		}
		return data
	}
	get("", 401)
	get("Bearer "+strings.Repeat("0", 64), 401)
	expired, _ := signedRequestForTest(keys, time.Now().Unix()-120)
	get(expired, 401)
	h, aad := signedRequestForTest(keys, time.Now().Unix())
	get(h[:len(h)-2]+"zz", 401)
	if calls.Load() != 0 {
		t.Fatal("unauthorized snapshot")
	}
	data := get(h, 200)
	if _, _, reports := s.ReplyStatus(); reports != 1 {
		t.Fatal("missing report", reports)
	}
	get(h, 401)
	if calls.Load() != 1 || len(data) < 28 {
		t.Fatal("replay or invalid response")
	}
	block, err := aes.NewCipher(keys[32:])
	if err != nil {
		t.Fatal(err)
	}
	a, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := a.Open(nil, data[:12], data[12:], aad)
	if err != nil || !bytes.Equal(plain, report) {
		t.Fatal("report failed verification")
	}
	if _, err = a.Open(nil, data[:12], data[12:], nil); err == nil {
		t.Fatal("wrong request accepted")
	}
	data[len(data)-1] ^= 1
	if _, err = a.Open(nil, data[:12], data[12:], aad); err == nil {
		t.Fatal("modified report accepted")
	}
	for _, bad := range []string{"", strings.Repeat("x", 44), base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		if _, _, err := newSealedHTTP(bad); err == nil {
			t.Fatal("invalid public key")
		}
	}
}

func operatorKeysForTest(t *testing.T, private *ecdh.PrivateKey, serverKey string) []byte {
	t.Helper()
	pub := private.PublicKey().Bytes()
	pk, err := base64.StdEncoding.DecodeString(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.X25519().NewPublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := hkdf.Key(sha256.New, shared, nil, "vpnguard-http-v1\x00"+string(pk)+string(pub), 64)
	if err != nil {
		t.Fatal(err)
	}

	return keys
}
func signedRequestForTest(keys []byte, ts int64) (string, []byte) {
	nonce := strings.Repeat("3a", 16)
	aad := fmt.Appendf(nil, "GET\n%s\n%d\n%s", Path, ts, nonce)
	mac := hmac.New(sha256.New, keys[:32])
	mac.Write(aad)
	return fmt.Sprintf("VG1 %d.%s.%x", ts, nonce, mac.Sum(nil)), aad
}
