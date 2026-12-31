package support

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// External HTTP has no bearer fallback. Each session uses a fresh gateway
// X25519 key. Both public keys are exchanged through the admin and operator
// channels. Nothing on the public listener can replace them.
type sealedHTTP struct {
	auth []byte
	aead cipher.AEAD
	mu   sync.Mutex
	seen map[string]int64
}

func newSealedHTTP(operator string) (*sealedHTTP, string, error) {
	invalid := errors.New("укажите открытый ключ X25519 оператора в формате Base64")
	if len(operator) != 44 {
		return nil, "", invalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(operator)
	if err != nil {
		return nil, "", invalid
	}
	peer, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return nil, "", invalid
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	shared, err := key.ECDH(peer)
	if err != nil {
		return nil, "", invalid
	}
	pub := key.PublicKey().Bytes()
	material, err := hkdf.Key(sha256.New, shared, nil, "vpnguard-http-v1\x00"+string(pub)+string(raw), 64)
	if err != nil {
		return nil, "", err
	}
	block, err := aes.NewCipher(material[32:])
	if err != nil {
		return nil, "", err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, "", err
	}
	return &sealedHTTP{auth: material[:32], aead: aead, seen: make(map[string]int64)}, base64.StdEncoding.EncodeToString(pub), nil
}

const commandPrefix = "/v1/diagnostics/commands/"

func (h *sealedHTTP) authorize(header, method, uri string, now int64) []byte {
	// The same authenticated request is the associated data of its reply.
	value, ok := strings.CutPrefix(header, "VG1 ")
	if !ok || len(value) > 120 {
		return nil
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 || len(parts[1]) != 32 || len(parts[2]) != 64 {
		return nil
	}
	ts, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || ts < now-60 || ts > now+60 {
		return nil
	}
	if _, err = hex.DecodeString(parts[1]); err != nil {
		return nil
	}
	sig, err := hex.DecodeString(parts[2])
	if err != nil {
		return nil
	}
	aad := []byte(method + "\n" + uri + "\n" + parts[0] + "\n" + parts[1])
	mac := hmac.New(sha256.New, h.auth)
	mac.Write(aad)
	if !hmac.Equal(mac.Sum(nil), sig) {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for nonce, expiry := range h.seen {
		if expiry < now {
			delete(h.seen, nonce)
		}
	}
	if _, used := h.seen[parts[1]]; used || len(h.seen) >= 1024 {
		return nil
	}
	h.seen[parts[1]] = ts + 60
	return aad
}

func (s *Session) serveSealed(w http.ResponseWriter, r *http.Request, name string) {
	var aad []byte
	if len(r.Header.Values("Authorization")) == 1 {
		aad = s.direct.sealed.authorize(r.Header.Get("Authorization"), r.Method, r.RequestURI, time.Now().Unix())
	}
	if aad == nil {
		s.audit("HTTP+AES denied")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	data, ok := s.diagnosticRequest(name)
	if !ok {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	ciphertext := s.direct.sealed.aead.Seal(nil, nil, data, aad)

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(ciphertext)
}
