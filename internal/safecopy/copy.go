// Package safecopy protects an allowlisted snapshot of gateway configuration.
// Archives are data only. Decoding never runs commands or modifies live state.
package safecopy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	magic      = "VGCONFIG1\x00"
	maxFiles   = 512
	maxBytes   = 16 << 20
	MaxArchive = 24 << 20
	saltSize   = 16
)

var (
	ErrInvalid  = errors.New("неверный пароль, несовместимая версия или повреждённая копия")
	ErrBusy     = errors.New("есть незавершённая операция или данные изменились, повторите после завершения")
	ErrSource   = errors.New("не удалось проверить файлы настроек или превышен лимит копии")
	ErrPassword = errors.New("для копии нужен отдельный пароль от 16 символов до 256 байт")
)

// Fixed logical paths also constrain extraction of archives from other hosts.
// Logs, transient journals, executable helpers and previously made copies are excluded.
var groups = map[string][]string{
	"data": {
		"config.json", "routes.json", "route-assignments.json", "wg.json", "zapret2.json",
		"service-learning.json", "flow-behavior-v1.json", "zapret-experience.json", "zapret-draft.json",
		"zapret-search.json", "recovery-optimizer.json", "recovery-experience.json",
		"recovery-application-search.json", "strategy-ledger-*.json", "strategy-search-*.json",
	},
	"etc/vpnguard":                          {"web.env", "nfqws2.args", "zapret-*.txt"},
	"etc/vpnguard/olcrtc-peers":             {"*.yaml"},
	"etc/amnezia/amneziawg":                 {"*.conf"},
	"etc/wireguard":                         {"*.conf"},
	"etc/netplan":                           {"*.yaml"},
	"etc/systemd/system":                    {"vpnguard.service", "vpnguard-*.service", "vpnguard-*.timer"},
	"etc/systemd/system/vpnguard.service.d": {"*.conf"},
}

func allowed(name string) bool {
	if len(name) > 320 || strings.ContainsAny(name, "\\\x00\n\r") || !utf8.ValidString(name) {
		return false
	}
	dir, base := path.Dir(name), path.Base(name)
	if dir+"/"+base != name || strings.HasPrefix(base, ".") || len(base) > 255 {
		return false
	}
	for _, pattern := range groups[dir] {
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
	}
	return false
}

type Snapshot struct {
	Version  string            `json:"version"`
	Captured time.Time         `json:"capturedUtc"`
	Files    map[string][]byte `json:"files"`
}

func (s Snapshot) valid(version string) bool {
	if version == "" || version != s.Version || s.Captured.IsZero() || len(s.Files) > maxFiles {
		return false
	}
	var config map[string]string
	if json.Unmarshal(s.Files["data/config.json"], &config) != nil || config == nil {
		return false
	}
	total := 0
	for name, data := range s.Files {
		total += len(data)
		if total > maxBytes || !allowed(name) || (strings.HasSuffix(name, ".json") && (!json.Valid(data) || bytes.Equal(bytes.TrimSpace(data), []byte("null")))) {
			return false
		}
	}
	return true
}

func (s Snapshot) Size() int {
	n := 0
	for _, b := range s.Files {
		n += len(b)
	}
	return n
}

// The format fixes KDF parameters so an untrusted header cannot amplify work.
// Go's random-nonce GCM prefixes the nonce and authenticates the header as AAD.
func box(password, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(password, salt, 3, 64*1024, 2, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func ValidPassword(password []byte) bool {
	return len(password) <= 256 && utf8.Valid(password) && !bytes.ContainsAny(password, "\r\n\x00") && utf8.RuneCount(bytes.TrimSpace(password)) >= 16
}

func (s Snapshot) Encrypt(password []byte) ([]byte, error) {
	if !ValidPassword(password) {
		return nil, ErrPassword
	}
	if !s.valid(s.Version) {
		return nil, ErrSource
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, ErrSource
	}
	defer clear(raw)
	header := make([]byte, len(magic)+saltSize)
	copy(header, magic)
	salt := header[len(magic):]
	rand.Read(salt)
	a, err := box(password, salt)
	if err != nil {
		return nil, err
	}
	return append(header, a.Seal(nil, nil, raw, header)...), nil
}

func Decrypt(r io.Reader, password []byte, version string) (Snapshot, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxArchive+1))
	const offset = len(magic) + saltSize
	if err != nil || len(data) > MaxArchive || len(data) < offset+28 || !bytes.HasPrefix(data, []byte(magic)) || len(password) > 256 {
		return Snapshot{}, ErrInvalid
	}
	a, err := box(password, data[len(magic):offset])
	if err != nil {
		return Snapshot{}, err
	}
	raw, err := a.Open(nil, nil, data[offset:], data[:offset])
	if err != nil {
		return Snapshot{}, ErrInvalid
	}
	defer clear(raw)
	var s Snapshot
	if json.Unmarshal(raw, &s) != nil || !s.valid(version) {
		return Snapshot{}, ErrInvalid
	}
	return s, nil
}
