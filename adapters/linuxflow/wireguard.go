package linuxflow

import (
	"encoding/base64"
	"strings"
)

// Peer identifies a public key on one specific interface. Never accept a
// full WireGuard dump, which could contain private or preshared keys.
type Peer struct{ Device, PublicKey string }

func (p Peer) Valid() bool {
	if p.Device == "" || p.Device == "." || p.Device == ".." || len(p.Device) > 15 || len(p.PublicKey) != 44 {
		return false
	}
	for _, c := range p.Device {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_-.+", c)) {
			return false
		}
	}
	key, err := base64.StdEncoding.Strict().DecodeString(p.PublicKey)
	return err == nil && len(key) == 32 && [32]byte(key) != [32]byte{}
}

// Handshakes consumes only the tab-separated output of
// wg show all latest-handshakes. Zero means no observed handshake.
func Handshakes(raw string, seen int64) (map[Peer]int64, error) {
	if len(raw) > 256<<10 || seen <= 0 || raw != "" && !strings.HasSuffix(raw, "\n") {
		return nil, ErrSnapshot
	}
	result := make(map[Peer]int64)
	for line := range strings.SplitSeq(strings.TrimSuffix(raw, "\n"), "\n") {
		if raw == "" {
			break
		}
		if len(line) > 96 || len(result) >= 2048 {
			return nil, ErrSnapshot
		}
		device, rest, _ := strings.Cut(line, "\t")
		key, stamp, _ := strings.Cut(rest, "\t")
		p := Peer{device, key}
		ts, ok := number(stamp, 63)
		_, duplicate := result[p]
		if !ok || int64(ts) > seen || !p.Valid() || duplicate {
			return nil, ErrSnapshot
		}
		result[p] = int64(ts)
	}
	return result, nil
}
