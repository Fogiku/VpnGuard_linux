// Package amnezia parses handshake records and normalizes awg-quick profiles.
package amnezia

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"vpnguard/internal/provider/wireguard"
)

func LatestHandshake(output string, now int64) int64 {
	var latest int64
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		stamp, err := strconv.ParseInt(fields[1], 10, 64)
		if err == nil && stamp > latest && stamp <= now {
			latest = stamp
		}
	}
	return latest
}

func HandshakeStatus(stamp, now int64) (bool, string) {
	if stamp <= 0 || stamp > now {
		return false, "нет данных о рукопожатии"
	}
	age := now - stamp
	return age < 180, fmt.Sprintf("%d с назад", age)
}

func Table(lines []string, repair bool) (header int, found, allOff bool) {
	header = -1
	allOff = true
	inInterface := false
	for i, line := range lines {
		code, _, _ := strings.Cut(line, "#")
		trimmed := strings.TrimSpace(code)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inInterface = strings.EqualFold(trimmed, "[Interface]")
			if inInterface && header < 0 {
				header = i
			}
			continue
		}
		key, value, ok := strings.Cut(code, "=")
		if !inInterface || !ok || !strings.EqualFold(strings.TrimSpace(key), "Table") {
			continue
		}
		found = true
		old := strings.TrimSpace(value)
		if old == "off" {
			continue
		}
		allOff = false
		if repair {
			start := len(key) + 1 + len(value) - len(strings.TrimLeft(value, " \t"))
			lines[i] = line[:start] + "off" + line[start+len(old):]
		}
	}
	return
}

// Normalize проверяет конфигурацию и добавляет Table = off: маршрутами управляет VpnGuard, а не awg-quick.
func Normalize(text string) (string, error) {
	if err := wireguard.RejectHooks(text); err != nil {
		return "", err
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	for _, need := range []string{"[Interface]", "[Peer]", "PrivateKey", "PublicKey", "Endpoint"} {
		if !strings.Contains(text, need) {
			return "", errors.New("в конфигурации нет «" + need + "»")
		}
	}
	lines := strings.Split(text, "\n")
	header, found, _ := Table(lines, true)
	if header < 0 {
		return "", errors.New("в конфигурации нет секции [Interface]")
	}
	if !found {
		lines[header] += "\nTable = off"
	}
	return strings.TrimSpace(strings.Join(lines, "\n")) + "\n", nil
}
