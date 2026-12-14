// Package wireguard validates configuration shared by WG and AWG adapters.
package wireguard

import (
	"errors"
	"strings"
)

func RejectHooks(text string) error {
	for _, line := range strings.Split(text, "\n") {
		key, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "preup", "postup", "predown", "postdown":
			return errors.New("WG-Server: PreUp, PostUp, PreDown и PostDown запрещены; перенесите команды в отдельную службу администратора")
		}
	}
	return nil
}
