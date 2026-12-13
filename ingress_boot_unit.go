package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const ingressGuardUnit = "vpnguard-ingress-guard.service"

//go:embed deploy/vpnguard-ingress-guard.service
var ingressGuardUnitFile []byte

// Binary-only upgrades may predate the unit. Enable it for the next boot.
// The enrollment transaction installs the live nftables guard separately.
func enableIngressBootGuard(dir string, command func(string, ...string) (string, int)) error {
	out, code := command("systemctl", "show", "-p", "LoadState", "--value", ingressGuardUnit)
	if code != 0 {
		return fmt.Errorf("не удалось проверить службу %s: %s", ingressGuardUnit, strings.TrimSpace(out))
	}
	switch state := strings.TrimSpace(out); state {
	case "loaded":
	case "not-found":
		if err := installMissingIngressUnit(dir); err != nil {
			return err
		}
		if out, code = command("systemctl", "daemon-reload"); code != 0 {
			return fmt.Errorf("не удалось перечитать службы systemd: %s", strings.TrimSpace(out))
		}
	default:
		return fmt.Errorf("служба %s недоступна (LoadState=%q)", ingressGuardUnit, state)
	}
	if out, code = command("systemctl", "enable", ingressGuardUnit); code != 0 {
		return fmt.Errorf("не удалось включить службу %s: %s", ingressGuardUnit, strings.TrimSpace(out))
	}
	return nil
}

func installMissingIngressUnit(dir string) error {
	path := filepath.Join(dir, ingressGuardUnit)
	tmp, err := os.CreateTemp(dir, ".vpnguard-ingress-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(ingressGuardUnitFile); err == nil {
		err = tmp.Chmod(0644)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// Publish only a complete file and never replace a local unit or mask.
	if err = os.Link(tmp.Name(), path); !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode().IsRegular() {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Equal(data, ingressGuardUnitFile) {
			return nil // retry after an interrupted daemon-reload
		}
	}
	return fmt.Errorf("по пути %s уже существует другой файл службы", path)
}
