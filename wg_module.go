package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Called under the WG operation lock, applyMu and the route file lease.
func changeWGModule(enabled bool) error {
	iface := wgMod.iface()
	if !extraIfaceName.MatchString(iface) || iface == "lo" {
		return fmt.Errorf("некорректный интерфейс WG-Server")
	}
	previous := wgEnabled()
	if enabled == previous {
		return nil
	}
	if enabled {
		if _, err := readDNSClientSettings(map[string]string{"modules.wg": "true"}); err != nil {
			return err
		}
		if iface == wanIface() {
			return fmt.Errorf("интерфейс %s используется для WAN", iface)
		}
		if _, err := parseIngress(cfg(ingressConfigKey, ""), iface, wgMod.subnet()); err != nil {
			return fmt.Errorf("конфликт WG-Server с настроенным входом: %w", err)
		}
		if !Sim {
			for _, name := range []string{"wg", "wg-quick"} {
				if _, err := exec.LookPath(name); err != nil {
					return fmt.Errorf("для включения WG-Server установите wireguard-tools: %w", err)
				}
			}
			if _, err := os.Stat(filepath.Join(DataDir, "wg.json")); os.IsNotExist(err) {
				if _, err = os.Stat("/sys/class/net/" + iface); err == nil {
					return fmt.Errorf("интерфейс %s уже занят", iface)
				}
				if _, err = os.Stat(wgMod.confPath()); err == nil {
					return fmt.Errorf("существует конфигурация %s без базы клиентов VpnGuard", iface)
				}
			}
			if err := installWGBootGuard(iface); err != nil {
				return errors.Join(err, removeWGBootGuard(iface))
			}
			wgGuardReady = false
		}
	} else {
		wasActive := active(wgMod.unit())
		state, _ := run("systemctl", "is-enabled", wgMod.unit())
		restore := func(cause error) error {
			if strings.TrimSpace(state) == "enabled" {
				cause = errors.Join(cause, wgService("enable", wgMod.unit()))
			}
			if wasActive {
				cause = errors.Join(cause, wgService("start", wgMod.unit()))
			}
			return cause
		}
		if out, code := run("systemctl", "disable", "--now", wgMod.unit()); code != 0 || active(wgMod.unit()) {
			return restore(fmt.Errorf("остановка WG-Server: %s", strings.TrimSpace(out)))
		}
		if err := setCfg("modules.wg", "false"); err != nil {
			return restore(err)
		}
	}
	if enabled {
		if err := setCfg("modules.wg", "true"); err != nil {
			if !Sim {
				wgGuardInterface = ""
				return errors.Join(err, removeWGBootGuard(iface))
			}
			return err
		}
	}
	if !enabled {
		wgMod.setSt(-1, false, "Отключён", "")
		if !Sim {
			if err := removeWGBootGuard(iface); err != nil {
				return err
			}
		}
		wgGuardInterface, wgGuardReady = "", false
	}
	if zones, err := configuredIngress(); err != nil {
		return err
	} else if len(zones) > 0 && !Sim {
		if out, code := S.Run(20*time.Second, ingressGuardRules(zones, activeWGInterface()), "nft", "-f", "-"); code != 0 {
			return fmt.Errorf("обновление защиты LAN: %s", out)
		}
	}
	return nil
}

func removeWGBootGuard(iface string) error {
	// The service is already stopped. Only remove the individually owned drop-in and rules.
	for _, p := range []string{filepath.Join("/etc/systemd/system", "wg-quick@"+iface+".service.d", "90-vpnguard-boot-guard.conf"), filepath.Join("/etc/vpnguard", "wg-boot-"+iface+".nft")} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if out, code := run("systemctl", "daemon-reload"); code != 0 {
		return fmt.Errorf("systemd: %s", out)
	}
	table := wgBootGuardTable(iface)
	if out, code := S.Run(20*time.Second, "add table inet "+table+"\ndelete table inet "+table+"\n", "nft", "-f", "-"); code != 0 {
		return fmt.Errorf("удаление защиты WG: %s", out)
	}
	return nil
}
