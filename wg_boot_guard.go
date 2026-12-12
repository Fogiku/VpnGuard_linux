package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var wgGuardInterface string
var wgGuardReady bool // written by the route transaction under applyMu

func wgBootGuardTable(iface string) string {
	return "vpnguard_boot_" + hex.EncodeToString([]byte(iface))
}

// The ready set starts empty in a cold kernel and survives a restart of
// wg-quick in the same boot. Only a successful routing apply opens the set.
// IPv6 is blocked independently of marks and readiness.
func wgBootGuardRules(iface string) (string, error) {
	if !extraIfaceName.MatchString(iface) || iface == "lo" {
		return "", fmt.Errorf("некорректный интерфейс WG-Server %q", iface)
	}
	return fmt.Sprintf(`add table inet %[1]s
add set inet %[1]s ready { type ifname; }
add chain inet %[1]s forward { type filter hook forward priority 10; policy accept; }
add chain inet %[1]s from_wg
flush chain inet %[1]s forward
flush chain inet %[1]s from_wg
add rule inet %[1]s forward oifname %[2]q meta nfproto ipv6 counter drop
add rule inet %[1]s forward iifname %[2]q jump from_wg
add rule inet %[1]s from_wg iifname @ready meta nfproto ipv4 meta mark != 0 return
add rule inet %[1]s from_wg counter drop
`, wgBootGuardTable(iface), iface), nil
}

func wgBootGuardReadyRules(iface string) string {
	return fmt.Sprintf("flush set inet %[1]s ready\nadd element inet %[1]s ready { %[2]q }\n", wgBootGuardTable(iface), iface)
}

func markWGBootGuardReady() error {
	if wgGuardInterface == "" || wgGuardReady {
		return nil
	}
	if out, code := S.Run(20*time.Second, wgBootGuardReadyRules(wgGuardInterface), "nft", "-f", "-"); code != 0 {
		return fmt.Errorf("не удалось открыть защиту WG-Server после настройки маршрутов: %s", strings.TrimSpace(out))
	}
	wgGuardReady = true
	return nil
}

// Leave the kernel and boot files owned by the previous release untouched
// until the guarded updater has committed the new binary.
func prepareWGBootGuard(iface string, install func(string) error) (deferred bool, err error) {
	applyMu.Lock()
	defer applyMu.Unlock()
	unlock, err := lockRouteFiles()
	if err != nil {
		return false, err
	}
	defer unlock()
	if _, err = os.Stat(filepath.Join(DataDir, releasePendingFile)); err == nil {
		return true, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	if !wgEnabled() {
		return false, nil
	}
	if wgGuardInterface != iface {
		err = install(iface)
	} else {
		err = nil
	}
	return false, err
}

func finishDeferredWGBootGuard(ctx context.Context, iface string) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var lastError string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if routesStarting.Load() {
			continue
		}
		deferred, err := prepareWGBootGuard(iface, installWGBootGuard)
		if deferred {
			continue
		}
		if err == nil {
			err = Apply("обновление VpnGuard подтверждено")
		}
		if err == nil {
			return
		}
		if lastError != err.Error() {
			Log("ERROR", "Защита WG-Server после подтверждения обновления: %v", err)
			lastError = err.Error()
		}
	}
}

func installWGBootGuard(iface string) error {
	rules, err := wgBootGuardRules(iface)
	if err != nil {
		return err
	}
	if out, code := S.Run(20*time.Second, rules, "nft", "-f", "-"); code != 0 {
		return fmt.Errorf("защита WG-Server при загрузке: %s", strings.TrimSpace(out))
	}
	const configDir = "/etc/vpnguard"
	dropInDir := filepath.Join("/etc/systemd/system", "wg-quick@"+iface+".service.d")
	for _, dir := range []string{configDir, dropInDir} {
		if err = os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	rulePath := filepath.Join(configDir, "wg-boot-"+iface+".nft")
	if err = savePrivateFile(rulePath, []byte(rules)); err != nil {
		return err
	}
	checkPath := filepath.Join(configDir, "wg-boot-check.awk")
	const check = `BEGIN { FS = "=" }
{
  key = $1
  gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
  if (tolower(key) ~ /^(preup|postup|predown|postdown)$/) {
    print "VpnGuard: WireGuard shell hooks are disabled" > "/dev/stderr"
    exit 1
  }
}
`
	if err = savePrivateFile(checkPath, []byte(check)); err != nil {
		return err
	}
	dropIn := "[Service]\nExecStartPre=nft -f " + rulePath +
		"\nExecStartPre=awk -f " + checkPath + " /etc/wireguard/" + iface + ".conf\n"
	if err = savePrivateFile(filepath.Join(dropInDir, "90-vpnguard-boot-guard.conf"), []byte(dropIn)); err != nil {
		return err
	}
	if out, code := run("systemctl", "daemon-reload"); code != 0 {
		return fmt.Errorf("переинициализация systemd для защиты WG-Server: %s", strings.TrimSpace(out))
	}
	wgGuardInterface = iface
	return nil
}
