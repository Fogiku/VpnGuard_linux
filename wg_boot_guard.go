package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A separate nftables table also protects the boot interval when the IPv4
// policy table does not exist. The policy classifier sets the packet mark in
// prerouting, before this forward chain. IPv6 remains fail-closed.
func wgBootGuardRules(iface string) (string, error) {
	if !extraIfaceName.MatchString(iface) || iface == "lo" {
		return "", fmt.Errorf("некорректный интерфейс WG-Server %q", iface)
	}
	table := "vpnguard_boot_" + hex.EncodeToString([]byte(iface))
	return fmt.Sprintf(`table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
  chain forward {
    type filter hook forward priority 10; policy accept;
    iifname %[2]q meta nfproto ipv6 counter drop
    oifname %[2]q meta nfproto ipv6 counter drop
    iifname %[2]q meta mark 0 counter drop
  }
}
`, table, iface), nil
}

func installWGBootGuard(iface string) error {
	if _, real := S.(realSys); !real {
		return nil
	}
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
	return nil
}
