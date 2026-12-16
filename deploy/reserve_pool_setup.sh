#!/bin/sh
set -eu
umask 022
export DEBIAN_FRONTEND=noninteractive
export PLAYWRIGHT_BROWSERS_PATH=/opt/vpnguard-reserve/browsers
apt-get -o DPkg::Lock::Timeout=120 update -q
apt-get -o DPkg::Lock::Timeout=120 install -qy --no-remove python3-venv udhcpc xvfb xauth curl ca-certificates dnsutils nftables iproute2 util-linux
# Existing installations can contain just the daemon and Lua. Supply the
# upstream scripts separately without replacing a running installation.
if [ ! -x /opt/zapret2/blockcheck2.sh ] || [ ! -x /opt/zapret2/mdig/mdig ] || [ ! -f /opt/zapret2/blockcheck2.d/custom/10-list.sh ]; then
    support=/opt/vpnguard-reserve/blockcheck-v1.0.9
    if [ ! -d "$support" ]; then
        mkdir -p /opt/vpnguard-reserve
        stage=$(mktemp -d /opt/vpnguard-reserve/.stage-XXXXXX)
        trap 'rm -rf "$stage"' EXIT
        case $(uname -m) in
            x86_64) arch=linux-x86_64 ;;
            aarch64) arch=linux-arm64 ;;
            *) exit 2 ;;
        esac
        curl --fail --location --proto '=https' --max-time 120 --max-filesize 20971520 \
            https://github.com/bol-van/zapret2/releases/download/v1.0.9/zapret2-v1.0.9.tar.gz -o "$stage/z.tgz"
        echo "00144e38f19ad1a82e5671310fcf854f0a27a7af3a17e2038b027336eb8caac6  $stage/z.tgz" | sha256sum -c -
        root=zapret2-v1.0.9
        tar -xzf "$stage/z.tgz" -C "$stage" "$root/common" "$root/blockcheck2.sh" "$root/blockcheck2.d/custom" "$root/binaries/$arch/mdig"
        install -D -m 755 "$stage/$root/binaries/$arch/mdig" "$stage/$root/mdig/mdig"
        mv -T "$stage/$root" "$support"
        rm -rf "$stage"
        trap - EXIT
    fi
fi
python3 -m venv /opt/vpnguard-reserve
/opt/vpnguard-reserve/bin/python -m pip install --disable-pip-version-check 'playwright>=1.55,<2'
/opt/vpnguard-reserve/bin/python -m playwright install --with-deps chromium

# Ubuntu restricts unprivileged user namespaces. Scope the exception to the
# root-installed Playwright executable and keep Chromium's sandbox enabled.
if [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || true)" = 1 ]; then
    cat > /etc/apparmor.d/vpnguard-reserve-chromium <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>
profile vpnguard-reserve-chromium /opt/vpnguard-reserve/browsers/chromium_headless_shell-[0-9]*/chrome-headless-shell-linux64/chrome-headless-shell flags=(unconfined) {
  userns,
}
profile vpnguard-reserve-native /opt/vpnguard-reserve/browsers/chromium-[0-9]*/chrome-linux64/chrome flags=(unconfined) {
  userns,
}
PROFILE
    apparmor_parser -r /etc/apparmor.d/vpnguard-reserve-chromium
fi
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
chown nobody "$home"
runuser -u nobody -- env HOME="$home" /opt/vpnguard-reserve/bin/python -c 'from playwright.sync_api import sync_playwright
with sync_playwright() as p: p.chromium.launch(chromium_sandbox=True).close()'
