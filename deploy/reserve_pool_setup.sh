#!/bin/sh
set -eu
umask 022
export DEBIAN_FRONTEND=noninteractive
export PLAYWRIGHT_BROWSERS_PATH=/opt/vpnguard-reserve/browsers
apt-get -o DPkg::Lock::Timeout=120 update -q
apt-get -o DPkg::Lock::Timeout=120 install -qy --no-remove python3-venv udhcpc xvfb xauth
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
