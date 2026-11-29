#!/bin/sh
set -eu
umask 022
export DEBIAN_FRONTEND=noninteractive
export PLAYWRIGHT_BROWSERS_PATH=/opt/vpnguard-reserve/browsers
apt-get -o DPkg::Lock::Timeout=120 update -q
apt-get -o DPkg::Lock::Timeout=120 install -qy --no-remove python3-venv udhcpc
python3 -m venv /opt/vpnguard-reserve
/opt/vpnguard-reserve/bin/python -m pip install --disable-pip-version-check 'playwright>=1.55,<2'
/opt/vpnguard-reserve/bin/python -m playwright install --with-deps chromium
