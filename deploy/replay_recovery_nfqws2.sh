#!/bin/sh
# Run only inside a disposable Linux VM with no production zapret2 installation.
set -eu

if [ "$#" -ne 1 ] || [ ! -x "$1" ]; then
    echo "Usage: sudo $0 /path/to/vpnguard.test" >&2
    exit 2
fi
root=/opt/zapret2
if [ -e "$root" ] || [ -L "$root" ]; then
    echo "An existing zapret2 installation prevents use of the disposable fixture" >&2
    exit 2
fi
temp="$(mktemp -d)"
trap 'rm -rf -- "$temp"' EXIT
version=v1.0.9
archive="$temp/zapret2.tar.gz"
source="https://github.com/bol-van/zapret2/releases/download/$version/zapret2-$version.tar.gz"
curl --fail --location --silent --show-error --retry 2 --max-time 100 "$source" -o "$archive"
printf '%s  %s\n' 00144e38f19ad1a82e5671310fcf854f0a27a7af3a17e2038b027336eb8caac6 "$archive" | sha256sum --check
trap 'rm -rf -- "$temp" "$root"' EXIT
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=deploy python3 - "$archive" <<'PYINSTALL'
import sys
from unittest.mock import patch
import install_ubuntu as z
with patch.object(z.OPEN, 'open', return_value=open(sys.argv[1], 'rb')):
    z.install_zapret(None)
PYINSTALL
modprobe nfnetlink_queue
unshare --net env VPNGUARD_TEST_NFQWS2_TRIAL=1 "$1" -test.run '^TestZapretTrialLinux$' -test.v

if ! command -v nslookup >/dev/null && ! command -v host >/dev/null; then
    apt-get install -y --no-install-recommends dnsutils
fi
unshare --net --mount --propagation private -- python3 deploy/replay_blockcheck.py "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)"
