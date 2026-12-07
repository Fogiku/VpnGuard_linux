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
version=v1.0.8
archive="$temp/zapret2.tar.gz"
source="https://github.com/bol-van/zapret2/releases/download/$version/zapret2-$version.tar.gz"
curl --fail --location --silent --show-error --retry 2 --max-time 100 "$source" -o "$archive"
printf '%s  %s\n' fbd2c39941eea436dce5df4ab51fd19163f31d6b6b49131195400cc552fe77ff "$archive" | sha256sum --check
tar -xzf "$archive" -C "$temp" "zapret2-$version/binaries/linux-x86_64/nfqws2" \
    "zapret2-$version/lua/zapret-lib.lua" "zapret2-$version/lua/zapret-antidpi.lua"
mkdir "$root"
trap 'rm -rf -- "$temp" "$root"' EXIT
install -D -m 0755 "$temp/zapret2-$version/binaries/linux-x86_64/nfqws2" "$root/nfq2/nfqws2"
for lua in zapret-lib.lua zapret-antidpi.lua; do
    install -D -m 0644 "$temp/zapret2-$version/lua/$lua" "$root/lua/$lua"
done
modprobe nfnetlink_queue
unshare --net env VPNGUARD_TEST_NFQWS2_TRIAL=1 "$1" -test.run '^TestZapretTrialLinux$' -test.v
