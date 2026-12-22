#!/usr/bin/env bash
# Only a GitHub-hosted disposable Ubuntu worker may opt in. systemd owns
# the private mount namespace and destroys the tmpfs with the service.
set -euo pipefail
if [[ ${VPNGUARD_STORAGE_ENOSPC:-} != 1 || ${GITHUB_ACTIONS:-} != true ||
      ${RUNNER_ENVIRONMENT:-} != github-hosted || ${RUNNER_OS:-} != Linux ||
      ${RUNNER_ARCH:-} != X64 || $EUID == 0 ]]; then
    echo 'Requires explicit opt-in on a non-root GitHub-hosted Linux x64 runner.' >&2
    exit 1
fi

uid=$(id -u)
gid=$(id -g)
[[ -d /mnt && ! -L /mnt ]]
parent_ns=$(readlink /proc/self/ns/mnt)
parent_dev=$(stat -Lc %d /mnt)
unit="vpnguard-storage-$$.service"
log="${RUNNER_TEMP:?}/storage-enospc.log"
work=$(mktemp -d "$RUNNER_TEMP/storage-XXXXXXXX")
trap 'rm -f -- "$work/store.test"; rmdir -- "$work"' EXIT
GOPROXY=off GOWORK=off go test -buildvcs=false -mod=readonly -c -o "$work/store.test" ./internal/core/store

# No mount or umount on the host. The service runs the compiled test as
# the calling uid, with no capabilities or privilege escalation.
sudo -n systemd-run --quiet --collect --wait --pipe --unit="$unit" \
    --uid="$uid" --gid="$gid" -p NoNewPrivileges=yes -p 'CapabilityBoundingSet=' \
    -p RuntimeMaxSec=60s -p PrivateMounts=yes \
    -p "TemporaryFileSystem=/mnt:rw,nosuid,nodev,noexec,size=16M,mode=0700,uid=$uid,gid=$gid" \
    --setenv=TMPDIR=/mnt --setenv=SQLITE_TMPDIR=/mnt \
    --setenv=VPNGUARD_STORAGE_ENOSPC=1 --setenv="VPNGUARD_STORAGE_UNIT=$unit" \
    --setenv="VPNGUARD_STORAGE_PARENT_NS=$parent_ns" --setenv="VPNGUARD_STORAGE_PARENT_DEV=$parent_dev" \
    "$work/store.test" -test.v -test.timeout=45s -test.run='^TestWALTmpfsENOSPC$' 2>&1 | tee "$log"
# A skipped, renamed or accidentally filtered test must fail the CI step.
grep -q '^--- PASS: TestWALTmpfsENOSPC ' "$log"
