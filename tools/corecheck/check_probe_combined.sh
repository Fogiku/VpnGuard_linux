#!/usr/bin/env bash
# Disposable runners only. The fixed, locked system identity exists solely
# in a private account database mounted read-only inside the transient unit.
# No host logins, existing cgroups or kernel security settings are changed.
set -euo pipefail

if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ||
      ${RUNNER_OS:-} != Linux || ${RUNNER_ARCH:-} != X64 || $EUID == 0 ]] ||
   ! grep -qx 'ID=ubuntu' /etc/os-release || ! grep -qx 'VERSION_ID="24.04"' /etc/os-release; then
    echo 'Requires a disposable GitHub-hosted Ubuntu 24.04 amd64 runner.' >&2
    exit 1
fi
mode=${VPNGUARD_COMBINED_REFUSAL:-fail}
[[ $mode == fail || $mode == verify ]]
unit="vpnguard-ci-combined-$$.service"
name="vgprobe-$$"
unused() {
    local db
    for db in passwd group; do
        if getent "$db" "$1" >/dev/null; then
            return 1
        elif [[ $? != 2 ]]; then
            return 1
        fi
    done
}
unused "$name" || exit 1
idnum=
for ((candidate=938; candidate>=900; candidate--)); do
    if unused "$candidate"; then
        idnum=$candidate
        break
    fi
done
[[ -n $idnum ]]

work=$(mktemp -d "${RUNNER_TEMP:?}/combined-XXXXXXXX")
private=
cleanup() {
    if [[ $private == /run/vg-ci-???????? ]]; then
        sudo -n rm -f -- "$private/passwd" "$private/group"
        sudo -n rmdir -- "$private"
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/fixtures" "$work/account" "$work/account/etc"
conf="$work/account/usr/lib/sysusers.d"
mkdir -p "$conf"
printf 'g %s %s\nu %s %s:%s "VpnGuard module" /nonexistent /usr/sbin/nologin\n' \
    "$name" "$idnum" "$name" "$idnum" "$idnum" >"$conf/probe.conf"
systemd-sysusers --root="$work/account"
chmod 0600 "$work/account/etc/shadow"
grep -q "^$name:!" "$work/account/etc/shadow"
grep -Fxq "$name:x:$idnum:$idnum:VpnGuard module:/nonexistent:/usr/sbin/nologin" "$work/account/etc/passwd"
grep -Fxq "$name:x:$idnum:" "$work/account/etc/group"

export CGO_ENABLED=0 GOWORK=off GOPROXY=off
go build -buildvcs=false -mod=readonly -trimpath -o "$work/fixtures/probe" ./internal/core/moduleipc/testdata/filesystem
go test -buildvcs=false -mod=readonly -c -o "$work/fixtures/preflight.test" ./internal/core/moduleipc
go test -buildvcs=false -mod=readonly -c -o "$work/fixtures/service.test" ./internal/core/moduletest
cat > "$work/fixtures/check" <<'HARNESS'
set -euo pipefail
/run/fixtures/preflight.test -test.v -test.timeout=50s -test.run="^TestCombinedPreflight$" 2>&1 | tee /tmp/preflight.log
grep -q "^--- PASS: TestCombinedPreflight " /tmp/preflight.log
if grep -Fq "kernel refused isolated launch:" /tmp/preflight.log; then
    export VPNGUARD_EXPECT_NAMESPACE_REFUSAL=1
fi
group="/sys/fs/cgroup/system.slice/$VPNGUARD_COMBINED_UNIT/service"
mkdir "$group"
trap "rmdir \"$group\"" EXIT
echo "10000 100000" > "$group/cpu.max"
echo "67108864" > "$group/memory.max"
echo 32 > "$group/pids.max"
/run/fixtures/service.test -test.v -test.timeout=100s -test.run="^TestPermanentServiceCombined$"
HARNESS
chmod 0555 "$work/fixtures/"*
chmod 0755 "$work/fixtures"
private=$(sudo -n mktemp -d /run/vg-ci-XXXXXXXX)
sudo -n install -o root -g root -m 0444 -- "$work/account/etc/passwd" "$work/account/etc/group" "$private/"
unused "$name" && unused "$idnum" || exit 1
log="$RUNNER_TEMP/probe-combined.log"
# systemd applies the numeric identity before the test reads the database.
# These mounts belong to this unit only. Both clients run unprivileged.
sudo -n systemd-run --quiet --collect --wait --pipe --unit="$unit" \
    -p "User=$idnum" -p "Group=$idnum" -p PrivateTmp=yes \
    -p NoNewPrivileges=yes -p 'CapabilityBoundingSet=' \
    -p 'Delegate=cpu memory pids' -p DelegateSubgroup=harness \
    -p TasksMax=128 -p CPUQuota=50% -p MemoryMax=256M -p RuntimeMaxSec=180s \
    -p "BindReadOnlyPaths=$work/fixtures:/run/fixtures $private/passwd:/etc/passwd $private/group:/etc/group" \
    --setenv=GOMAXPROCS=2 --setenv="VPNGUARD_COMBINED_UNIT=$unit" \
    --setenv="VPNGUARD_COMBINED_ACCOUNT=$name" --setenv=VPNGUARD_LANDLOCK_PROBE=/run/fixtures/probe \
    /bin/bash /run/fixtures/check 2>&1 | tee "$log"
grep -q '^--- PASS: TestPermanentServiceCombined ' "$log"
unused "$name" && unused "$idnum" || exit 1
if grep -Fq 'COMBINED_REFUSED ' "$log"; then
    grep -Fq 'kernel refused isolated launch:' "$log"
    echo '::warning::Verified refusal without fallback. Full combined isolation remains unconfirmed.'
    [[ $mode == verify ]] || exit 1
else
    grep -Fq 'COMBINED_CONFIRMED ' "$log"
fi
