#!/usr/bin/env bash
# A disposable hosted runner only. The service manager creates an ephemeral
# identity. The unprivileged test installs its matching account into a private
# root and changes limits only in a freshly delegated child cgroup.
set -euo pipefail
if [[ ${GITHUB_ACTIONS:-} != true || ${RUNNER_ENVIRONMENT:-} != github-hosted ||
      ${RUNNER_OS:-} != Linux || ${RUNNER_ARCH:-} != X64 || $EUID == 0 ]] ||
   ! grep -qx 'ID=ubuntu' /etc/os-release || ! grep -qx 'VERSION_ID="24.04"' /etc/os-release; then
    echo 'Requires a disposable GitHub-hosted Ubuntu 24.04 amd64 runner.' >&2
    exit 1
fi

unit="vpnguard-ci-limits-$$.service"
name="vgprobe-$$"
unused() {
    local database
    for database in passwd group; do
        if getent "$database" "$name" >/dev/null; then
            return 1
        elif [[ $? != 2 ]]; then
            return 1
        fi
    done
}
unused || { echo "Refusing an existing account or group." >&2; exit 1; }

work=$(mktemp -d "${RUNNER_TEMP:?}/probe-limits-XXXXXXXX")
trap 'rm -f -- "$work/launcher.test" "$work/probe" "$work/pressure"; rmdir -- "$work"' EXIT
export CGO_ENABLED=0 GOWORK=off GOPROXY=off
go build -buildvcs=false -mod=readonly -trimpath -o "$work/probe" ./internal/core/moduleipc/testdata/filesystem
go build -buildvcs=false -mod=readonly -trimpath -ldflags="-X main.exercise=pressure" -o "$work/pressure" ./internal/core/moduleipc/testdata/filesystem
go test -buildvcs=false -mod=readonly -c -o "$work/launcher.test" ./internal/core/moduleipc
chmod 0555 "$work/launcher.test" "$work/probe" "$work/pressure"
chmod 0755 "$work"

log="$RUNNER_TEMP/probe-limits-service.log"
sudo -n systemd-run --quiet --collect --wait --pipe --unit="$unit" \
    -p DynamicUser=yes -p "User=$name" -p PrivateTmp=yes \
    -p NoNewPrivileges=yes -p 'CapabilityBoundingSet=' \
    -p 'Delegate=cpu memory pids' -p DelegateSubgroup=harness \
    -p OOMPolicy=continue -p TasksMax=128 -p CPUQuota=50% -p MemoryMax=256M -p RuntimeMaxSec=90s \
    -p "BindReadOnlyPaths=$work:/run/fixtures" \
    --setenv=GOMAXPROCS=2 --setenv="VPNGUARD_LIMITS_UNIT=$unit" \
    --setenv=VPNGUARD_PRESSURE_PROBE=/run/fixtures/pressure \
    --setenv=VPNGUARD_LANDLOCK_PROBE=/run/fixtures/probe \
    /usr/bin/env /run/fixtures/launcher.test -test.v -test.timeout=75s -test.run='^TestDelegatedProbeLimits$' 2>&1 | tee "$log"
grep -q '^--- PASS: TestDelegatedProbeLimits ' "$log"
grep -q 'Landlock + cgroup v2: pids.events max ' "$log"

grep -q 'cgroup pressure: nr_throttled .* oom_kill .* healthy retry' "$log"

# The transient unit owns both the account and the delegation. Do not
# manually alter users, memberships or service cgroups on the runner.
for ((attempt=0; attempt<50; attempt++)); do
    if [[ ! -e /sys/fs/cgroup/system.slice/$unit ]] && unused; then
        echo 'Temporary account and delegated cgroup released.'
        exit 0
    fi
    sleep 0.1
done
echo 'The transient unit has not released all resources.' >&2
exit 1
