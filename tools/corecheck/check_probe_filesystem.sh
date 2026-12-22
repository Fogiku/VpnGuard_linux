#!/usr/bin/env bash
# Launch only the test under an ephemeral systemd identity. No credentials,
# builds or persistent accounts are needed inside the unit.
set -euo pipefail
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${GITHUB_ACTIONS:-}" == true && $EUID != 0 ]]
work=$(mktemp -d "${RUNNER_TEMP:?}/landlock-XXXXXXXX")
trap 'rm -f -- "$work/launcher.test" "$work/probe"; rmdir -- "$work"' EXIT
export CGO_ENABLED=0 GOWORK=off GOPROXY=off
go build -buildvcs=false -mod=readonly -trimpath -o "$work/probe" ./internal/core/moduleipc/testdata/filesystem
go test -buildvcs=false -mod=readonly -c -o "$work/launcher.test" ./internal/core/moduleipc
chmod 0555 "$work/launcher.test" "$work/probe"
chmod 0755 "$work"
log="$RUNNER_TEMP/landlock-service.log"
# Resolve the test inside the unit after systemd mounts the fixtures.
# systemd-run checks its first executable on the host before those mounts.
sudo -n systemd-run --quiet --collect --wait --pipe --unit="vpnguard-fs-$$.service" \
    -p DynamicUser=yes -p NoNewPrivileges=yes -p 'CapabilityBoundingSet=' \
    -p "BindReadOnlyPaths=$work:/run/fixtures" -p PrivateTmp=yes -p RuntimeMaxSec=60s \
    --setenv=VPNGUARD_REQUIRE_LANDLOCK=1 --setenv=VPNGUARD_LANDLOCK_PROBE=/run/fixtures/probe \
    /usr/bin/env /run/fixtures/launcher.test -test.v -test.timeout=45s -test.run='^TestStrictFilesystem$' 2>&1 | tee "$log"
grep -q '^--- PASS: TestStrictFilesystem ' "$log"
