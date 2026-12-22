#!/usr/bin/env bash
# Run only on a disposable Linux runner with systemd >= 254 and cgroup v2.
# The transient unit executes the test as the invoking non-root user.
set -euo pipefail
if [[ "$(id -u)" == 0 ]]; then
    echo 'Start as an unprivileged user on a disposable runner.' >&2
    exit 1
fi
unit="vpnguard-ci-$$.service"
sudo systemd-run --quiet --collect --wait --pipe --unit="$unit" \
    --uid="$(id -u)" --gid="$(id -g)" --working-directory="$PWD" \
    -p 'Delegate=cpu memory pids' -p DelegateSubgroup=harness \
    --setenv="PATH=$PATH" --setenv="HOME=$HOME" --setenv="GOPATH=$(go env GOPATH)" \
    --setenv=GOPROXY=off --setenv=GOWORK=off --setenv="VPNGUARD_CGROUP_UNIT=$unit" \
    "$(command -v go)" test -buildvcs=false -mod=readonly -count=1 -v \
    -run '^TestDelegatedProbe$' ./internal/core/moduleipc
