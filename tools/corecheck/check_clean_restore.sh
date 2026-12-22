#!/usr/bin/env bash
# Two disposable roots, offline static binary, no mounts, test runs as the
# runner's numeric UID and GID. Neither root needs a shell or the checkout.
set -euo pipefail
if [[ ${VPNGUARD_CLEAN_RESTORE:-} != 1 || ${GITHUB_ACTIONS:-} != true ||
      ${RUNNER_ENVIRONMENT:-} != github-hosted || ${RUNNER_OS:-} != Linux ||
      ${RUNNER_ARCH:-} != X64 || $EUID == 0 ]]; then
    echo 'Requires explicit opt-in on a non-root GitHub-hosted Linux x64 runner.' >&2
    exit 1
fi

umask 077
work=$(mktemp -d "${RUNNER_TEMP:?}/clean-restore-XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
log="$RUNNER_TEMP/clean-restore.log"
uid=$(id -u)
gid=$(id -g)
source_root="$work/source"
target_root="$work/restore"
mkdir "$source_root" "$target_root" "$source_root/tmp" "$target_root/tmp"
CGO_ENABLED=0 GOPROXY=off GOWORK=off go test -buildvcs=false -mod=readonly \
    -c -o "$source_root/store.test" ./internal/core/store
install -m 0700 "$source_root/store.test" "$target_root/store.test"

run_phase() {
    sudo -n /usr/sbin/chroot --userspec="$uid:$gid" --groups="$gid" \
        "$work/$1" /store.test -test.run='^TestCleanRestore$' -test.v \
        -test.timeout=45s -clean-phase="chroot-$1"
}
run_phase source 2>&1 | tee "$log"
# These are independent trust inputs on the host. No live DB, WAL, SHM,
# environment configuration or mutable executor state is transferred.
mkdir "$target_root/archive" "$target_root/audit" "$target_root/catalog"
shopt -s nullglob
snapshots=("$source_root"/archive/core-backup-*.db)
[[ ${#snapshots[@]} == 1 ]]
install -m 0600 "${snapshots[0]}" "$target_root/archive/"
install -m 0600 "$source_root/audit/confirmed.v1" "$target_root/audit/"
install -m 0600 "$source_root/catalog/backup-catalog.v1" "$target_root/catalog/"
run_phase restore 2>&1 | tee -a "$log"
[[ $(grep -c '^--- PASS: TestCleanRestore ' "$log") == 2 ]]
grep -q 'SQLITE_RPO ' "$log"
grep -q 'SQLITE_RTO ' "$log"
{
    echo '### SQLite recovery in two clean roots'
    echo 'Snapshot age at simulated loss and recovery times in microseconds. The recovery timer starts after transfer and includes a simulated executor read.'
    echo '~~~text'
    sed -n 's/.*\(SQLITE_RPO .*\|SQLITE_RTO .*\)/\1/p' "$log"
    echo '~~~'
} >> "${GITHUB_STEP_SUMMARY:?}"

# Export the original sealed fixture, never the restored working database.
bash tools/corecheck/transfer_snapshot.sh export "$source_root"
