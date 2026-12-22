#!/usr/bin/env bash
# Only synthetic TestCleanRestore input. The CI pin travels outside the artifact.
# Never transport the worker, live database, WAL or system credentials.
set -euo pipefail
umask 077

copy_fixture() {
    local src=$1 dst=$2 entry
    local -a snapshots
    shopt -s nullglob
    snapshots=("$src"/archive/core-backup-*.db)
    [[ ${#snapshots[@]} == 1 && ${snapshots[0]##*/} =~ ^core-backup-[0-9]{8}T[0-9]{6}\.[0-9]{9}Z\.db$ ]]
    mkdir "$dst" "$dst/archive" "$dst/audit" "$dst/catalog"
    for entry in "archive/${snapshots[0]##*/}" audit/confirmed.v1 catalog/backup-catalog.v1; do
        [[ -f "$src/$entry" && ! -L "$src/$entry" && $(stat -c %s "$src/$entry") -le 1048576 ]]
        install -m 0600 "$src/$entry" "$dst/$entry"
    done
}

pin() (
    cd "$1"
    sha256sum archive/core-backup-*.db audit/confirmed.v1 catalog/backup-catalog.v1 | sha256sum | cut -d' ' -f1
)

case "${1:-}" in
    export)
        copy_fixture "${2:?}" "${RUNNER_TEMP:?}/core-transfer"
        digest=$(pin "$RUNNER_TEMP/core-transfer")
        echo "fixture_pin=$digest" >> "${GITHUB_OUTPUT:?}"
        ;;
    restore)
        dest="${RUNNER_TEMP:?}/core-recovery"
        copy_fixture "$RUNNER_TEMP/core-received-snapshot" "$dest"
        digest=$(pin "$dest")
        if [[ ! ${FIXTURE_PIN:-} =~ ^[a-f0-9]{64}$ || $digest != "$FIXTURE_PIN" ]]; then
            echo '::error::Unexpected recovery snapshot or receipt'
            exit 1
        fi
        CGO_ENABLED=0 GOWORK=off go test -buildvcs=false -mod=readonly -c -o "$dest/store.test" ./internal/core/store
        cd "$dest"
        ./store.test -test.v -test.run='^TestCleanRestore$' -test.timeout=60s -clean-phase=restore 2>&1 | tee restore.log
        grep -q '^--- PASS: TestCleanRestore ' restore.log
        grep -q 'restored_commits=2 lost_commits=1 resolved_pending=1' restore.log
        sed -n 's/.*\(SQLITE_RTO .*\)/Fresh runner, after transfer (microseconds) — \1/p' restore.log >> "${GITHUB_STEP_SUMMARY:?}"
        ;;
    *) exit 2 ;;
esac
