#!/bin/bash
# Build stand-alone test kits outside the checkout. Never update the stable feed.
set -euo pipefail
cd "$(dirname "$0")/.."
test -z "$(git status --porcelain)" || { echo "Clean checkout required" >&2; exit 1; }
out=$(realpath -m "${1:?pass a fresh absolute output directory}")
case "$out/" in "$PWD/"*) echo "Use a directory outside the checkout" >&2; exit 1;; esac
version=$(sed -n 's/^const Version = "\([0-9.]*\)"$/\1/p' core.go)
suffix=$(sed -n 's/^const BuildID = Version + "\(-experimental\.[0-9]*\)"$/\1/p' core.go)
test -n "$version" && test -n "$suffix" || exit 1
id=$version$suffix
test "$(git branch --show-current)" = "release/$id" || test "$(git tag --points-at HEAD | grep -Fx "v$id")" = "v$id"
mkdir "$out"
export GOOS=linux CGO_ENABLED=0 GOWORK=off
build() { go build -mod=readonly -trimpath -buildvcs=false -o "$dir/$1" "${@:2}"; }
for GOARCH in amd64 arm64; do
    export GOARCH
    name=vpnguard-linux-$id-$GOARCH
    dir="$out/$name"
    mkdir -p "$dir/deploy" "$dir/docs/engineering" "$dir/cmd/vpnguard-controller"
    build vpnguard .
    for tool in core controller gateway routepilot flowfeed net updater; do
        build "vpnguard-$tool" "./cmd/vpnguard-$tool"
    done
    build vpnguard-core-pilot -tags corepilot ./cmd/vpnguard-core
    cp EXPERIMENTAL.md "$dir/"
    cp deploy/{prepare_support,replay_support}.py "$dir/deploy/"
    cp docs/engineering/{SUPPORT_ACCESS,DIAGNOSTICS_WAVE,DUAL_TUNNEL}.md "$dir/docs/engineering/"
    cp cmd/vpnguard-controller/README.md "$dir/cmd/vpnguard-controller/"
    printf '%s\n' "$id" "$(git rev-parse HEAD)" "$GOARCH" "$(go version)" > "$dir/BUILD"
    (cd "$dir" && find . -type f ! -name FILES.sha256 -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > FILES.sha256)
    tar --sort=name --owner=0 --group=0 --numeric-owner --mode='u+rwX,go-rwx' --mtime="@$(git log -1 --format=%ct)" -C "$out" -cf - "$name" | gzip -n > "$dir.tar.gz"
    (cd "$out" && sha256sum "$name.tar.gz" >> SHA256SUMS)
done
