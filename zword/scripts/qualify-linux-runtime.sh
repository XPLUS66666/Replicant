#!/bin/bash
# Stage the verifier and its inputs, then run it in clean distro userspace.
set -euo pipefail

target=$1
revision=$2
archive=$3
receipt=$4
notices=$5
output=$6
baseline=$7
baseline_run=${8:-}
case "$target:$(uname -m)" in
    x86_64-unknown-linux-gnu:x86_64) platform=linux/amd64 ;;
    aarch64-unknown-linux-gnu:aarch64) platform=linux/arm64 ;;
    *) echo "Linux qualification requires the native runner for $target" >&2; exit 1 ;;
esac
[[ "$(uname -s)" = Linux ]]
source_root=$(cd "$(dirname "$0")/.." && pwd -P)
base_image=$(PYTHONPATH="$source_root/scripts" PYTHONDONTWRITEBYTECODE=1 python -c \
    'from release_linux_runtime import BASE_IMAGE; print(BASE_IMAGE)')
output=$(cd "$output" && pwd -P)
scratch=$(mktemp -d)
image="zword/linux-qualification:$(basename "$scratch" | tr '[:upper:]' '[:lower:]')"
cleanup() {
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -r "$scratch"
}
trap cleanup EXIT
mkdir -p "$scratch/build" "$scratch/input/source/scripts" "$scratch/input/source/tests/fixtures/macho_fixups"
input="$scratch/input"
cp "$source_root/scripts/"{qualify-release-asset.py,release_guides.py,release_linux_abi.py,release_linux_runtime.py,verify-arm64e-call-coverage.py,verify-release-archive.py,verify-release-store-upgrade.py} "$input/source/scripts/"
cp "$source_root/"{Cargo.lock,LICENSE} "$input/source/"
cp "$source_root/tests/fixtures/macho_fixups/lld-arm64-chained.dylib" "$input/source/tests/fixtures/macho_fixups/"
cp "$archive" "$receipt" "$input/"
cp "$notices" "$input/THIRD-PARTY-NOTICES.txt"
if [[ -d "$baseline" ]]; then
    cp -R "$baseline" "$input/baseline"
fi
flags=()
if [[ -n "$baseline_run" ]]; then
    flags+=(--baseline-run-id "$baseline_run")
fi

docker build --platform "$platform" --tag "$image" --file - "$scratch/build" <<DOCKERFILE
FROM $base_image
RUN dnf install -y --setopt=gpgcheck=1 python3.12 binutils && dnf clean all
DOCKERFILE

docker run --rm --platform "$platform" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=1g,mode=1777 --env HOME=/tmp --env PYTHONDONTWRITEBYTECODE=1 \
    --mount "type=bind,source=$input,target=/input,readonly" \
    --mount "type=bind,source=$output,target=/output" \
    "$image" python3.12 /input/source/scripts/release_linux_runtime.py \
    --target "$target" --source-revision "$revision" --archive "/input/$(basename "$archive")" \
    --receipt "/input/$(basename "$receipt")" --notices /input/THIRD-PARTY-NOTICES.txt \
    --output /output --baseline-directory /input/baseline "${flags[@]}"
