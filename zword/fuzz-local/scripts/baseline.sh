#!/bin/bash
# Build the current harness against an older `src/` (a tar of `git archive
# <commit> src`), so saved inputs can be shown to fail before a fix and
# minimised against the unfixed code.   baseline.sh <src.tar>
set -e
export PATH=$HOME/.cargo/bin:$PATH
DEST=${ZFUZZ_HOME:-/root/zfuzz}
TAR=$1
mkdir -p "$DEST/base"
rsync -a --delete --exclude target "$DEST/src/" "$DEST/base/"
rm -rf "$DEST/base/src"
tar -xf "$TAR" -C "$DEST/base"
cd "$DEST/base/fuzz-local"
CARGO_TARGET_DIR="$DEST/target-base" taskset -c ${ZFUZZ_CPUS:-8-19} \
  cargo build --offline --locked --profile fuzz -j 12 2>&1 | grep -E '^error|Finished' -A7
ls -la "$DEST/target-base/fuzz/zfuzz"
