#!/bin/bash
# Copy the worktree to WSL and run `cargo test` there with the given
# arguments, e.g.  test.sh --lib unwind_fragments
set -e
export PATH=$HOME/.cargo/bin:$PATH
HERE=$(cd "$(dirname "$0")/../.." && pwd)
DEST=${ZFUZZ_HOME:-/root/zfuzz}
mkdir -p "$DEST/src"
rsync -a --delete --exclude .git --exclude target \
  --exclude '/fuzz-local/findings' --exclude '/fuzz-local/target' \
  --exclude '/fuzz/Cargo.lock' --exclude '/fuzz/corpus' --exclude '/fuzz/artifacts' \
  "$HERE/" "$DEST/src/"
cd "$DEST/src"
CARGO_TARGET_DIR="$DEST/target-test" taskset -c 8-19 \
  cargo test --offline --locked -j 12 "$@" 2>&1 |
  grep -v '^\s*Compiling\|^warning\|^\s*|\|^\s*=\|^\s*-->\|^$\|^\s*[0-9]* |' | tail -${ZFUZZ_TAIL:-40}
