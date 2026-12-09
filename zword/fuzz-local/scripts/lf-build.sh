#!/bin/bash
# Build every cargo-fuzz (libFuzzer + AddressSanitizer) target of ../fuzz
# offline, from the WSL copy of the tree. Needs cargo-fuzz and a nightly
# toolchain; libfuzzer-sys and arbitrary must already be in the local
# registry (nothing is fetched).
export PATH=$HOME/.cargo/bin:$PATH
export CARGO_NET_OFFLINE=true
DEST=${ZFUZZ_HOME:-/root/zfuzz}
cd "$DEST/src/fuzz" || exit 1
# fuzz/Cargo.lock is not tracked; start from the root lock so the locked
# versions are the ones the local registry holds.
[ -f Cargo.lock ] || cp ../Cargo.lock Cargo.lock
nice -n 19 taskset -c ${ZFUZZ_CPUS:-8-11} cargo +nightly fuzz build --jobs 2 --target-dir "$DEST/target-lf" "$@" 2>&1 |
  grep -E '^error|^warning: unused|Finished|could not|failed' -A8 | head -80
ls "$DEST/target-lf/x86_64-unknown-linux-gnu/release/" 2>/dev/null | grep -cE '^(deep_|elf$|pe$|macho$)'
