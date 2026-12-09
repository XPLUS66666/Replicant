#!/bin/bash
# Rerun every libFuzzer artifact once and print its class and location:
# the panic message, or the first frames inside the zword sources.
#   lf-triage.sh [bin-dir] [target...]
# Uses the binaries of the running campaign (lf/bin-*) when no directory is
# given, so a rebuild in progress does not matter.
DEST=${ZFUZZ_HOME:-/root/zfuzz}
LF=$DEST/lf
BIN=${1:-$(ls -d "$LF"/bin-* 2>/dev/null | tail -1)}
[ -d "$BIN" ] || BIN=$DEST/target-lf/x86_64-unknown-linux-gnu/release
shift
export ASAN_OPTIONS=detect_leaks=0:symbolize=1
export RUST_BACKTRACE=1
export TMPDIR=/dev/shm/zfuzz-triage
mkdir -p "$TMPDIR"
TARGETS="$*"
[ -n "$TARGETS" ] || TARGETS=$(ls "$LF/artifacts")
for t in $TARGETS; do
  for f in "$LF/artifacts/$t"/*; do
    [ -f "$f" ] || continue
    [ -x "$BIN/$t" ] || continue
    out=$(timeout 60 taskset -c ${ZFUZZ_CPUS:-8-19} "$BIN/$t" -rss_limit_mb=2048 -malloc_limit_mb=2048 \
      -timeout=10 "$f" 2>&1)
    kind=$(echo "$out" | grep -oE 'panicked at [^ ]+|ERROR: libFuzzer: [a-z-]+|AddressSanitizer: [a-z-]+|out-of-memory \(malloc\([0-9]+\)\)|stack-overflow|deadly signal' | head -1)
    [ -n "$kind" ] || kind="no failure now"
    where=$(echo "$out" | grep -E '^ +#[0-9]+ ' | sed -E 's/^ +#[0-9]+ 0x[0-9a-f]+ in //; s#/root/zfuzz/src/##g' |
      grep -E ' src/[a-z0-9_/]+\.rs' | grep -vE '^(zfuzz|zword_fuzz|targets)::|fuzz_target|fuzz-local/' | head -3 |
      sed -E 's/^(.{0,60}).* (src\/[^ ]+)$/\1 \2/' | cut -c1-150 | tr '\n' ';')
    msg=$(echo "$out" | grep -A1 'panicked at' | tail -1 | cut -c1-120)
    printf '%s\t%s\t%s bytes\t%s\t%s\t%s\n' "$t" "$(basename "$f")" "$(stat -c %s "$f")" "$kind" "$msg" "$where"
  done
done
