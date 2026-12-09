#!/bin/bash
# Run every saved finding again with the current build and print one line
# each: class before -> class now.   recheck.sh [findings-dir] [filter]
DEST=${ZFUZZ_HOME:-/root/zfuzz}
SRC=${1:-$DEST/findings}
FILTER=${2:-}
Z="taskset -c ${ZFUZZ_CPUS:-8-19} $DEST/target/fuzz/zfuzz"
cd "$DEST" || exit 1
for info in "$SRC"/*/*/info.txt; do
  [ -f "$info" ] || continue
  dir=$(dirname "$info")
  case "$dir" in *"$FILTER"*) ;; *) continue ;; esac
  class=$(sed -n 's/^class: //p' "$info" | head -1)
  target=$(sed -n 's/^target: //p' "$info" | head -1)
  key=$(sed -n 's/^key: //p' "$info" | head -1 | cut -c1-70)
  file=$dir/min.bin
  [ -f "$file" ] || file=$dir/input.bin
  now=$($Z repro --target "$target" "$file" 2>/dev/null | head -1 | cut -f2,3,4,5 | tr '\t' ' ' | cut -c1-110)
  printf '%-14s %-10s %-62s -> %s\n' "$class" "$target" "$key" "$now"
done
