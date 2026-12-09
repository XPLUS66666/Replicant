#!/bin/bash
# Summarise a campaign: last progress line per target, then the findings.
DEST=${ZFUZZ_HOME:-/root/zfuzz}
FINDINGS=${1:-$DEST/findings}
for log in "$DEST"/logs/*/*.log; do
  [ -f "$log" ] && tail -n 1 "$log" | cut -c1-230
done
echo "--- findings ---"
for info in "$FINDINGS"/*/*/info.txt; do
  [ -f "$info" ] || continue
  dir=$(dirname "$info")
  printf '%s\t%s\t%s\n' "$(basename "$(dirname "$dir")")" "$(basename "$dir")" \
    "$(sed -n 's/^key: //p' "$info" | head -1 | cut -c1-150)"
done
