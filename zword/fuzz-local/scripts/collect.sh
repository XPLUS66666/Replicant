#!/bin/bash
# Copy findings from the WSL run directory into fuzz-local/findings/.
# Inputs derived from files outside the repository (--corpus) are real
# third-party binaries: their records are copied, their bytes are not.
# Inputs over 64 KiB are not copied either.
HERE=$(cd "$(dirname "$0")/.." && pwd)
DEST=${ZFUZZ_HOME:-/root/zfuzz}
SRC=${1:-$DEST/findings}
OUT=$HERE/findings
mkdir -p "$OUT/stats"
cp "$SRC"/stats/*.json "$OUT/stats/" 2>/dev/null
for info in "$SRC"/*/*/info.txt; do
  [ -f "$info" ] || continue
  dir=$(dirname "$info")
  class=$(basename "$(dirname "$dir")")
  name=$(basename "$dir")
  mkdir -p "$OUT/$class/$name"
  sed -e "s#$SRC#fuzz-local/findings#g" -e 's#/root/zfuzz/src/##g' "$info" >"$OUT/$class/$name/info.txt"
  if grep -q '^origin:.*`corpus:' "$info"; then
    echo "bytes not copied: derived from a file outside the repository (--corpus)" \
      >"$OUT/$class/$name/NOT-COPIED.txt"
    continue
  fi
  for file in min.bin input.bin; do
    [ -f "$dir/$file" ] || continue
    if [ "$(stat -c %s "$dir/$file")" -le 65536 ]; then
      cp "$dir/$file" "$OUT/$class/$name/$file"
    else
      echo "$file not copied: $(stat -c %s "$dir/$file") bytes" >>"$OUT/$class/$name/NOT-COPIED.txt"
    fi
  done
done
find "$OUT" -type f | wc -l
