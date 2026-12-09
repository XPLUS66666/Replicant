#!/bin/bash
# Run the libFuzzer (AddressSanitizer) targets built by lf-build.sh, LANES at
# a time (default 2) with two fork-mode jobs each, pinned to CPUs 8-11 at
# nice 19 (ZFUZZ_LANES, ZFUZZ_CPUS, ZFUZZ_NICE override).
#   lf-run.sh <seconds-per-target> [target...]      (default: every target)
# Corpora, artifacts and logs live under $ZFUZZ_HOME/lf/. Corpora are
# seeded from the std-only harness's seeds (`zfuzz seeds`: tests/fixtures,
# the synthetic builders, and heads of the files in --corpus) and its saved
# findings; a rerun continues from the corpus it left. Each run fuzzes a
# private copy of the binaries, so a rebuild during the run changes nothing.
SECS=${1:-600}
shift
DEST=${ZFUZZ_HOME:-/root/zfuzz}
BUILT=$DEST/target-lf/x86_64-unknown-linux-gnu/release
Z=$DEST/target/fuzz/zfuzz
LF=$DEST/lf
LANES=${ZFUZZ_LANES:-2}
CPUS=${ZFUZZ_CPUS:-8-11}
RSS=${ZFUZZ_RSS_MB:-2048}
TIMEOUT=${ZFUZZ_TIMEOUT:-10}
DICT=$DEST/src/fuzz/dictionaries/formats.dict
CORPUS_ARG=""
[ -d /root/zword-bench/corpus ] && CORPUS_ARG="--corpus /root/zword-bench/corpus"
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:symbolize=1:allocator_may_return_null=0
export TMPDIR=/dev/shm/zfuzz-lf
mkdir -p "$TMPDIR" "$LF/logs" "$LF/history"
cd "$DEST/src/fuzz" || exit 1
TARGETS="$*"
[ -n "$TARGETS" ] || TARGETS=$(grep '^name = ' Cargo.toml | sed 's/name = "\(.*\)"/\1/' | grep -v zword-fuzz)
RUN=$(date +%Y%m%d-%H%M%S)
BIN=$LF/bin-$RUN
mkdir -p "$BIN"
for t in $TARGETS; do
  [ -x "$BUILT/$t" ] && cp "$BUILT/$t" "$BIN/$t"
done

one() {
  t=$1
  [ -x "$BIN/$t" ] || { echo "$t: not built"; return; }
  corpus=$LF/corpus/$t
  mkdir -p "$corpus" "$LF/artifacts/$t"
  case $t in
    deep_*) zt=${t#deep_} ;;
    *) zt=fam-$t ;;
  esac
  if [ -z "$(ls -A "$corpus")" ]; then
    taskset -c $CPUS "$Z" seeds --target "$zt" $CORPUS_ARG "$corpus" >/dev/null 2>&1
    for info in "$DEST"/findings/*/"$zt"-*/info.txt; do
      [ -f "$info" ] || continue
      d=$(dirname "$info")
      f=$d/min.bin; [ -f "$f" ] || f=$d/input.bin
      cp "$f" "$corpus/finding-$(basename "$d")" 2>/dev/null
    done
    # Extra seeds (review triggers cut to max_len, hand-made inputs).
    [ -d "$LF/extra/$t" ] && cp "$LF/extra/$t"/* "$corpus/" 2>/dev/null
  fi
  case $zt in
    native | session | preview | real | store | types_debug_elf) max=262144 ;;
    arm_decode) max=8193 ;;
    interop | demangle) max=65536 ;;
    decode) max=16385 ;;
    leb) max=4096 ;;
    *) max=65536 ;;
  esac
  [ -f "$LF/logs/$t.log" ] && mv "$LF/logs/$t.log" "$LF/history/$t-$RUN.log"
  nice -n ${ZFUZZ_NICE:-19} taskset -c $CPUS "$BIN/$t" -fork=2 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
    -max_total_time="$SECS" -timeout="$TIMEOUT" -rss_limit_mb="$RSS" -malloc_limit_mb="$RSS" \
    -max_len=$max -dict="$DICT" -close_fd_mask=1 \
    -artifact_prefix="$LF/artifacts/$t/" "$corpus" >"$LF/logs/$t.log" 2>&1
  echo "$t: $(grep -E 'cov: [0-9]+' "$LF/logs/$t.log" | tail -n 1 | cut -c1-120)"
}

running=0
for t in $TARGETS; do
  one "$t" &
  running=$((running + 1))
  if [ $running -ge $LANES ]; then
    wait -n
    running=$((running - 1))
  fi
done
wait
rm -rf "$BIN"
echo "lf-run $RUN finished"
