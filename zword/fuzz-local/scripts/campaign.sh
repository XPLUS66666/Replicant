#!/bin/bash
# Run every target in parallel on CPUs 8-19 for a time budget.
#   campaign.sh <seed> <seconds> [findings-dir]
# Each target gets its own driver; the in-tree families take turns on two
# jobs. Logs go to $ZFUZZ_HOME/logs/<seed>/. Rerun with another seed to
# continue: findings already saved are not saved again.
SEED=${1:-1}
SECONDS_BUDGET=${2:-3600}
DEST=${ZFUZZ_HOME:-/root/zfuzz}
FINDINGS=${3:-$DEST/findings}
CORPUS=${ZFUZZ_CORPUS:-/root/zword-bench/corpus}
# A private copy: a rebuild during the run must not replace the binary the
# drivers spawn their workers from.
mkdir -p "$DEST/bin"
cp "$DEST/target/fuzz/zfuzz" "$DEST/bin/zfuzz-$SEED"
Z="taskset -c ${ZFUZZ_CPUS:-8-19} $DEST/bin/zfuzz-$SEED"
LOGS=$DEST/logs/$SEED
mkdir -p "$LOGS" "$FINDINGS"
cd "$DEST" || exit 1
CORPUS_ARG=""
[ -d "$CORPUS" ] && CORPUS_ARG="--corpus $CORPUS"

run() { # target jobs
  $Z fuzz --target "$1" --seed "$SEED" --iters 100000000 --seconds "$SECONDS_BUDGET" \
    --jobs "$2" $CORPUS_ARG --findings "$FINDINGS" >"$LOGS/$1.log" 2>&1 &
}
run session 4
run native 2
run preview 1
run debuginfo 1
run firmware 1
run interop 1
run demangle 1
run real 1
(
  FAMILIES=$($Z list | cut -f1 | grep '^fam-')
  COUNT=$(echo "$FAMILIES" | wc -l)
  EACH=$((SECONDS_BUDGET / COUNT))
  for family in $FAMILIES; do
    $Z fuzz --target "$family" --seed "$SEED" --iters 100000000 --seconds "$EACH" \
      --jobs 2 --findings "$FINDINGS" >"$LOGS/$family.log" 2>&1
  done
) &
wait
echo "campaign $SEED finished" >"$LOGS/DONE"
