#!/bin/bash
# One line per libFuzzer target: executions and fuzzing seconds summed over
# every run (logs/ and history/), the latest coverage (edges, cov) and
# features (ft), corpus size, and saved artifacts by kind. Ends with totals.
DEST=${ZFUZZ_HOME:-/root/zfuzz}
LF=$DEST/lf
printf '%-22s %12s %8s %8s %8s %7s  %s\n' target execs seconds cov ft corpus artifacts
total_execs=0
total_secs=0
for log in "$LF"/logs/*.log; do
  t=$(basename "$log" .log)
  execs=0
  secs=0
  for run in "$LF"/history/"$t"-*.log "$log"; do
    [ -f "$run" ] || continue
    last=$(grep -E '^#[0-9]+: cov: ' "$run" | tail -n 1)
    e=$(echo "$last" | sed -n 's/^#\([0-9]*\):.*/\1/p')
    s=$(echo "$last" | sed -n 's/.* time: \([0-9]*\)s.*/\1/p')
    execs=$((execs + ${e:-0}))
    secs=$((secs + ${s:-0}))
  done
  line=$(grep -E '^#[0-9]+: cov: ' "$log" | tail -n 1)
  cov=$(echo "$line" | sed -n 's/.*cov: \([0-9]*\).*/\1/p')
  ft=$(echo "$line" | sed -n 's/.*ft: \([0-9]*\).*/\1/p')
  corp=$(ls "$LF/corpus/$t" 2>/dev/null | wc -l)
  arts=$(ls "$LF/artifacts/$t" 2>/dev/null | sed 's/-.*//' | sort | uniq -c | tr '\n' ' ')
  printf '%-22s %12s %8s %8s %8s %7s  %s\n' "$t" "$execs" "$secs" "${cov:-0}" "${ft:-0}" "$corp" "$arts"
  total_execs=$((total_execs + execs))
  total_secs=$((total_secs + secs))
done
# Each target runs two fork-mode jobs, so CPU time is about twice the
# fuzzing seconds.
printf 'total: %s executions, %s target-seconds (~%s CPU-hours at -fork=2)\n' \
  "$total_execs" "$total_secs" "$((total_secs * 2 / 3600))"
