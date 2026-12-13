#!/usr/bin/env bash
# Runs the fhe-service WR-8 HTTP harness on before then after.
set -u
S=/tmp/claude-0/s/176344536871/scratchpad
SUFFIX=${1:-}
wait_quiet() {
  for _ in $(seq 1 36); do
    l=$(cut -d' ' -f1 /proc/loadavg); i=${l%%.*}; f=${l#*.}
    if [ "$i" -eq 0 ] || { [ "$i" -eq 1 ] && [ "${f:0:1}" -lt 5 ]; }; then return; fi
    sleep 5
  done
}
for side in ${ORDER:-before after}; do
  wait_quiet
  echo "=== http $side start $(date -u +%FT%TZ) load $(cat /proc/loadavg)"
  cd $S/wt_wr8_$side
  CARGO_TARGET_DIR=$S/target_wr8_$side WR8_OUT_DIR=$S/wr8_results WR8_RUN_LABEL=${side}${SUFFIX} \
    cargo test -p fhe-service --release --test wr8_http_perf \
    -- --ignored --nocapture --test-threads=1 wr8_http_measure \
    > $S/wr8_results/logs/http_${side}${SUFFIX}.log 2>&1
  echo "    exit $? end $(date -u +%FT%TZ)"
  grep -E '^\| |test result|panicked|loadavg' $S/wr8_results/logs/http_${side}${SUFFIX}.log | sed 's/^/    /'
done
