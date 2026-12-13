#!/usr/bin/env bash
# Usage: wr8_run_optimings.sh <pairs>
# Runs the canonical op suite (crates/nine65/tests/op_timings.rs, unmodified)
# on before and after, interleaved, <pairs> times each.
set -u
S=/tmp/claude-0/s/176344536871/scratchpad
PAIRS=$1
wait_quiet() {
  for _ in $(seq 1 36); do
    l=$(cut -d' ' -f1 /proc/loadavg); i=${l%%.*}; f=${l#*.}
    if [ "$i" -eq 0 ] || { [ "$i" -eq 1 ] && [ "${f:0:1}" -lt 5 ]; }; then return; fi
    sleep 5
  done
}
for k in $(seq 1 "$PAIRS"); do
  for side in before after; do
    wait_quiet
    start_load=$(cat /proc/loadavg)
    echo "=== op_timings $side r$k start $(date -u +%FT%TZ) load $start_load"
    cd $S/wt_wr8_$side
    RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" \
    CARGO_TARGET_DIR=$S/target_wr8_${side}_da \
    NINE65_BENCH_JSON_OUT=$S/wr8_results/optimings/op_timings_${side}_r$k.json \
      cargo test -p nine65 --test op_timings --release --features allow_insecure,serde \
      -- --ignored --nocapture --test-threads=1 measure_core_op_timings \
      > $S/wr8_results/logs/op_timings_${side}_r$k.log 2>&1
    rc=$?
    end_load=$(cat /proc/loadavg)
    printf '%s\n%s\n' "$start_load" "$end_load" > $S/wr8_results/optimings/op_timings_${side}_r${k}_load.txt
    echo "    exit $rc end $(date -u +%FT%TZ) load $end_load"
    grep -E 'test result|panicked|^\| `' $S/wr8_results/logs/op_timings_${side}_r$k.log | sed 's/^/    /'
  done
done
