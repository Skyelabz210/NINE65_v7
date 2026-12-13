#!/usr/bin/env bash
# Usage: wr8_run_chunk.sh <chunk-label> <comma-separated configs>
# Runs the nine65 WR-8 measurement for one config chunk on the four
# variants back to back: before/after x plain-release/debug-assertions.
set -u
S=/tmp/claude-0/s/176344536871/scratchpad
CHUNK=$1
CONFIGS=$2
wait_quiet() {
  # Wait (max 180 s) for the 1-minute load average to drop below 1.50.
  for _ in $(seq 1 36); do
    l=$(cut -d' ' -f1 /proc/loadavg); i=${l%%.*}; f=${l#*.}
    if [ "$i" -eq 0 ] || { [ "$i" -eq 1 ] && [ "${f:0:1}" -lt 5 ]; }; then return; fi
    sleep 5
  done
}
for variant in ${ORDER:-before:release after:release before:da after:da}; do
  side=${variant%%:*}; mode=${variant#*:}
  wait_quiet
  echo "=== $side $mode $CHUNK start $(date -u +%FT%TZ) load $(cat /proc/loadavg)"
  cd $S/wt_wr8_$side
  if [ "$mode" = release ]; then
    CARGO_TARGET_DIR=$S/target_wr8_$side WR8_OUT_DIR=$S/wr8_results \
    WR8_CORPUS_DIR=$S/wr8_results/gen_before/corpus WR8_CONFIGS=$CONFIGS \
    WR8_RUN_LABEL=${side}_release_${CHUNK} \
      cargo test -p nine65 --release --features serde --test wr8_perf_evidence \
      -- --ignored --nocapture --test-threads=1 wr8_10_measure \
      > $S/wr8_results/logs/${side}_release_${CHUNK}.log 2>&1
  else
    RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" \
    CARGO_TARGET_DIR=$S/target_wr8_${side}_da WR8_OUT_DIR=$S/wr8_results \
    WR8_CORPUS_DIR=$S/wr8_results/gen_before/corpus WR8_CONFIGS=$CONFIGS \
    WR8_RUN_LABEL=${side}_da_${CHUNK} \
      cargo test -p nine65 --release --features allow_insecure,serde --test wr8_perf_evidence \
      -- --ignored --nocapture --test-threads=1 wr8_10_measure \
      > $S/wr8_results/logs/${side}_da_${CHUNK}.log 2>&1
  fi
  echo "    exit $? end $(date -u +%FT%TZ)"; grep -E 'test result|panicked|loadavg' $S/wr8_results/logs/${side}_${mode}_${CHUNK}.log | sed 's/^/    /'
done
