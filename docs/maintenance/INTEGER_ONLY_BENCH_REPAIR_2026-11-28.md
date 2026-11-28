# Integer-only guard and existing benchmark integration

The repeated failure in [run 46196566365](https://github.com/Skyelabz210/NINE65_v7/actions/runs/46196566365)
reported the same five pre-existing `f64` timing-ratio conversions in
`crates/nine65/src/arithmetic/ntt_fft.rs`, at former lines 881, 908, 964, 977
and 1188. The proof-audit repair did not modify that Rust file. Each push
rescanned the file; a new failure did not mean a newly introduced float.

The five probes now call the existing integer-only `format_ratio` helper.
The SIMD probe uses checked timing subtraction and reports unavailable output
when a copy measurement exceeds a kernel measurement. Zero denominators and
checked-format overflow retain the helper's `n/a` behavior. A sixth timing
expression in the existing `rns_fhe.rs` test probe now uses the same formatter
for milliseconds. Cryptographic arithmetic and performance thresholds are
unchanged.

## Scanner repairs

The broader scanner controls exposed two defects, both repaired with explicit
positive and negative controls:

- A backslash followed by a physical newline inside a Rust string was dropped
  from the stripped source. In `rns_fhe.rs`, this displaced line coordinates by
  150 lines and attributed a float to an unrelated call. Preserve the physical
  newline while stripping string contents; raw and stripped line counts now
  agree. Test-region selection remains tied to actual source locations.
- A numeric suffix such as `1.5f64` had no word boundary before `f64` and was
  missed. Recognize suffixed numeric literals without admitting floats inside
  comments/strings or moving a genuine float into a different source region.

The owned test-region list now includes `ntt_fft.rs`, so the local benchmark
scan covers the timing probes that caused the original CI failure.

## Existing suite integration

`REMEDIATED_PATHS` in `scripts/check_no_floats_benches_and_tests.py` is the one
definition of the original eight-file CI scope. `--remediated` refuses missing
or empty inputs and runs that scan. `--suite` runs the owned harness scan plus
the same remediated scan; it returns nonzero if either rejects.

The existing entry points invoke that preflight before benchmark work:

- `scripts/generate_performance_baseline.sh`
- `scripts/run_tests_medium.sh`
- `scripts/run_nine65_v6_v7_compare.py`, through `benchmark_contract.py`
- `scripts/run_nine65_v7_scale_sweep.py`, through `benchmark_contract.py`

The single retained workflow, `audit_remediation.yml`, runs the scanner's own
regression controls and `--remediated`. Other CI remains retired. The full
original audit workflow is preserved under `archive/ci-retired/2026-11-28/`.

## Executed validation

- 25 scanner controls pass, including continued strings, source-line alignment,
  suffixed floats and separation of production/test regions.
- The full local scan passes for 119 owned harness/test-region files; the
  unchanged remediated scope passes for eight files.
- All 18 existing integer-math unit tests pass on pinned Rust 1.89.0.
- The existing 21 benchmark-contract controls pass.
- `cargo check --locked -p nine65 --lib --tests --features parallel -j 2` passes,
  covering the updated default/accelerated and optional Rayon probe branches.
- Both shell runners reject a real injected `1.5f64` in an existing bench path
  before Cargo or benchmark-report creation. Shell syntax and Rust formatting
  checks pass.

[Raw results and injected-runner controls](../../artifacts/execution/2026-11-28/integer-only-guard/)
retain the original five-site failure and the subsequent accepted checks.
This change repairs reporting and preflight integration; it does not assert a
new encrypted benchmark or a new performance measurement.
