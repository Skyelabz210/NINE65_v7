# Issue #85 item 4: audit of every public fallible `try_*` API

Issue #85 ("Make fallible constructors truly fallible: remove
production-security panics from `try_*` APIs") was partly addressed by PR #115,
which fixed the one instance the issue named (the production-security
`assert!` inside `RNSFHEContext::try_new`) and recorded two parts as not done:
item 4, "audit all public `try_*` APIs for the same panic-through-Result
pattern", and the source regression gate. This record is that audit, the
fixes it led to, and the gate.

Machine-readable form:
[manifest](../../../artifacts/execution/2026-12-08/try-api-audit/manifest.json),
assembled by
[`build_audit.py`](../../../artifacts/execution/2026-12-08/try-api-audit/build_audit.py),
which resolves every `file:line` below from the sources themselves; the logs
quoted here are in
[`logs/`](../../../artifacts/execution/2026-12-08/try-api-audit/logs/).

## Result

{{N_ENUM}} functions are enumerated. {{N_CLEAN}} are clean, {{N_INV}} can panic
only on an internal invariant that their own validation or their constructor
establishes, {{N_TEST}} is test-only, and {{N_PANICS}} could be driven by
caller-controlled input into a panic instead of an `Err`. Of those
{{N_PANICS}}, 25 panic in a plain release build; 3 trap only where overflow
checks are on and otherwise return a wrong or accidentally right value; 2 trap
only on debug assertions and otherwise return a silently truncated ciphertext.

All {{N_PANICS}} are fixed, and 2 of the clean ones were given the same
operand check so that one evaluator has one contract ({{N_CHANGED}} functions
changed in total). Every fix is a check at the API boundary that returns an
existing `Nine65Error` / `ExactMulError` variant, or `None` where the function
returns `Option`. No error variant was added. No `panic!`, `expect`, `unwrap`
or `assert!` site was added to production code (the two assertions removed
from `try_to_int_level` now sit in its infallible sibling, `to_int_level`).
No coefficient loop, transform kernel or reduction was edited.

Eight public functions changed their error type to be able to report an input
error at all; see [API changes](#api-changes).

The behaviour before the fixes was observed, not only read. A probe built
from unmodified `dc76788` in the release test profile called 19 of the 25
release-panicking functions with an offending input and each panicked through
its `Result`. The other six are: the two functions those calls delegate to
(`try_encrypt_poly`, `try_encrypt_poly_secure`, inside which the observed
panic occurred), three sibling encryption entry points with the same body
that were not called themselves (`try_encrypt_seeded`,
`try_encrypt_with_rng`, `try_encrypt_poly_with_rng`), and the Rayon batch
variant, which was not built. For the five qualified rows, the truncated
result was observed for `try_add` (`try_sub` was not called), and the three
overflow traps were reproduced in a dev-profile build. See
[Observed behaviour of `dc76788`](#observed-behaviour-of-dc76788).

23 tests were added: 20 feed offending inputs and assert the typed refusal
(the harness fails on any panic), 2 pin the explicit panic of the infallible
sibling `to_int_level`, and 1 pins the mapping of an exhausted ledger onto
`NoiseBudgetExhausted`. `cargo test --release -p nine65 --lib` goes from the
baseline `1264 passed; 0 failed; 150 ignored` to
`1287 passed; 0 failed; 150 ignored`.

The new local gate, `scripts/check_try_api_prefix.py`, reports 2 violations
on `dc76788` and 0 on this tree, and its `--self-test` shows that it detects
re-injected violations.

## Source, commands and toolchain

* Audited source: `main` at `dc76788b8dbf2f4df2ada354c1348da748efc17e`. The
  branch carries one earlier commit on top of it,
  `829eae8ca628f1dda78affc02c5bc234c2a8691b` (the WR-8 performance evidence);
  `git diff dc76788 829eae8 -- crates/nine65/src crates/fhe-service/src` is
  empty, so the audited functions are the same in both. The fixes are in the
  commit that adds this file.
* Enumeration, exactly as the work order gives it:
  `git grep -n -E 'pub(\(crate\))? fn try_' -- crates/nine65/src crates/fhe-service/src`
  returns {{N_ENUM}} lines on `dc76788` and on this tree (all in `nine65`;
  `fhe-service` defines none).
* Toolchain: `rustc 1.89.0 (29483883e 2025-08-04)`, `cargo 1.89.0`, the pinned
  `rust-toolchain.toml`; `Python 3.11.18` for the scripts; Linux x86_64, 4 vCPU.
* Features: the `nine65` defaults (`exact_transcendentals_backend`,
  `accelerated`, `exact_rational`, `clockwork`, `adaptive-threading`).
  `parallel` (Rayon) and `reference_ntt` were not built.
* Profile: `--release` test builds. Cargo builds test binaries with unwinding
  regardless of the workspace's `panic = "abort"`; in a release *library* the
  panics found here are process aborts.

## What counts as caller-controlled input

Function arguments, and every value a caller can put into them: a
`FHEConfig`, `BFVEncoder`, `Ciphertext`, `DualRNSCiphertext`, key or
evaluation-key struct has public fields (several are also deserializable), so
any field combination is caller input, including a wrong length, a zero
modulus, an out-of-range level and pieces that belong to different rings.
For a method, the receiver's *construction arguments* are caller input too
when the constructor does not validate them (`BFVEncoder::new`,
`BFVEncryptor::new`, `BFVEvaluator::new` take whatever they are given).

Not treated as caller input: mutation of the public fields of a context
(`RNSContext`, `RNSFHEContext`, `NTTEngine`) *after* its validating
constructor built it. Those invariants are "by construction"; where a verdict
relies on one, the row says which constructor establishes it.

Verdicts:

* **clean**: no caller-controlled input reaches `panic!`, `unwrap`, `expect`,
  `assert!`, `unreachable!`, an out-of-bounds index, an arithmetic overflow or
  a division by zero.
* **panics-on-invalid-input**: some caller-controlled input does. Qualified
  where the trap exists only under overflow checks or debug assertions, with
  what a release build returns instead.
* **panics-only-on-internal-invariant**: a panic site is reachable in the
  source, but only if an invariant fails that the function's own prefix or
  the constructor of its receiver has already established; the row cites it.

## The audit, one row per function

`file:line` is given at the audited commit and in this tree. The evidence
column quotes the source line at the audited commit.

{{ROWS}}

## Observed behaviour of `dc76788`

A throwaway test module
([`probe_main_dc76788.rs`](../../../artifacts/execution/2026-12-08/try-api-audit/probe_main_dc76788.rs),
kept as evidence and not compiled by the workspace) was added to an
unmodified export of `dc76788`
(`git archive dc76788`), built with
`cargo test --release -p nine65 --lib wr8fin_probe_main_behaviour -- --nocapture --test-threads=1`
in a separate target directory, and each call was wrapped in
`std::panic::catch_unwind`. `debug_assertions` was off. Its output, verbatim:

```text
{{PROBE_LINES}}
```

Reading it against the table:

* Every row marked plain `panics-on-invalid-input` has a `PANICKED` line for
  that function or for the function it delegates to, except the three
  encryption siblings and the Rayon variant named in the Result section.
* `try_to_int_level` on a 128-bit level product: the residues of `Q - 1` come
  back right, so that input does not show the accumulator wrap. The residues
  `[6219777020353, 1344, 0]` do: the true CRT value is
  `240615969178532831399820438972103679923` and `dc76788` returns
  `140949571436204570588724095940104048240` from both `to_int` and
  `try_to_int_level` (the second run, `PROBE2`).
* `NTTEngineFFT::try_new(q, 1)` and `RNSFHEContext::try_new` with `n = 1`
  return `Ok` in release. The shift overflow at `n = 1`, and the two engine
  overflows behind `try_exp_integer_exact` and `try_ln_integer_exact`, trap
  only with overflow checks; they were reproduced with a standalone program
  that calls the unmodified `exact_transcendentals` crate and evaluates the
  engine's bit-reversal expression
  `value.reverse_bits() >> (usize::BITS as usize - bits)` at `bits = 0`,
  built once in the dev profile and once in release
  ([source](../../../artifacts/execution/2026-12-08/try-api-audit/probe_engine_overflow.rs),
  [output](../../../artifacts/execution/2026-12-08/try-api-audit/logs/probe_engine_overflow.log)):
  dev panics "attempt to add with overflow" for `exp(23)` and for
  `ln(i64::MAX)`, and "attempt to shift right with overflow" for the
  bit-reversal at `log_n = 0`; release returns the wrapped values.
* Several inputs do not panic and are simply accepted: a short plaintext
  (`c0` comes back with 512 of 1024 coefficients), an engine of half the
  degree, a tracked add or negate of a short ciphertext, a single-route
  ciphertext with one short `c0` limb. These are the "wrong-ring result
  without error" cases the shape checks now refuse.

## Changes

### Where the checks sit

Each fix validates once, at the top of the fallible function, before any
sampling, ledger debit or transform:

* fixed-cost integer comparisons for the encoder, encryptor, key generators
  and the single-modulus evaluator (degree and modulus of each operand);
* one comparison per limb for dual ciphertexts and keys
  (`DualRNSCiphertext::validate` plus this context's degree, level range and
  anchor count), never a per-coefficient scan;
* for `RNSFHEContext::try_new`, `DualRNSContext::validate_fhe_basis`: a few
  integer operations and one deterministic Miller-Rabin test per main prime.
  It mirrors, condition by condition, the assertions of
  `DualRNSContext::for_fhe`/`new`, `RNSContext::new`, `MontgomeryContext::new`
  and `NTTEngine::new`, which stay in place as invariants.

Residue canonicality (`coefficient < q`) is not re-scanned by these checks.
It remains the job of the existing validators at the deserialization boundary
(`Ciphertext::validate`, `PublicKey::validate`,
`RNSFHEContext::validate_dual_ciphertext`). `try_decrypt_dual_scalar`,
`try_mul_dual_symmetric` and the exact evaluator already scan residues
themselves and were not changed in that respect.

Arithmetic code touched, all of it outside coefficient loops:

* `DualRNSContext::for_fhe`: the anchor-capacity comparison moved verbatim
  into `anchor3_capacity_order`, shared with the validator so the two cannot
  drift;
* `RNSFHEContext::decode_dual_constant_residues`: the predicate that chooses
  between the `u128` and the exact U256 decoder now also sends
  `Q_level > 2^127`, and `Q_level * t + Q_level / 2 > u128::MAX`, to U256.
  For every named configuration the route is unchanged;
* `to_int_level`: gained the two assertions that left `try_to_int_level`;
* `BFVEvaluator::try_relinearize`: its accumulation loop moved unchanged into
  the private `relinearize_with_key`, so the tracked evaluator can admit the
  inputs, debit the ledger and then run the same loop.

No timing was measured in this stage. The added work is as described above;
the claim made is about where it sits, not about nanoseconds.

### API changes

* `TrackedEvaluator::{try_add, try_sub, try_negate, try_add_plain,
  try_mul_plain, try_mul_no_relin, try_relinearize}` return `Nine65Result<_>`
  instead of `Result<_, NoiseExhausted>`. An exhausted ledger is
  `Nine65Error::NoiseBudgetExhausted { required_mb, available_mb }` through a
  new `From<NoiseExhausted> for Nine65Error`; `operation_count` and `last_op`
  remain readable from `TrackedEvaluator::budget()`. A refused operand debits
  nothing.
* `RNSFHEContext::try_decrypt_dual` returns `Nine65Result<u64>` instead of
  `Result<u64, NoiseExhausted>`. A negative margin is
  `NoiseBudgetExhausted { required_mb: -margin, available_mb: 0 }`, the same
  two figures as before (the old `operation_count: 0` and `last_op: MulCt`
  were constants).
* One in-tree caller read the old field directly and was adapted: the WR-8
  harness target `crates/nine65/tests/wr8_perf_evidence.rs` (the adapted
  in-tree copy, not the measured copy whose hash the WR-8 manifest records).
  `cargo check --workspace --all-targets` passes.

### Inputs that were accepted and are now refused

* `n = 1`: `NTTEngineFFT::try_new(q, 1)`, and so `RNSFHEContext::try_new`
  with `n = 1`, returned `Ok` in release; they are now `NTTConfigError` /
  `ConfigError`. The reference engine (`ntt.rs`) still accepts `n = 1`.
* `RNSContext::try_to_int_level` returns `None` for a level product above
  `2^127`, and `to_int_level` panics there with its existing message, where
  both used to return a value that could be wrapped.
* `try_exp_integer_exact` returns `None` for `|x| > 22`, so
  `PadeEngine::exp_integer` takes its existing Pade fallback there instead of
  a wrapped engine value. Neither is accurate that far out; the fallback is
  the path already taken whenever the backend declines.
* Wrong-shape operands that used to yield a malformed or truncated result
  (listed at the end of the previous section).
* A composite main modulus is refused by `RNSFHEContext::try_new` in every
  build. In the default build `NTTEngine::new` already rejected it (by
  panicking); under `reference_ntt` it may have been accepted before.

## The gate

`scripts/check_try_api_prefix.py` (local; no workflow change). Its docstring
defines the terms; in short:

* *refusal point*: the `?` operator, `Err(`, the path `None`, or a call
  `try_<ident>(`, in the comment- and literal-stripped body;
* *caller-validation prefix*: the body from its opening brace through the
  last refusal point, or the whole body if it has none;
* *violation*: `assert!`, `assert_eq!`, `assert_ne!`, `panic!`,
  `unreachable!`, `unimplemented!`, `todo!`, `.unwrap()`, `.unwrap_err()`,
  `.expect(` or `.expect_err(` inside the prefix. `debug_assert*!` and
  `unwrap_or*` are not violations.

It scans every `fn try_*` of any visibility outside test-gated items, so 86
functions: the 82 non-test functions of the enumeration plus four private
helpers. Results:

```text
{{GATE_LINES}}
```

The self-test injects six violations into a synthetic source and one into a
refusal-free function, and re-inserts the original `assert!` at the top of the
real `try_to_int_level` in memory; all eight must be detected and the clean
inputs must pass.

The gate is textual and does not follow calls. On `dc76788` it finds exactly
the one function whose panic is written as an assertion in its own prefix
(`try_to_int_level`). The other 29 panicked inside an infallible function
they called, or on an index, a remainder or an addition; none of those is a
token this gate matches. That class is what the table above covers.

## Verification

All commands ran in the worktree with
`CARGO_TARGET_DIR=<scratchpad>/target_wr8fin`. Load averages are recorded
because a probe build was running on the same 4-vCPU host; nothing below is a
timing claim.

```text
{{VERIFY_LINES}}
```

* `cargo test --release -p nine65 --lib --no-fail-fast`: 0 failed. The
  orchestrator's baseline on `dc76788` is
  `1264 passed; 0 failed; 150 ignored` with no failing tests; the difference,
  23, is exactly the tests added here (listed in the table and in the
  manifest).
* `cargo test --release -p fhe-service --no-fail-fast`: 0 failed.
* `cargo fmt --all -- --check`: clean.
* `python3 scripts/check_no_floats_benches_and_tests.py`: passed.
* `bash scripts/check_no_panics.sh ratchet`: the counts are the same on
  `dc76788` and on this tree (`panic!` 35, `.unwrap()` 0, `.expect(` 79), so
  nothing was added and nothing decreased; `scripts/panic_gate_baseline.txt`
  is unchanged. The script nevertheless exits 1, on `dc76788` as well as
  here, because the committed baseline for `.expect(` is 77. See the first
  item of the next section.

## Findings outside the `try_*` scope (reported, not changed)

1. **The panic ratchet already fails on `main`, and undercounts.** Baseline
   `.expect(` = 77 was recorded at `3901f3b`; `dc76788` has 79 by the
   script's own count. Three production `expect`s were added in `rns.rs`
   since (`to_u256_level`, `crt_reconstruct_u256`, `CrtU256Plan::new`), and
   one existing site disappeared from the count without being removed:
   `NTTEngineFFT::new`. The script's awk treats `#[cfg(test)]` on a *struct
   field* as the start of a test item and skips forward to the next brace
   block, which is the whole `impl NTTEngineFFT`. An independent count with
   the new gate's item-aware scanner gives `.expect(` 80 on both trees
   (`panic!` 35, `assert*!` 162, `unreachable!` 3, all identical before and
   after this change).
2. **`RNSContext::to_int` wraps for `2^127 < Q < 2^128`** (the counterexample
   above). It is infallible and public. `try_to_int_level`/`to_int_level` now
   refuse that range and the dual decoder routes around it, but a direct
   caller of `to_int` with such a basis still gets a wrapped value in
   release. No named configuration has a level product in that range.
3. **`RNSFHEContext::validate_dual_ciphertext` does not compare the
   ciphertext's ring degree with the context's.** It is documented as making a
   decoded ciphertext safe for the context's arithmetic. The new
   `check_dual_ciphertext_shape` does compare it, for the entry points audited
   here; the wire-boundary validator itself was left as is.
4. **`production_safety_checks` on an absurd `n`**: `3360 * n` can wrap and
   the hybrid-attack loop runs `n / 4` iterations. `RNSFHEContext::try_new`
   no longer reaches it with an unsupported `n` (shape is checked first); a
   direct caller still can.
5. **Reference NTT engine** (`ntt.rs`, `reference_ntt`): accepts a composite
   modulus and searches `2..q` for a root, so a composite `q` without one
   costs `O(q)` before the typed error. No panic.
6. **Infallible siblings keep their panics by design**: `to_int_level`,
   `BFVEvaluator::add_plain` / `relinearize`, `decrypt_dual_with_diagnostics`,
   `RNSFHEContext::new`, `NTTEngineFFT::new`, the `encrypt*` wrappers, and
   `BFVEncoder::new` (which divides by `config.t`).

## Limits

* This is an audit by reading, confirmed by execution for the inputs listed.
  It is not a proof that the {{N_CLEAN}} clean functions cannot panic; a row's
  "why" is the argument, and it can be checked against the cited line.
* Allocation failure from an absurd length (`try_random_bytes(usize::MAX)`,
  a vector of `n` samples) and non-termination (`try_secure_cbd` with an
  astronomically large `eta`) are resource exhaustion, not the panic pattern
  audited here, and are not addressed.
* Under overflow checks or debug assertions, non-canonical coefficients can
  still trap inside the arithmetic of the single-modulus paths. In release
  they wrap. Canonicality is the deserialization boundary's check.
* `parallel` and `reference_ntt` builds were not compiled or tested.
* `try_add_auto`'s fix is tested on `secure_128_deep` only.
* No before/after timing was taken.
