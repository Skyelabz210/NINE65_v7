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

83 functions are enumerated. 49 are clean, 3 can panic
only on an internal invariant that their own validation or their constructor
establishes, 1 is test-only, and 30 could be driven by
caller-controlled input into a panic instead of an `Err`. Of those
30, 25 panic in a plain release build; 3 trap only where overflow
checks are on and otherwise return a wrong or accidentally right value; 2 trap
only on debug assertions and otherwise return a silently truncated ciphertext.

All 30 are fixed, and 2 of the clean ones were given the same
operand check so that one evaluator has one contract (32 functions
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
  returns 83 lines on `dc76788` and on this tree (all in `nine65`;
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

| # | function | file:line (dc76788 / this tree) | verdict | evidence (dc76788) | why | action | test |
|---|---|---|---|---|---|---|---|
| 1 | `try_new` | `arithmetic/k_elimination.rs:297` / `:297` | clean | `arithmetic/k_elimination.rs:304`: `validate_alpha_family(alpha_primes)?;` | Empty, unit and non-coprime families are typed errors from the three validators; products use `checked_mul`; the inverse is an `Option` from extended Euclid. | none | - |
| 2 | `try_from_config` | `arithmetic/k_elimination.rs:362` / `:362` | clean | `arithmetic/k_elimination.rs:363`: `let mut ke = Self::try_new(&config.alpha_primes(), &config.beta_moduli())?;` | The argument is a closed enum; delegates to `try_new`. | none | - |
| 3 | `try_for_degree` | `arithmetic/k_elimination.rs:372` / `:372` | clean | `arithmetic/k_elimination.rs:373`: `Self::try_from_config(KElimConfig::for_degree(n))` | `for_degree` is a total match on `n`. | none | - |
| 4 | `try_for_fhe` | `arithmetic/k_elimination.rs:380` / `:380` | clean | `arithmetic/k_elimination.rs:381`: `Self::try_from_config(KElimConfig::Standard)` | The argument is ignored. | none | - |
| 5 | `try_capacity` | `arithmetic/k_elimination.rs:401` / `:401` | clean | `arithmetic/k_elimination.rs:402`: `self.alpha_cap.checked_mul(self.beta_cap)` | Checked multiply; `None` on overflow. | none | - |
| 6 | `try_capacity_u256` | `arithmetic/k_elimination.rs:407` / `:407` | clean | `arithmetic/k_elimination.rs:408`: `let limbs = multiply_u128(self.alpha_cap, self.beta_cap);` | Limb multiply of two `u128` values cannot overflow 256 bits; always `Some`. | none | - |
| 7 | `try_new` | `arithmetic/k_elimination.rs:666` / `:666` | clean | `arithmetic/k_elimination.rs:669`: `let anchor = alpha_cap.checked_add(1).ok_or(Nine65Error::Overflow {` | Family validated first; product and `M + 1` are checked. | none | - |
| 8 | `try_capacity` | `arithmetic/k_elimination.rs:708` / `:708` | clean | `arithmetic/k_elimination.rs:709`: `self.alpha_cap.checked_mul(self.anchor)` | Checked multiply. | none | - |
| 9 | `try_new` | `arithmetic/ntt.rs:95` / `:95` | panics-only-on-internal-invariant | `arithmetic/ntt.rs:96`: `if q <= 2 \|\| q % 2 == 0 \|\| q >= (1u64 << 63) {` | The only panic sites reached are the three `assert!`s of `MontgomeryContext::new` (`q > 1`, odd, `q < 2^63`, montgomery.rs:18-20); this first check establishes all three before the call. Inverses use extended Euclid (no panic on a composite `q`). | none | - |
| 10 | `try_new` | `arithmetic/ntt_fft.rs:53` / `:53` | panics-on-invalid-input (overflow-check builds; `n = 1`) | `arithmetic/ntt_fft.rs:167`: `value.reverse_bits() >> (usize::BITS as usize - bits)` | `n = 1` is a power of two, so it passed validation with `log_n = 0`; the table setup then shifts by the full word width. Observed: "attempt to shift right with overflow" in a dev build, `Ok` in release (the shift amount wraps to 0). The Montgomery `assert!`s are internal invariants (prime `q` with `2N \| q - 1` is odd and above 1; `q < 2^63` is checked first). | Refuse `n < 2` with `NTTConfigError` in the validation prefix. | `arithmetic::ntt_fft::tests::try_new_refuses_degenerate_degrees_without_panicking`<br>`arithmetic::ntt_fft::tests::try_new_refuses_malformed_moduli_without_panicking` |
| 11 | `try_to_int_level` | `arithmetic/rns.rs:997` / `:1023` | panics-on-invalid-input | `arithmetic/rns.rs:1000`: `"Level cannot exceed number of primes"` | `assert!` on the caller's `level` and `assert_eq!` on the caller's slice length, inside the fallible API (both observed on main). Also: for a level product in `(2^127, 2^128)` the `u128` accumulator `result + contribution` can wrap; observed on main for residues `[6219777020353, 1344, 0]`: `Some(140949571436204570588724095940104048240)` where the CRT value is `240615969178532831399820438972103679923`. | Both conditions return `None`; a level product above `2^127` returns `None`. `to_int_level` keeps both assertions as the explicit-panic wrapper. | `arithmetic::rns::tests::try_to_int_level_refuses_out_of_range_level_without_panicking`<br>`arithmetic::rns::tests::try_to_int_level_refuses_wrong_length_slice_without_panicking`<br>`arithmetic::rns::tests::try_to_int_level_refuses_level_product_above_two_pow_127`<br>`arithmetic::rns::tests::to_int_level_keeps_explicit_panic_on_out_of_range_level`<br>`arithmetic::rns::tests::to_int_level_keeps_explicit_panic_on_wrong_length_slice` |
| 12 | `try_new` | `arithmetic/rns.rs:1474` / `:1500` | panics-only-on-internal-invariant | `arithmetic/rns.rs:1485`: `let ctx = super::persistent_montgomery::PersistentMontgomery::new(p);` | `pub(crate)`. `PersistentMontgomery::new` asserts `p > 1`, odd, `p < 2^63`. Both production callers (`to_u256_level`, `k_crt_plan`) pass a prefix of an `RNSContext`'s primes, each of which already passed the identical assertions in `MontgomeryContext::new` when that context was built. Empty and over-wide bases return `None`. | none | - |
| 13 | `try_exp_integer_exact` | `arithmetic/transcendental_backend.rs:87` / `:110` | panics-on-invalid-input (overflow-check builds); wrapped value in release | `exact_transcendentals/src/cordic.rs:529`: `cosh_val + sinh_val` | For `\|x\|` above `33 ln 2` (just under 23) the Q30 engine's result does not fit `i64`. Observed on main: `exp(23)` returns a negative number in release and panics "attempt to add with overflow" in a dev build. | Refuse `\|x * 2^30 / scale\| > 22 * 2^30` with `None` before calling the engine. | `arithmetic::transcendental_backend::tests::try_exp_refuses_arguments_outside_the_engine_range`<br>`arithmetic::transcendental_backend::tests::try_transcendentals_refuse_non_positive_scale` |
| 14 | `try_sin_integer_exact` | `arithmetic/transcendental_backend.rs:99` / `:122` | clean | `exact_transcendentals/src/cordic.rs:180`: `let reduced = ((angle % TWO_PI) + TWO_PI) % TWO_PI;` | Range reduction is modular and stays inside `i64` for every argument (probed at `i64::MIN`, `i64::MAX`); `scale <= 0` is `None`. | none | `arithmetic::transcendental_backend::tests::try_transcendentals_refuse_non_positive_scale` |
| 15 | `try_cos_integer_exact` | `arithmetic/transcendental_backend.rs:111` / `:134` | clean | `exact_transcendentals/src/cordic.rs:180`: `let reduced = ((angle % TWO_PI) + TWO_PI) % TWO_PI;` | Same engine entry as sine. | none | `arithmetic::transcendental_backend::tests::try_transcendentals_refuse_non_positive_scale` |
| 16 | `try_ln_integer_exact` | `arithmetic/transcendental_backend.rs:123` / `:146` | panics-on-invalid-input (overflow-check builds); wrapped value in release | `exact_transcendentals/src/cordic.rs:548`: `let x_plus_1 = x + SCALE;` | For the top `2^30` arguments of the Q30 range `x + 2^30` leaves `i64`. Observed on main: a wrong value in release, "attempt to add with overflow" in a dev build. | `checked_add` before calling the engine; `None` when it fails. | `arithmetic::transcendental_backend::tests::try_ln_refuses_the_unrepresentable_top_of_the_range` |
| 17 | `try_delta_u128` | `arithmetic/unified_rescale.rs:930` / `:930` | panics-only-on-internal-invariant | `arithmetic/unified_rescale.rs:933`: `d = d.checked_mul(self.lanes[i] as u128)?;` | Indexes `lanes` by the private `delta_lanes`; the only constructor rejects every index `>= lanes.len()` with a typed error, and neither field is public. | none | - |
| 18 | `try_q_u128` | `arithmetic/unified_rescale.rs:939` / `:939` | clean | `arithmetic/unified_rescale.rs:942`: `q = q.checked_mul(l as u128)?;` | Checked fold. | none | - |
| 19 | `try_after_rescale` | `arithmetic/valuation.rs:554` / `:554` | clean | `arithmetic/valuation.rs:555`: `self.modulus_tracker = self.modulus_tracker.checked_div(d)?;` | `d = 0` is `Divisibility::No`, hence `Err`; the unfactored part is a private enum whose `Value(n)` always has `n > 1`. | none | - |
| 20 | `try_require_secure_rng` | `entropy/rng_trait.rs:152` / `:152` | clean | `entropy/rng_trait.rs:156`: `if !rng.is_secure() {` | Policy predicate; typed `ConfigError`. | none | - |
| 21 | `try_require_secure_rng` | `entropy/rng_trait.rs:173` / `:173` | clean | `entropy/rng_trait.rs:177`: `// In test/debug mode, allow any RNG` | Returns `Ok(())`. | none | - |
| 22 | `try_fill_bytes` | `entropy/secure.rs:63` / `:63` | clean | `entropy/secure.rs:64`: `try_secure_bytes(buf)` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 23 | `try_random_bytes` | `entropy/secure.rs:76` / `:76` | clean | `entropy/secure.rs:77`: `let mut buf = vec![0u8; len];` | Allocation of `len` bytes, then the fallible fill. (Allocation-size exhaustion is out of scope, see Limits.) | none | - |
| 24 | `try_random_u64` | `entropy/secure.rs:91` / `:91` | clean | `entropy/secure.rs:92`: `try_secure_u64()` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 25 | `try_random_u128` | `entropy/secure.rs:104` / `:104` | clean | `entropy/secure.rs:105`: `try_secure_u128()` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 26 | `try_random_u64_bounded` | `entropy/secure.rs:119` / `:119` | clean | `entropy/secure.rs:120`: `try_secure_u64_bounded(bound)` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 27 | `try_random_ternary` | `entropy/secure.rs:132` / `:132` | clean | `entropy/secure.rs:133`: `try_secure_ternary()` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 28 | `try_random_cbd` | `entropy/secure.rs:145` / `:145` | clean | `entropy/secure.rs:146`: `try_secure_cbd(eta)` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 29 | `try_ternary_polynomial` | `entropy/secure.rs:158` / `:158` | clean | `entropy/secure.rs:159`: `try_secure_ternary_vector(n)` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 30 | `try_cbd_polynomial` | `entropy/secure.rs:171` / `:171` | clean | `entropy/secure.rs:172`: `try_secure_cbd_vector(n, eta)` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 31 | `try_uniform_polynomial` | `entropy/secure.rs:184` / `:184` | clean | `entropy/secure.rs:189`: `try_secure_uniform_vector(n, bound)` | Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic on the caller's arguments. | none | - |
| 32 | `try_secure_bytes` | `entropy/secure.rs:205` / `:205` | clean | `entropy/secure.rs:206`: `getrandom(buf)` | Returns the `getrandom` error. | none | - |
| 33 | `try_secure_u64` | `entropy/secure.rs:217` / `:217` | clean | `entropy/secure.rs:219`: `try_secure_bytes(&mut buf)?;` | Fixed 8-byte buffer. | none | - |
| 34 | `try_secure_u128` | `entropy/secure.rs:231` / `:231` | clean | `entropy/secure.rs:233`: `try_secure_bytes(&mut buf)?;` | Fixed 16-byte buffer. | none | - |
| 35 | `try_secure_u64_bounded` | `entropy/secure.rs:247` / `:247` | clean | `entropy/secure.rs:248`: `if bound == 0 {` | `bound` of 0 or 1 returns `Ok(0)` before `u64::MAX % bound`, so no division by zero. | none | - |
| 36 | `try_secure_ternary` | `entropy/secure.rs:278` / `:278` | clean | `entropy/secure.rs:281`: `let r = try_secure_u64()? % 4; // 0, 1, 2, 3` | No caller argument. | none | - |
| 37 | `try_secure_cbd` | `entropy/secure.rs:300` / `:300` | clean | `entropy/secure.rs:309`: `sum += a - b;` | `\|sum\| <= eta`; an `i64` overflow needs `eta > 2^63` iterations. | none | - |
| 38 | `try_secure_cbd_vector` | `entropy/secure.rs:321` / `:321` | clean | `entropy/secure.rs:324`: `out.push(try_secure_cbd(eta)?);` | Propagates the entropy error. | none | - |
| 39 | `try_secure_uniform_vector` | `entropy/secure.rs:336` / `:336` | clean | `entropy/secure.rs:339`: `out.push(try_secure_u64_bounded(bound)?);` | Propagates the entropy error. | none | - |
| 40 | `try_secure_ternary_vector` | `entropy/secure.rs:390` / `:390` | clean | `entropy/secure.rs:393`: `out.push(try_secure_ternary()?);` | Propagates the entropy error. | none | - |
| 41 | `try_from_os_seed` | `entropy/shadow.rs:74` / `:74` | clean | `entropy/shadow.rs:75`: `let seed = super::secure::try_secure_u64()?;` | No caller argument. | none | - |
| 42 | `try_generate_secure` | `keys/mod.rs:86` / `:159` | panics-on-invalid-input | `ring/polynomial.rs:71`: `let reduced: Vec<u64> = coeffs.iter().map(\|&c\| c % q).collect();` | `FHEConfig` has public fields; `q = 0` reaches `% q` in `RingPolynomial::from_coeffs`. Observed on main: "attempt to calculate the remainder with a divisor of zero". | `ConfigError` for `n = 0` or `q < 2` before sampling (`check_keygen_config`). | `ops::try_api_boundary_tests::key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs` |
| 43 | `try_generate_secure` | `keys/mod.rs:171` / `:248` | panics-on-invalid-input | `keys/mod.rs:209`: `let as_prod = a.mul_ct(&sk.s, ntt);` | The secret key, the configuration and the engine are independent arguments; a key shorter than the engine degree slices out of bounds in the transform (observed on main), and `q = 0` divides by zero. | Typed errors before sampling when the configuration, engine and key disagree (`check_keygen_engine`, `check_keygen_secret`). | `ops::try_api_boundary_tests::key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs` |
| 44 | `try_generate_secure` | `keys/mod.rs:309` / `:391` | panics-on-invalid-input | `keys/mod.rs:319`: `let s_squared = sk.s.mul_ct(&sk.s, ntt);` | Same operands and the same transform as the public-key generator. | Same two checks before sampling. | `ops::try_api_boundary_tests::key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs` |
| 45 | `try_generate_secure` | `keys/mod.rs:648` / `:736` | panics-on-invalid-input | `keys/mod.rs:649`: `let secret_key = SecretKey::try_generate_secure(config)?;` | Composition of the three generators above. Observed on main: `q = 0` divides by zero, and a configuration of half the engine's degree slices out of bounds. | `check_keygen_engine` first, so a mismatch is refused before any key material is sampled. | `ops::try_api_boundary_tests::key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs` |
| 46 | `try_add_auto` | `ops/auto_bootstrap.rs:297` / `:305` | panics-on-invalid-input | `ops/auto_bootstrap.rs:317`: `let result = self.work_ctx.add_dual(&op1.ct, &op2.ct);` | `TrackedCiphertext::ct` is a public, deserializable field. `add_dual` is infallible: with operands at different levels it modulus-switches through `mod_switch_down_dual`, which indexes `self.config.primes[len - 1]` and `limb[i]` for `i < n` and calls `to_u256_level` (an `expect` above 256 bits); with a failed switch it adds misaligned operands. Observed on main: an operand with one lane more than the context panics "index out of bounds"; a one-lane, stale-level, short-limb or anchor-short operand is added without error. | Both operands are admitted with `check_dual_ciphertext_shape`, and a level difference requires the higher level's product to fit U256, before any refresh or ledger change. | `ops::auto_bootstrap::tests::try_add_auto_refuses_malformed_operands_without_side_effects` |
| 47 | `try_encode` | `ops/encrypt.rs:73` / `:97` | panics-on-invalid-input | `ops/encrypt.rs:82`: `coeffs[0] = encode_bfv_coefficient(m, self.q, self.t);` | Every encoder field is public. `n = 0` indexes an empty vector; `q = 0` reaches `% q`. Observed on main: "index out of bounds" and "remainder with a divisor of zero". | `ConfigError` for `n = 0` or `q < 2` (`check_parameters`). | `ops::try_api_boundary_tests::encoder_try_encode_refuses_zero_modulus_and_zero_degree` |
| 48 | `try_encode_vector` | `ops/encrypt.rs:128` / `:154` | panics-on-invalid-input | `ops/encrypt.rs:144`: `coeffs[i] = encode_bfv_coefficient(m, self.q, self.t);` | `q = 0` reaches `% q` (observed on main). | Same check. | `ops::try_api_boundary_tests::encoder_try_encode_refuses_zero_modulus_and_zero_degree` |
| 49 | `try_encrypt` | `ops/encrypt.rs:340` / `:418` | panics-on-invalid-input | `ops/encrypt.rs:342`: `self.try_encrypt_poly(&plaintext, harvester)` | Delegates to `try_encrypt_poly`. | Fixed in `try_encrypt_poly`. | `ops::try_api_boundary_tests::encryptor_try_entry_points_refuse_a_short_public_key` |
| 50 | `try_encrypt_seeded` | `ops/encrypt.rs:358` / `:436` | panics-on-invalid-input | `ops/encrypt.rs:360`: `self.try_encrypt(m, &mut harvester)` | Delegates to `try_encrypt`. | Fixed in `try_encrypt_poly`. | `ops::try_api_boundary_tests::encryptor_try_entry_points_refuse_a_short_public_key` |
| 51 | `try_encrypt_poly` | `ops/encrypt.rs:382` / `:461` | panics-on-invalid-input | `ops/encrypt.rs:399`: `let pk0_u = self.pk.pk0.mul(&u, self.ntt);` | `pk`, `encoder` and `ntt` are independent public references and the plaintext is an argument. A public-key polynomial shorter than the engine degree slices out of bounds in the transform (observed on main through `try_encrypt`); a short plaintext or an engine of another degree yields a malformed ciphertext without error (observed). | `check_shape`: degree and modulus agreement of encoder, engine, both key polynomials and the plaintext, before sampling. | `ops::try_api_boundary_tests::encryptor_try_entry_points_refuse_a_short_public_key`<br>`ops::try_api_boundary_tests::encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder` |
| 52 | `try_encrypt_with_rng` | `ops/encrypt.rs:447` / `:527` | panics-on-invalid-input | `ops/encrypt.rs:449`: `self.try_encrypt_poly_with_rng(&plaintext, rng)` | Delegates to `try_encrypt_poly_with_rng`. | Fixed in `try_encrypt_poly_with_rng`. | `ops::try_api_boundary_tests::encryptor_try_entry_points_refuse_a_short_public_key` |
| 53 | `try_encrypt_secure` | `ops/encrypt.rs:474` / `:554` | panics-on-invalid-input | `ops/encrypt.rs:476`: `self.try_encrypt_poly_secure(&plaintext)` | Delegates to `try_encrypt_poly_secure`. | Fixed in `try_encrypt_poly_secure`. | `ops::try_api_boundary_tests::encryptor_try_entry_points_refuse_a_short_public_key`<br>`ops::try_api_boundary_tests::encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder` |
| 54 | `try_encrypt_poly_with_rng` | `ops/encrypt.rs:502` / `:583` | panics-on-invalid-input | `ops/encrypt.rs:519`: `let pk0_u = self.pk.pk0.mul(&u, self.ntt);` | Same operands and transform as `try_encrypt_poly`. | `check_shape` before sampling. | `ops::try_api_boundary_tests::encryptor_try_entry_points_refuse_a_short_public_key`<br>`ops::try_api_boundary_tests::encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder` |
| 55 | `try_encrypt_poly_secure` | `ops/encrypt.rs:536` / `:621` | panics-on-invalid-input | `ops/encrypt.rs:573`: `let pk0_u = self.pk.pk0.mul(&u, self.ntt);` | Same operands and transform as `try_encrypt_poly`. | `check_shape` before sampling. | `ops::try_api_boundary_tests::encryptor_try_entry_points_refuse_a_short_public_key`<br>`ops::try_api_boundary_tests::encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder` |
| 56 | `try_mul_no_relin_exact` | `ops/exact_mul.rs:917` / `:955` | clean | `ops/exact_mul.rs:922`: `self.try_mul_no_relin_exact_observed(a, b).map(\|(t, _)\| t)` | Delegates to the observed variant. | none | - |
| 57 | `try_mul_no_relin_centered_tensor_for_diagnostic` | `ops/exact_mul.rs:931` / `:969` | test-only (not a production API) | `ops/exact_mul.rs:931`: `pub(crate) fn try_mul_no_relin_centered_tensor_for_diagnostic(` | The item is `#[cfg(test)]` (the attribute is on the line above); it also begins with `check_ciphertext` on both operands. | none | - |
| 58 | `try_mul_no_relin_exact_observed` | `ops/exact_mul.rs:970` / `:1008` | clean | `ops/exact_mul.rs:975`: `self.check_ciphertext(a)?;` | `check_ciphertext` refuses lane count, ring degree, limb length and non-canonical residues with typed errors before any transform; the kernels return typed errors. | none | - |
| 59 | `try_mul_exact` | `ops/exact_mul.rs:1549` / `:1587` | clean | `ops/exact_mul.rs:1555`: `self.check_gadget_key(key)?;` | Key shape, then ciphertext and tensor checks, all typed. | none | - |
| 60 | `try_mul_exact_prepared` | `ops/exact_mul.rs:1561` / `:1599` | clean | `ops/exact_mul.rs:1567`: `self.check_prepared_gadget_key(key)?;` | Prepared-key plan binding, then the same checks. | none | - |
| 61 | `try_decrypt_exact` | `ops/exact_mul.rs:1660` / `:1698` | panics-on-invalid-input | `ops/exact_mul.rs:1667`: `let inner_mont = ct.c0.add(&ctx.rns_poly_mul(&ct.c1, &sk.s), &ctx.rns);` | The ciphertext is checked but the secret key is not: a key limb shorter than `N` slices out of bounds in the lane transform (observed on main). | `check_secret_key_shape` (lane count, ring degree, limb lengths; no residue is read) returns `CiphertextShape` naming the key field. Shape only: not the constant-time hardening or noise gate the WR-1 owner note on this function rules out. | `ops::rns_fhe::exact_mul::tests::try_decrypt_exact_refuses_malformed_secret_key_shapes` |
| 62 | `try_exact_evaluator` | `ops/exact_mul.rs:1712` / `:1751` | clean | `ops/exact_mul.rs:1713`: `ExactMulEvaluator::new(self)` | Plan construction returns typed `ExactMulError`s; no `assert!`/`expect` in it. | none | - |
| 63 | `try_mul_symmetric` | `ops/gso_fhe.rs:443` / `:443` | clean | `ops/gso_fhe.rs:452`: `if !self.owns(ct1) \|\| !self.owns(ct2) {` | Foreign and unbounded ciphertexts are refused first (the ciphertext fields are private); the multiply is `try_mul_dual_symmetric`, which validates. `% self.basins.len()` and `/ coefficient_bound` are internal invariants of the constructor (`t >= 1` basins, `isqrt(Q) >= 1`). | none | - |
| 64 | `try_relinearize` | `ops/homomorphic.rs:185` / `:275` | panics-on-invalid-input | `ops/homomorphic.rs:225`: `let digit: Vec<u64> = current.iter().map(\|&c\| c % base).collect();` | The evaluation key is a public, deserializable struct. `decomp_base = 0` divides by zero; `levels > rlk.len()` indexes `eval_key.rlk[i]` out of bounds; a short operand slices out of bounds in the transform (all three observed on main). | `check_relinearize_inputs`: key present, `decomp_base` a power of two of at least 2, `rlk.len() == levels != 0`, every key polynomial and all three operands in this evaluator's ring. | `ops::try_api_boundary_tests::evaluator_try_relinearize_refuses_malformed_keys_and_operands` |
| 65 | `try_add` | `ops/homomorphic.rs:355` / `:465` | panics-on-invalid-input (debug-assertion builds); truncated result in release | `ring/polynomial.rs:164`: `"RingPolynomial::add: degree mismatch ({} vs {})",` | A length mismatch trips `debug_assert_eq!` in `RingPolynomial::add`; in release the limbs are zipped and the result is silently truncated (observed on main: a ciphertext with `c0` of half length). The old `Result<_, NoiseExhausted>` could not report it. | `check_ciphertext` on both operands before the ledger is debited; returns `Nine65Result`. | `ops::try_api_boundary_tests::tracked_operations_refuse_malformed_operands_without_charging`<br>`ops::try_api_boundary_tests::tracked_budget_exhaustion_is_noise_budget_exhausted` |
| 66 | `try_sub` | `ops/homomorphic.rs:366` / `:474` | panics-on-invalid-input (debug-assertion builds); truncated result in release | `ring/polynomial.rs:185`: `"RingPolynomial::sub: degree mismatch ({} vs {})",` | Same as `try_add`. | Same as `try_add`. | `ops::try_api_boundary_tests::tracked_operations_refuse_malformed_operands_without_charging` |
| 67 | `try_negate` | `ops/homomorphic.rs:377` / `:483` | clean | `arithmetic/ntt_fft.rs:513`: `pub fn neg(&self, values: &[u64]) -> Vec<u64> {` | Negation maps each coefficient; it makes no length assumption and cannot panic. A wrong-ring operand passed through unreported. | Hardened with the same `check_ciphertext` for a uniform contract; returns `Nine65Result`. | `ops::try_api_boundary_tests::tracked_operations_refuse_malformed_operands_without_charging` |
| 68 | `try_add_plain` | `ops/homomorphic.rs:384` / `:494` | panics-on-invalid-input | `ops/homomorphic.rs:87`: `.unwrap_or_else(\|e\| panic!("add_plain: {}", e));` | Called the infallible `BFVEvaluator::add_plain`, which panics for `m >= t` (observed on main: "add_plain: message out of bounds"). | Encodes with `try_encode` and returns `MessageOutOfBounds`; nothing is debited on refusal. `add_plain` keeps the explicit panic. | `ops::try_api_boundary_tests::tracked_try_add_plain_refuses_out_of_range_message_without_charging`<br>`ops::try_api_boundary_tests::tracked_operations_refuse_malformed_operands_without_charging` |
| 69 | `try_mul_plain` | `ops/homomorphic.rs:397` / `:513` | clean | `arithmetic/ntt_fft.rs:521`: `pub fn scalar_mul(&self, values: &[u64], scalar: u64) -> Vec<u64> {` | Scalar multiply maps each coefficient; no length assumption, any scalar is valid. | Hardened with `check_ciphertext`; returns `Nine65Result`. | `ops::try_api_boundary_tests::tracked_operations_refuse_malformed_operands_without_charging` |
| 70 | `try_mul_no_relin` | `ops/homomorphic.rs:404` / `:521` | panics-on-invalid-input | `arithmetic/ntt_fft.rs:450`: `let (low, high) = values[start..start + 2 * t].split_at_mut(t);` | Called the infallible tensor product; a polynomial shorter than the engine degree slices out of bounds in the transform (observed on main). | `check_ciphertext` on both operands before the ledger is debited. | `ops::try_api_boundary_tests::tracked_operations_refuse_malformed_operands_without_charging` |
| 71 | `try_relinearize` | `ops/homomorphic.rs:415` / `:538` | panics-on-invalid-input | `ops/homomorphic.rs:181`: `.expect("DESIGN ERROR: Evaluation key required for relinearization - use try_relinearize() or provide eval_key during construction")` | Called the infallible `BFVEvaluator::relinearize`, which `expect`s an evaluation key (observed on main), then the unvalidated relinearization above. | `check_relinearize_inputs` before the ledger is debited; `KeyRegimeMismatch` without a key. | `ops::try_api_boundary_tests::tracked_operations_refuse_malformed_operands_without_charging` |
| 72 | `try_mul` | `ops/homomorphic.rs:429` / `:553` | clean | `ops/homomorphic.rs:430`: `self.evaluator.mul(ct1, ct2)` | Retired: always returns `Err` without touching its operands. | none | - |
| 73 | `try_encrypt_batch_par_secure` | `ops/parallel.rs:117` / `:117` | panics-on-invalid-input | `ops/parallel.rs:122`: `encryptor.try_encrypt_secure(m)` | Rayon variant (feature `parallel`, off by default). Delegates to `try_encrypt_secure`. | Fixed in `try_encrypt_poly_secure`. Not compiled in the default feature set, so not exercised by the test run below; it shares the delegate with the sequential variant. | - |
| 74 | `try_encrypt_batch_par_secure` | `ops/parallel.rs:174` / `:174` | panics-on-invalid-input | `ops/parallel.rs:178`: `.map(\|&m\| encryptor.try_encrypt_secure(m))` | Sequential fallback (compiled by default). Delegates to `try_encrypt_secure` (observed on main). | Fixed in `try_encrypt_poly_secure`. | `ops::try_api_boundary_tests::encryptor_try_entry_points_refuse_a_short_public_key` |
| 75 | `try_new` | `ops/rns_fhe.rs:1136` / `:1142` | panics-on-invalid-input | `ops/rns_fhe.rs:1160`: `let dual_rns = DualRNSContext::for_fhe(&config.primes, config.n);` | #115 made the security screen fallible, but the shape of the configuration still reached the infallible constructors: `(ap - 1) % two_n` with `n = 0` divides by zero; `RNSContext::new` asserts a power-of-two `n` and distinct primes; `MontgomeryContext::new` asserts odd, `> 1`, `< 2^63`; `NTTEngine::new` expects an NTT prime; `DualRNSContext::new` asserts main and anchor primes disjoint (a caller choosing the NTT prime 2013265921 hits it). All observed on main, where `n = 1` on the other hand constructs in release. | `DualRNSContext::validate_fhe_basis` first: every one of those conditions is a `ConfigError` (so is `n = 1`, which the FFT engine now refuses). The infallible constructors keep their assertions as invariants this check establishes. | `ops::try_api_boundary_tests::rns_fhe_try_new_refuses_malformed_ring_degree_and_main_basis` |
| 76 | `try_decrypt_auto` | `ops/rns_fhe.rs:1537` / `:1559` | panics-on-invalid-input | `ops/rns_fhe.rs:1538`: `let (decoded, margin) = self.decrypt_auto_with_diagnostics(ct, keys)?;` | Delegates to the infallible `decrypt` / `decrypt_dual` on an unvalidated ciphertext and key: `assert!` on the level in `is_upper_half_main`, `assert_eq!` in `RNSContext::to_int`, out-of-bounds limbs in the transform. Observed on main: a one-lane dual ciphertext and a single-route ciphertext with a dropped lane both panic. | Shape-only admission of the ciphertext and key for the matching regime (`check_dual_decrypt_shape`, `check_single_decrypt_shape`, which also bounds the `u128` decode range). | `ops::try_api_boundary_tests::rns_fhe_try_decrypt_dual_refuses_malformed_ciphertexts_and_keys`<br>`ops::try_api_boundary_tests::rns_fhe_try_decrypt_auto_refuses_malformed_single_route_operands` |
| 77 | `try_decrypt_dual` | `ops/rns_fhe.rs:3278` / `:3428` | panics-on-invalid-input | `ops/rns_fhe.rs:3283`: `let (decoded, margin) = self.decrypt_dual_with_diagnostics(ct, sk);` | Same infallible decrypt, no validation; the old `Result<u64, NoiseExhausted>` could not report an input error. Observed on main: a one-lane ciphertext panics "decrypt centering requires a supported level of at least two lanes"; an extra lane slices past the configured primes. | `check_dual_decrypt_shape` first; returns `Nine65Result<u64>` with `NoiseBudgetExhausted` for a negative margin. `decrypt_dual_with_diagnostics` keeps the explicit panic. | `ops::try_api_boundary_tests::rns_fhe_try_decrypt_dual_refuses_malformed_ciphertexts_and_keys` |
| 78 | `try_decrypt_dual_scalar` | `ops/rns_fhe.rs:3311` / `:3460` | clean | `ops/rns_fhe.rs:3316`: `self.validate_dual_ciphertext(ct)?;` | Complete prefix: ciphertext shape and canonical residues, context metadata, level of at least two, `Q_level * t` within U256, key shape and canonical residues. The `assert!`s of `is_upper_half_main` are unreachable after it. | none | - |
| 79 | `try_mul_dual_symmetric` | `ops/rns_fhe.rs:3684` / `:3842` | clean | `ops/rns_fhe.rs:3707`: `message: "invalid symmetric secret key".into(),` | Key shape and canonical residues are checked here, ciphertext shape and residues in `try_mul_dual_symmetric_with_s2`; the evaluator returns typed errors. | none | - |
| 80 | `try_to_u128` | `params/manufactured.rs:140` / `:140` | clean | `params/manufactured.rs:141`: `if self.limbs.len() > 2 {` | Length check, then `get(..).unwrap_or(0)`. | none | - |
| 81 | `try_to_u256` | `params/manufactured.rs:153` / `:153` | clean | `params/manufactured.rs:154`: `if self.limbs.len() > 4 {` | Length check, then `get(..).unwrap_or(0)`. | none | - |
| 82 | `try_rns_product` | `params/mod.rs:245` / `:245` | clean | `params/mod.rs:248`: `.try_fold(1u128, \|acc, &prime\| acc.checked_mul(prime as u128))` | Checked fold. | none | - |
| 83 | `try_rns_product_u256` | `params/mod.rs:253` / `:253` | clean | `params/mod.rs:254`: `crate::arithmetic::rns::U256::checked_product_u64s(&self.primes)` | Checked 256-bit product. | none | - |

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
# probe of unmodified main dc76788b8dbf2f4df2ada354c1348da748efc17e (git archive export) + probe_main_dc76788.rs as crates/nine65/src/ops/wr8fin_probe_tests.rs
# $ cargo test --release -p nine65 --lib wr8fin_probe_main_behaviour -- --nocapture --test-threads=1   (rustc 1.89.0, separate target dir)
PROBE build: debug_assertions=false 
PROBE rns try_to_int_level(level = primes+1) => PANICKED: Level cannot exceed number of primes
PROBE rns try_to_int_level(len 1, level 2) => PANICKED: assertion `left == right` failed: RNS representation must have exactly `level` elements   left: 1  right: 2
PROBE rns wide product = 240615969178610202652278264399768579773 (bits 128), expected value Q-1 = 240615969178610202652278264399768579772
PROBE rns try_to_int_level(Q in (2^127,2^128), residues of Q-1) => returned Some(240615969178610202652278264399768579772)
PROBE rns to_int(Q in (2^127,2^128), residues of Q-1) => returned 240615969178610202652278264399768579772
PROBE ntt_fft try_new(q, n = 1) => returned Ok(1)
PROBE try_exp_integer_exact(22) => returned Some(3481507329618924060)
PROBE try_exp_integer_exact(-22) => returned Some(92721037749)
PROBE try_exp_integer_exact(23) => returned Some(-7481390609085909403)
PROBE try_exp_integer_exact(-23) => returned Some(108778058728)
PROBE try_exp_integer_exact(24) => returned Some(-1000000001)
PROBE try_exp_integer_exact(-24) => returned Some(-1000000000)
PROBE try_exp_integer_exact(30) => returned Some(0)
PROBE try_exp_integer_exact(-30) => returned Some(0)
PROBE try_exp_integer_exact(100) => returned Some(15000000000)
PROBE try_exp_integer_exact(-100) => returned Some(8589934561000000003)
PROBE try_ln_integer_exact(i64::MAX, 2^30) => returned Some(-982180)
PROBE encoder q=0 try_encode(1) => PANICKED: attempt to calculate the remainder with a divisor of zero
PROBE encoder n=0 try_encode(1) => PANICKED: index out of bounds: the len is 0 but the index is 0
PROBE encoder q=0 try_encode_vector([1]) => PANICKED: attempt to calculate the remainder with a divisor of zero
PROBE encryptor short pk try_encrypt_secure => PANICKED: range end index 1024 out of range for slice of length 512
PROBE encryptor short pk try_encrypt => PANICKED: range end index 1024 out of range for slice of length 512
PROBE encryptor short plaintext try_encrypt_poly_secure => returned Ok((512, 1024))
PROBE encryptor engine n/2 try_encrypt_secure => returned Ok(1024)
PROBE parallel short pk try_encrypt_batch_par_secure => PANICKED: range end index 1024 out of range for slice of length 512
PROBE SecretKey::try_generate_secure(q = 0) => PANICKED: attempt to calculate the remainder with a divisor of zero
PROBE KeySet::try_generate_secure(q = 0) => PANICKED: attempt to calculate the remainder with a divisor of zero
PROBE PublicKey::try_generate_secure(short sk) => PANICKED: range end index 1024 out of range for slice of length 512
PROBE EvaluationKey::try_generate_secure(short sk) => PANICKED: range end index 1024 out of range for slice of length 512
PROBE KeySet::try_generate_secure(config n/2 vs engine n) => PANICKED: range end index 1024 out of range for slice of length 512
PROBE try_relinearize(decomp_base = 0) => PANICKED: attempt to calculate the remainder with a divisor of zero
PROBE try_relinearize(levels = rlk.len() + 1) => PANICKED: index out of bounds: the len is 2 but the index is 2
PROBE try_relinearize(short c2) => PANICKED: range end index 1024 out of range for slice of length 512
PROBE tracked try_add_plain(m = t) => PANICKED: add_plain: message out of bounds: 2053 >= plaintext modulus 2053
PROBE tracked try_relinearize(no key) => PANICKED: DESIGN ERROR: Evaluation key required for relinearization - use try_relinearize() or provide eval_key during construction: KeyRegimeMismatch { message: "Evaluation key re...
PROBE tracked try_mul_no_relin(short ct) => PANICKED: range end index 1024 out of range for slice of length 512
PROBE tracked try_add(short ct) => returned Ok((512, 1024))
PROBE tracked try_negate(short ct) => returned Ok((512, 1024))
PROBE RNSFHEContext::try_new(n = 0) => PANICKED: attempt to calculate the remainder with a divisor of zero
PROBE RNSFHEContext::try_new(n = 1) => returned Ok("Ok(context)")
PROBE RNSFHEContext::try_new(n = 1000) => PANICKED: Anchor prime 2013265921 is not NTT-compatible with N=1000: (p-1) % 2n = 1920 != 0
PROBE RNSFHEContext::try_new(n = 2^20) => PANICKED: Anchor prime 3221422081 is not NTT-compatible with N=1048576: (p-1) % 2n = 196608 != 0
PROBE RNSFHEContext::try_new(zero modulus) => PANICKED: Montgomery modulus must be greater than one
PROBE RNSFHEContext::try_new(unit modulus) => PANICKED: Montgomery modulus must be greater than one
PROBE RNSFHEContext::try_new(even modulus) => PANICKED: Montgomery modulus must be odd
PROBE RNSFHEContext::try_new(composite modulus 2049) => PANICKED: NTT FFT configuration invalid: NTTConfigError { message: "CLASS-F NTT modulus must be prime, got 2049" }
PROBE RNSFHEContext::try_new(modulus u64::MAX) => PANICKED: Montgomery modulus must be below 2^63
PROBE RNSFHEContext::try_new(prime 7 without 2N | q-1) => PANICKED: NTT FFT configuration invalid: NTTConfigError { message: "q-1 (6) must be divisible by 2N (2048)" }
PROBE RNSFHEContext::try_new(repeated prime) => PANICKED: assertion `left != right` failed: Primes must be distinct   left: 998244353  right: 998244353
PROBE RNSFHEContext::try_new(anchor collision 2013265921) => PANICKED: assertion `left != right` failed: Main and anchor primes must be disjoint   left: 2013265921  right: 2013265921
PROBE try_decrypt_dual(valid) => returned Ok(5)
PROBE try_decrypt_dual(one lane) => PANICKED: decrypt centering requires a supported level of at least two lanes
PROBE try_decrypt_dual(extra lane) => PANICKED: range end index 4 out of range for slice of length 3
PROBE try_decrypt_dual(short limb) => PANICKED: lane worker panicked: Any { .. }
PROBE try_decrypt_dual(key with fewer lanes) => PANICKED: assertion `left == right` failed: one residue per active main lane   left: 2  right: 3
PROBE try_decrypt_auto(Dual, one lane) => PANICKED: decrypt centering requires a supported level of at least two lanes
PROBE try_decrypt_auto(Single, valid) => returned Ok(5)
PROBE try_decrypt_auto(Single, dropped lane) => PANICKED: decrypt centering requires a supported level of at least two lanes
PROBE try_decrypt_auto(Single, short limb) => returned Ok(5)
PROBE try_decrypt_exact(valid) => returned Ok(7)
PROBE try_decrypt_exact(short key limb) => PANICKED: range end index 16 out of range for slice of length 8
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1414 filtered out; finished in 0.06s
EXIT=0
# $ cargo test --release -p nine65 --lib wr8fin_probe_main_behaviour_2 -- --nocapture --test-threads=1
PROBE2 build: debug_assertions=false
PROBE2 expected CRT value = 240615969178532831399820438972103679923
PROBE rns to_int(wrapping residues) => returned 140949571436204570588724095940104048240
PROBE rns try_to_int_level(wrapping residues, full level) => returned Some(140949571436204570588724095940104048240)
PROBE rns to_int_level(wrapping residues, full level) => returned 140949571436204570588724095940104048240
PROBE rns try_to_int_level(wrapping residues, partial level 3 of 4) => returned Some(140949571436204570588724095940104048240)
PROBE try_add_auto(one lane, level 1) => returned Ok((1, 1, [8192]))
PROBE try_add_auto(stale level = main.len() - 1) => returned Ok((3, 3, [8192, 8192, 8192]))
PROBE try_add_auto(short limb) => returned Ok((4, 4, [8192, 8192, 8192, 8192]))
PROBE try_add_auto(extra lane, level = lanes + 1) => PANICKED: index out of bounds: the len is 4 but the index is 4
PROBE try_add_auto(missing anchor) => returned Ok((4, 4, [8192, 8192, 8192, 8192]))
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1415 filtered out; finished in 0.51s
EXIT=0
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
$ python3 scripts/check_try_api_prefix.py --repo-root <export of dc76788>
VIOLATION crates/nine65/src/arithmetic/rns.rs:998: `assert!` in the caller-validation prefix of `try_to_int_level` (defined at line 997)
VIOLATION crates/nine65/src/arithmetic/rns.rs:1002: `assert_eq!` in the caller-validation prefix of `try_to_int_level` (defined at line 997)
check_try_api_prefix: scanned 86 try_* function(s) in 21 file(s); 2 violation(s)
EXIT=1

$ python3 scripts/check_try_api_prefix.py
check_try_api_prefix: scanned 86 try_* function(s) in 21 file(s); 0 violation(s)
EXIT=0

$ python3 scripts/check_try_api_prefix.py --self-test
check_try_api_prefix --self-test: OK (7 synthetic injections and 1 real-tree injection detected; clean inputs pass)
EXIT=0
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
$ cargo test --release -p nine65 --lib --no-fail-fast
START 2026-12-14T02:22:18Z load: 0.73 1.03 0.56 8/178 4040
test result: ok. 1287 passed; 0 failed; 150 ignored; 0 measured; 0 filtered out; finished in 71.33s
EXIT=0
END 2026-12-14T02:26:14Z load: 3.57 2.23 1.14 1/153 4050

$ cargo test --release -p fhe-service --no-fail-fast
START 2026-12-14T02:26:14Z load: 3.57 2.23 1.14 1/153 4052
     Running unittests src/main.rs (<scratchpad>/target_wr8fin/release/deps/fhe_service-9ef4467553b2fd72)
test result: ok. 54 passed; 0 failed; 27 ignored; 0 measured; 0 filtered out; finished in 2.83s
     Running tests/wr8_http_perf.rs (<scratchpad>/target_wr8fin/release/deps/wr8_http_perf-27e96f6b8367e74e)
test result: ok. 28 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.03s
EXIT=0
END 2026-12-14T02:27:01Z load: 3.03 2.29 1.22 2/168 4291

$ cargo check --workspace --all-targets
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.38s
EXIT=0

$ cargo fmt --all -- --check
EXIT=0

$ python3 scripts/check_no_floats_benches_and_tests.py
No-floats (benches/tests/bin) gate PASSED (123 files scanned)
EXIT=0

$ bash scripts/check_no_panics.sh ratchet   (unmodified export of dc76788; the throwaway probe file is named *_tests.rs and is excluded by the script)
  [FAIL] 'panic!' — 35 occurrences in production code
  [PASS] '\.unwrap()' — none in production code
  [FAIL] '\.expect(' — 79 occurrences in production code
    RATCHET REGRESSION: baseline for crates/nine65/src '\.expect(' is 77, found 79
  [PASS] 'panic!' — none in production code
  [PASS] '\.unwrap()' — none in production code
  [PASS] '\.expect(' — none in production code
EXIT=1

$ bash scripts/check_no_panics.sh ratchet   (this tree)
  [FAIL] 'panic!' — 35 occurrences in production code
  [PASS] '\.unwrap()' — none in production code
  [FAIL] '\.expect(' — 79 occurrences in production code
    RATCHET REGRESSION: baseline for crates/nine65/src '\.expect(' is 77, found 79
  [PASS] 'panic!' — none in production code
  [PASS] '\.unwrap()' — none in production code
  [PASS] '\.expect(' — none in production code
EXIT=1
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
  It is not a proof that the 49 clean functions cannot panic; a row's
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
