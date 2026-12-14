#!/usr/bin/env python3
"""Assemble the issue #85 item 4 `try_*` audit manifest and table.

Reads the audited source (`git show <AUDITED_COMMIT>:<path>`), the working
tree, and the verification logs in `logs/`, and writes

  * `manifest.json` (this directory): one record per audited function plus
    the verification record,
  * `rows.md` (this directory): the Markdown table, and
  * `docs/execution/2026-12-08/TRY_API_AUDIT.md`: `TRY_API_AUDIT.template.md`
    with the table, the counts and the quoted log lines filled in.

The verdicts, evidence markers, actions and test names below are the audit's
hand-made judgements; this script only resolves them to exact `file:line`
citations so that no line number in the record is typed by hand. A marker
that does not resolve is a hard error.

Run from the repository root:

    python3 artifacts/execution/2026-12-08/try-api-audit/build_audit.py

Integer arithmetic only.
"""

import json
import os
import re
import subprocess
import sys

AUDITED_COMMIT = "dc76788b8dbf2f4df2ada354c1348da748efc17e"
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
ENUM_RE = re.compile(r"pub(\(crate\))? fn (try_[A-Za-z0-9_]*)")

A = "crates/nine65/src/arithmetic/"
O = "crates/nine65/src/ops/"
E = "crates/nine65/src/entropy/"
P = "crates/nine65/src/params/"
KEL = A + "k_elimination.rs"
NTT = A + "ntt.rs"
FFT = A + "ntt_fft.rs"
RNS = A + "rns.rs"
TRB = A + "transcendental_backend.rs"
UNI = A + "unified_rescale.rs"
VAL = A + "valuation.rs"
MONT = A + "montgomery.rs"
RNG = E + "rng_trait.rs"
SEC = E + "secure.rs"
SHA = E + "shadow.rs"
KEYS = "crates/nine65/src/keys/mod.rs"
POLY = "crates/nine65/src/ring/polynomial.rs"
AUTO = O + "auto_bootstrap.rs"
ENC = O + "encrypt.rs"
EXM = O + "exact_mul.rs"
GSO = O + "gso_fhe.rs"
HOM = O + "homomorphic.rs"
PAR = O + "parallel.rs"
FHE = O + "rns_fhe.rs"
MAN = P + "manufactured.rs"
PMOD = P + "mod.rs"
CORDIC = "crates/exact_transcendentals/src/cordic.rs"

CLEAN = "clean"
PANICS = "panics-on-invalid-input"
INVARIANT = "panics-only-on-internal-invariant"
TESTONLY = "test-only (not a production API)"

T = "ops::try_api_boundary_tests::"
SECURE_NOTE = ("Delegates to the OS CSPRNG wrapper; no index, assertion or arithmetic "
               "on the caller's arguments.")

# Each row: (file, name, occurrence index in that file (0-based), verdict,
#            (evidence file, marker, start: "fn" | "top"), why, action, tests)
ROWS = [
    (KEL, "try_new", 0, CLEAN, (KEL, "validate_alpha_family(alpha_primes)?;", "fn"),
     "Empty, unit and non-coprime families are typed errors from the three validators; products use "
     "`checked_mul`; the inverse is an `Option` from extended Euclid.", "none", []),
    (KEL, "try_from_config", 0, CLEAN,
     (KEL, "let mut ke = Self::try_new(&config.alpha_primes(), &config.beta_moduli())?;", "fn"),
     "The argument is a closed enum; delegates to `try_new`.", "none", []),
    (KEL, "try_for_degree", 0, CLEAN, (KEL, "Self::try_from_config(KElimConfig::for_degree(n))", "fn"),
     "`for_degree` is a total match on `n`.", "none", []),
    (KEL, "try_for_fhe", 0, CLEAN, (KEL, "Self::try_from_config(KElimConfig::Standard)", "fn"),
     "The argument is ignored.", "none", []),
    (KEL, "try_capacity", 0, CLEAN, (KEL, "self.alpha_cap.checked_mul(self.beta_cap)", "fn"),
     "Checked multiply; `None` on overflow.", "none", []),
    (KEL, "try_capacity_u256", 0, CLEAN, (KEL, "let limbs = multiply_u128(self.alpha_cap, self.beta_cap);", "fn"),
     "Limb multiply of two `u128` values cannot overflow 256 bits; always `Some`.", "none", []),
    (KEL, "try_new", 1, CLEAN, (KEL, "let anchor = alpha_cap.checked_add(1).ok_or(Nine65Error::Overflow {", "fn"),
     "Family validated first; product and `M + 1` are checked.", "none", []),
    (KEL, "try_capacity", 1, CLEAN, (KEL, "self.alpha_cap.checked_mul(self.anchor)", "fn"),
     "Checked multiply.", "none", []),

    (NTT, "try_new", 0, INVARIANT, (NTT, "if q <= 2 || q % 2 == 0 || q >= (1u64 << 63) {", "fn"),
     "The only panic sites reached are the three `assert!`s of `MontgomeryContext::new` (`q > 1`, odd, "
     "`q < 2^63`, montgomery.rs:18-20); this first check establishes all three before the call. "
     "Inverses use extended Euclid (no panic on a composite `q`).", "none", []),
    (FFT, "try_new", 0, PANICS + " (overflow-check builds; `n = 1`)",
     (FFT, "value.reverse_bits() >> (usize::BITS as usize - bits)", "top"),
     "`n = 1` is a power of two, so it passed validation with `log_n = 0`; the table setup then shifts "
     "by the full word width. Observed: \"attempt to shift right with overflow\" in a dev build, "
     "`Ok` in release (the shift amount wraps to 0). The Montgomery `assert!`s are internal invariants "
     "(prime `q` with `2N | q - 1` is odd and above 1; `q < 2^63` is checked first).",
     "Refuse `n < 2` with `NTTConfigError` in the validation prefix.",
     ["arithmetic::ntt_fft::tests::try_new_refuses_degenerate_degrees_without_panicking",
      "arithmetic::ntt_fft::tests::try_new_refuses_malformed_moduli_without_panicking"]),

    (RNS, "try_to_int_level", 0, PANICS, (RNS, '"Level cannot exceed number of primes"', "fn"),
     "`assert!` on the caller's `level` and `assert_eq!` on the caller's slice length, inside the "
     "fallible API (both observed on main). Also: for a level product in `(2^127, 2^128)` the `u128` "
     "accumulator `result + contribution` can wrap; observed on main for residues "
     "`[6219777020353, 1344, 0]`: `Some(140949571436204570588724095940104048240)` where the CRT value "
     "is `240615969178532831399820438972103679923`.",
     "Both conditions return `None`; a level product above `2^127` returns `None`. `to_int_level` "
     "keeps both assertions as the explicit-panic wrapper.",
     ["arithmetic::rns::tests::try_to_int_level_refuses_out_of_range_level_without_panicking",
      "arithmetic::rns::tests::try_to_int_level_refuses_wrong_length_slice_without_panicking",
      "arithmetic::rns::tests::try_to_int_level_refuses_level_product_above_two_pow_127",
      "arithmetic::rns::tests::to_int_level_keeps_explicit_panic_on_out_of_range_level",
      "arithmetic::rns::tests::to_int_level_keeps_explicit_panic_on_wrong_length_slice"]),
    (RNS, "try_new", 0, INVARIANT,
     (RNS, "let ctx = super::persistent_montgomery::PersistentMontgomery::new(p);", "fn"),
     "`pub(crate)`. `PersistentMontgomery::new` asserts `p > 1`, odd, `p < 2^63`. Both production callers "
     "(`to_u256_level`, `k_crt_plan`) pass a prefix of an `RNSContext`'s primes, each of which already "
     "passed the identical assertions in `MontgomeryContext::new` when that context was built. Empty "
     "and over-wide bases return `None`.", "none", []),

    (TRB, "try_exp_integer_exact", 0, PANICS + " (overflow-check builds); wrapped value in release",
     (CORDIC, "cosh_val + sinh_val", "top"),
     "For `|x|` above `33 ln 2` (just under 23) the Q30 engine's result does not fit `i64`. Observed on main: "
     "`exp(23)` returns a negative number in release and panics \"attempt to add with overflow\" in a "
     "dev build.",
     "Refuse `|x * 2^30 / scale| > 22 * 2^30` with `None` before calling the engine.",
     ["arithmetic::transcendental_backend::tests::try_exp_refuses_arguments_outside_the_engine_range",
      "arithmetic::transcendental_backend::tests::try_transcendentals_refuse_non_positive_scale"]),
    (TRB, "try_sin_integer_exact", 0, CLEAN,
     (CORDIC, "let reduced = ((angle % TWO_PI) + TWO_PI) % TWO_PI;", "top"),
     "Range reduction is modular and stays inside `i64` for every argument (probed at `i64::MIN`, "
     "`i64::MAX`); `scale <= 0` is `None`.", "none",
     ["arithmetic::transcendental_backend::tests::try_transcendentals_refuse_non_positive_scale"]),
    (TRB, "try_cos_integer_exact", 0, CLEAN,
     (CORDIC, "let reduced = ((angle % TWO_PI) + TWO_PI) % TWO_PI;", "top"),
     "Same engine entry as sine.", "none",
     ["arithmetic::transcendental_backend::tests::try_transcendentals_refuse_non_positive_scale"]),
    (TRB, "try_ln_integer_exact", 0, PANICS + " (overflow-check builds); wrapped value in release",
     (CORDIC, "let x_plus_1 = x + SCALE;", "top"),
     "For the top `2^30` arguments of the Q30 range `x + 2^30` leaves `i64`. Observed on main: a wrong "
     "value in release, \"attempt to add with overflow\" in a dev build.",
     "`checked_add` before calling the engine; `None` when it fails.",
     ["arithmetic::transcendental_backend::tests::try_ln_refuses_the_unrepresentable_top_of_the_range"]),

    (UNI, "try_delta_u128", 0, INVARIANT, (UNI, "d = d.checked_mul(self.lanes[i] as u128)?;", "fn"),
     "Indexes `lanes` by the private `delta_lanes`; the only constructor rejects every index "
     "`>= lanes.len()` with a typed error, and neither field is public.", "none", []),
    (UNI, "try_q_u128", 0, CLEAN, (UNI, "q = q.checked_mul(l as u128)?;", "fn"),
     "Checked fold.", "none", []),
    (VAL, "try_after_rescale", 0, CLEAN, (VAL, "self.modulus_tracker = self.modulus_tracker.checked_div(d)?;", "fn"),
     "`d = 0` is `Divisibility::No`, hence `Err`; the unfactored part is a private enum whose "
     "`Value(n)` always has `n > 1`.", "none", []),

    (RNG, "try_require_secure_rng", 0, CLEAN, (RNG, "if !rng.is_secure() {", "fn"),
     "Policy predicate; typed `ConfigError`.", "none", []),
    (RNG, "try_require_secure_rng", 1, CLEAN, (RNG, "// In test/debug mode, allow any RNG", "fn"),
     "Returns `Ok(())`.", "none", []),

    (SEC, "try_fill_bytes", 0, CLEAN, (SEC, "try_secure_bytes(buf)", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_random_bytes", 0, CLEAN, (SEC, "let mut buf = vec![0u8; len];", "fn"),
     "Allocation of `len` bytes, then the fallible fill. (Allocation-size exhaustion is out of scope, "
     "see Limits.)", "none", []),
    (SEC, "try_random_u64", 0, CLEAN, (SEC, "try_secure_u64()", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_random_u128", 0, CLEAN, (SEC, "try_secure_u128()", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_random_u64_bounded", 0, CLEAN, (SEC, "try_secure_u64_bounded(bound)", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_random_ternary", 0, CLEAN, (SEC, "try_secure_ternary()", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_random_cbd", 0, CLEAN, (SEC, "try_secure_cbd(eta)", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_ternary_polynomial", 0, CLEAN, (SEC, "try_secure_ternary_vector(n)", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_cbd_polynomial", 0, CLEAN, (SEC, "try_secure_cbd_vector(n, eta)", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_uniform_polynomial", 0, CLEAN, (SEC, "try_secure_uniform_vector(n, bound)", "fn"), SECURE_NOTE, "none", []),
    (SEC, "try_secure_bytes", 0, CLEAN, (SEC, "getrandom(buf)", "fn"),
     "Returns the `getrandom` error.", "none", []),
    (SEC, "try_secure_u64", 0, CLEAN, (SEC, "try_secure_bytes(&mut buf)?;", "fn"),
     "Fixed 8-byte buffer.", "none", []),
    (SEC, "try_secure_u128", 0, CLEAN, (SEC, "try_secure_bytes(&mut buf)?;", "fn"),
     "Fixed 16-byte buffer.", "none", []),
    (SEC, "try_secure_u64_bounded", 0, CLEAN, (SEC, "if bound == 0 {", "fn"),
     "`bound` of 0 or 1 returns `Ok(0)` before `u64::MAX % bound`, so no division by zero.", "none", []),
    (SEC, "try_secure_ternary", 0, CLEAN, (SEC, "let r = try_secure_u64()? % 4;", "fn"),
     "No caller argument.", "none", []),
    (SEC, "try_secure_cbd", 0, CLEAN, (SEC, "sum += a - b;", "fn"),
     "`|sum| <= eta`; an `i64` overflow needs `eta > 2^63` iterations.", "none", []),
    (SEC, "try_secure_cbd_vector", 0, CLEAN, (SEC, "out.push(try_secure_cbd(eta)?);", "fn"),
     "Propagates the entropy error.", "none", []),
    (SEC, "try_secure_uniform_vector", 0, CLEAN, (SEC, "out.push(try_secure_u64_bounded(bound)?);", "fn"),
     "Propagates the entropy error.", "none", []),
    (SEC, "try_secure_ternary_vector", 0, CLEAN, (SEC, "out.push(try_secure_ternary()?);", "fn"),
     "Propagates the entropy error.", "none", []),
    (SHA, "try_from_os_seed", 0, CLEAN, (SHA, "let seed = super::secure::try_secure_u64()?;", "fn"),
     "No caller argument.", "none", []),

    (KEYS, "try_generate_secure", 0, PANICS,
     (POLY, "let reduced: Vec<u64> = coeffs.iter().map(|&c| c % q).collect();", "top"),
     "`FHEConfig` has public fields; `q = 0` reaches `% q` in `RingPolynomial::from_coeffs`. Observed "
     "on main: \"attempt to calculate the remainder with a divisor of zero\".",
     "`ConfigError` for `n = 0` or `q < 2` before sampling (`check_keygen_config`).",
     [T + "key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs"]),
    (KEYS, "try_generate_secure", 1, PANICS, (KEYS, "let as_prod = a.mul_ct(&sk.s, ntt);", "fn"),
     "The secret key, the configuration and the engine are independent arguments; a key shorter than "
     "the engine degree slices out of bounds in the transform (observed on main), and `q = 0` divides "
     "by zero.",
     "Typed errors before sampling when the configuration, engine and key disagree "
     "(`check_keygen_engine`, `check_keygen_secret`).",
     [T + "key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs"]),
    (KEYS, "try_generate_secure", 2, PANICS, (KEYS, "let s_squared = sk.s.mul_ct(&sk.s, ntt);", "fn"),
     "Same operands and the same transform as the public-key generator.",
     "Same two checks before sampling.",
     [T + "key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs"]),
    (KEYS, "try_generate_secure", 3, PANICS, (KEYS, "let secret_key = SecretKey::try_generate_secure(config)?;", "fn"),
     "Composition of the three generators above. Observed on main: `q = 0` divides by zero, and a "
     "configuration of half the engine's degree slices out of bounds.",
     "`check_keygen_engine` first, so a mismatch is refused before any key material is sampled.",
     [T + "key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs"]),

    (AUTO, "try_add_auto", 0, PANICS, (AUTO, "let result = self.work_ctx.add_dual(&op1.ct, &op2.ct);", "fn"),
     "`TrackedCiphertext::ct` is a public, deserializable field. `add_dual` is infallible: with "
     "operands at different levels it modulus-switches through `mod_switch_down_dual`, which indexes "
     "`self.config.primes[len - 1]` and `limb[i]` for `i < n` and calls `to_u256_level` "
     "(an `expect` above 256 bits); with a failed switch it adds misaligned operands. Observed on main: "
     "an operand with one lane more than the context panics \"index out of bounds\"; a one-lane, "
     "stale-level, short-limb or anchor-short operand is added without error.",
     "Both operands are admitted with `check_dual_ciphertext_shape`, and a level difference requires "
     "the higher level's product to fit U256, before any refresh or ledger change.",
     ["ops::auto_bootstrap::tests::try_add_auto_refuses_malformed_operands_without_side_effects"]),

    (ENC, "try_encode", 0, PANICS, (ENC, "coeffs[0] = encode_bfv_coefficient(m, self.q, self.t);", "fn"),
     "Every encoder field is public. `n = 0` indexes an empty vector; `q = 0` reaches `% q`. Observed "
     "on main: \"index out of bounds\" and \"remainder with a divisor of zero\".",
     "`ConfigError` for `n = 0` or `q < 2` (`check_parameters`).",
     [T + "encoder_try_encode_refuses_zero_modulus_and_zero_degree"]),
    (ENC, "try_encode_vector", 0, PANICS, (ENC, "coeffs[i] = encode_bfv_coefficient(m, self.q, self.t);", "fn"),
     "`q = 0` reaches `% q` (observed on main).", "Same check.",
     [T + "encoder_try_encode_refuses_zero_modulus_and_zero_degree"]),
    (ENC, "try_encrypt", 0, PANICS, (ENC, "self.try_encrypt_poly(&plaintext, harvester)", "fn"),
     "Delegates to `try_encrypt_poly`.", "Fixed in `try_encrypt_poly`.",
     [T + "encryptor_try_entry_points_refuse_a_short_public_key"]),
    (ENC, "try_encrypt_seeded", 0, PANICS, (ENC, "self.try_encrypt(m, &mut harvester)", "fn"),
     "Delegates to `try_encrypt`.", "Fixed in `try_encrypt_poly`.",
     [T + "encryptor_try_entry_points_refuse_a_short_public_key"]),
    (ENC, "try_encrypt_poly", 0, PANICS, (ENC, "let pk0_u = self.pk.pk0.mul(&u, self.ntt);", "fn"),
     "`pk`, `encoder` and `ntt` are independent public references and the plaintext is an argument. "
     "A public-key polynomial shorter than the engine degree slices out of bounds in the transform "
     "(observed on main through `try_encrypt`); a short plaintext or an engine of another degree "
     "yields a malformed ciphertext without error (observed).",
     "`check_shape`: degree and modulus agreement of encoder, engine, both key polynomials and the "
     "plaintext, before sampling.",
     [T + "encryptor_try_entry_points_refuse_a_short_public_key",
      T + "encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder"]),
    (ENC, "try_encrypt_with_rng", 0, PANICS, (ENC, "self.try_encrypt_poly_with_rng(&plaintext, rng)", "fn"),
     "Delegates to `try_encrypt_poly_with_rng`.", "Fixed in `try_encrypt_poly_with_rng`.",
     [T + "encryptor_try_entry_points_refuse_a_short_public_key"]),
    (ENC, "try_encrypt_secure", 0, PANICS, (ENC, "self.try_encrypt_poly_secure(&plaintext)", "fn"),
     "Delegates to `try_encrypt_poly_secure`.", "Fixed in `try_encrypt_poly_secure`.",
     [T + "encryptor_try_entry_points_refuse_a_short_public_key",
      T + "encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder"]),
    (ENC, "try_encrypt_poly_with_rng", 0, PANICS, (ENC, "let pk0_u = self.pk.pk0.mul(&u, self.ntt);", "fn"),
     "Same operands and transform as `try_encrypt_poly`.", "`check_shape` before sampling.",
     [T + "encryptor_try_entry_points_refuse_a_short_public_key",
      T + "encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder"]),
    (ENC, "try_encrypt_poly_secure", 0, PANICS, (ENC, "let pk0_u = self.pk.pk0.mul(&u, self.ntt);", "fn"),
     "Same operands and transform as `try_encrypt_poly`.", "`check_shape` before sampling.",
     [T + "encryptor_try_entry_points_refuse_a_short_public_key",
      T + "encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder"]),

    (EXM, "try_mul_no_relin_exact", 0, CLEAN,
     (EXM, "self.try_mul_no_relin_exact_observed(a, b).map(|(t, _)| t)", "fn"),
     "Delegates to the observed variant.", "none", []),
    (EXM, "try_mul_no_relin_centered_tensor_for_diagnostic", 0, TESTONLY,
     (EXM, "pub(crate) fn try_mul_no_relin_centered_tensor_for_diagnostic(", "top"),
     "The item is `#[cfg(test)]` (the attribute is on the line above); it also begins with "
     "`check_ciphertext` on both operands.", "none", []),
    (EXM, "try_mul_no_relin_exact_observed", 0, CLEAN, (EXM, "self.check_ciphertext(a)?;", "fn"),
     "`check_ciphertext` refuses lane count, ring degree, limb length and non-canonical residues with "
     "typed errors before any transform; the kernels return typed errors.", "none", []),
    (EXM, "try_mul_exact", 0, CLEAN, (EXM, "self.check_gadget_key(key)?;", "fn"),
     "Key shape, then ciphertext and tensor checks, all typed.", "none", []),
    (EXM, "try_mul_exact_prepared", 0, CLEAN, (EXM, "self.check_prepared_gadget_key(key)?;", "fn"),
     "Prepared-key plan binding, then the same checks.", "none", []),
    (EXM, "try_decrypt_exact", 0, PANICS,
     (EXM, "let inner_mont = ct.c0.add(&ctx.rns_poly_mul(&ct.c1, &sk.s), &ctx.rns);", "fn"),
     "The ciphertext is checked but the secret key is not: a key limb shorter than `N` slices out of "
     "bounds in the lane transform (observed on main).",
     "`check_secret_key_shape` (lane count, ring degree, limb lengths; no residue is read) returns "
     "`CiphertextShape` naming the key field. Shape only: not the constant-time hardening or noise "
     "gate the WR-1 owner note on this function rules out.",
     ["ops::rns_fhe::exact_mul::tests::try_decrypt_exact_refuses_malformed_secret_key_shapes"]),
    (EXM, "try_exact_evaluator", 0, CLEAN, (EXM, "ExactMulEvaluator::new(self)", "fn"),
     "Plan construction returns typed `ExactMulError`s; no `assert!`/`expect` in it.", "none", []),

    (GSO, "try_mul_symmetric", 0, CLEAN, (GSO, "if !self.owns(ct1) || !self.owns(ct2) {", "fn"),
     "Foreign and unbounded ciphertexts are refused first (the ciphertext fields are private); the "
     "multiply is `try_mul_dual_symmetric`, which validates. `% self.basins.len()` and "
     "`/ coefficient_bound` are internal invariants of the constructor (`t >= 1` basins, "
     "`isqrt(Q) >= 1`).", "none", []),

    (HOM, "try_relinearize", 0, PANICS,
     (HOM, "let digit: Vec<u64> = current.iter().map(|&c| c % base).collect();", "top"),
     "The evaluation key is a public, deserializable struct. `decomp_base = 0` divides by zero; "
     "`levels > rlk.len()` indexes `eval_key.rlk[i]` out of bounds; a short operand slices out of "
     "bounds in the transform (all three observed on main).",
     "`check_relinearize_inputs`: key present, `decomp_base` a power of two of at least 2, "
     "`rlk.len() == levels != 0`, every key polynomial and all three operands in this evaluator's ring.",
     [T + "evaluator_try_relinearize_refuses_malformed_keys_and_operands"]),
    (HOM, "try_add", 0, PANICS + " (debug-assertion builds); truncated result in release",
     (POLY, '"RingPolynomial::add: degree mismatch ({} vs {})",', "top"),
     "A length mismatch trips `debug_assert_eq!` in `RingPolynomial::add`; in release the limbs are "
     "zipped and the result is silently truncated (observed on main: a ciphertext with `c0` of half "
     "length). The old `Result<_, NoiseExhausted>` could not report it.",
     "`check_ciphertext` on both operands before the ledger is debited; returns `Nine65Result`.",
     [T + "tracked_operations_refuse_malformed_operands_without_charging",
      T + "tracked_budget_exhaustion_is_noise_budget_exhausted"]),
    (HOM, "try_sub", 0, PANICS + " (debug-assertion builds); truncated result in release",
     (POLY, '"RingPolynomial::sub: degree mismatch ({} vs {})",', "top"),
     "Same as `try_add`.", "Same as `try_add`.",
     [T + "tracked_operations_refuse_malformed_operands_without_charging"]),
    (HOM, "try_negate", 0, CLEAN, (FFT, "pub fn neg(&self, values: &[u64]) -> Vec<u64> {", "top"),
     "Negation maps each coefficient; it makes no length assumption and cannot panic. A wrong-ring "
     "operand passed through unreported.",
     "Hardened with the same `check_ciphertext` for a uniform contract; returns `Nine65Result`.",
     [T + "tracked_operations_refuse_malformed_operands_without_charging"]),
    (HOM, "try_add_plain", 0, PANICS, (HOM, '.unwrap_or_else(|e| panic!("add_plain: {}", e));', "top"),
     "Called the infallible `BFVEvaluator::add_plain`, which panics for `m >= t` (observed on main: "
     "\"add_plain: message out of bounds\").",
     "Encodes with `try_encode` and returns `MessageOutOfBounds`; nothing is debited on refusal. "
     "`add_plain` keeps the explicit panic.",
     [T + "tracked_try_add_plain_refuses_out_of_range_message_without_charging",
      T + "tracked_operations_refuse_malformed_operands_without_charging"]),
    (HOM, "try_mul_plain", 0, CLEAN,
     (FFT, "pub fn scalar_mul(&self, values: &[u64], scalar: u64) -> Vec<u64> {", "top"),
     "Scalar multiply maps each coefficient; no length assumption, any scalar is valid.",
     "Hardened with `check_ciphertext`; returns `Nine65Result`.",
     [T + "tracked_operations_refuse_malformed_operands_without_charging"]),
    (HOM, "try_mul_no_relin", 0, PANICS,
     (FFT, "let (low, high) = values[start..start + 2 * t].split_at_mut(t);", "top"),
     "Called the infallible tensor product; a polynomial shorter than the engine degree slices out "
     "of bounds in the transform (observed on main).",
     "`check_ciphertext` on both operands before the ledger is debited.",
     [T + "tracked_operations_refuse_malformed_operands_without_charging"]),
    (HOM, "try_relinearize", 1, PANICS,
     (HOM, '.expect("DESIGN ERROR: Evaluation key required for relinearization', "top"),
     "Called the infallible `BFVEvaluator::relinearize`, which `expect`s an evaluation key (observed "
     "on main), then the unvalidated relinearization above.",
     "`check_relinearize_inputs` before the ledger is debited; `KeyRegimeMismatch` without a key.",
     [T + "tracked_operations_refuse_malformed_operands_without_charging"]),
    (HOM, "try_mul", 0, CLEAN, (HOM, "self.evaluator.mul(ct1, ct2)", "fn"),
     "Retired: always returns `Err` without touching its operands.", "none", []),

    (PAR, "try_encrypt_batch_par_secure", 0, PANICS, (PAR, "encryptor.try_encrypt_secure(m)", "fn"),
     "Rayon variant (feature `parallel`, off by default). Delegates to `try_encrypt_secure`.",
     "Fixed in `try_encrypt_poly_secure`. Not compiled in the default feature set, so not exercised "
     "by the test run below; it shares the delegate with the sequential variant.",
     []),
    (PAR, "try_encrypt_batch_par_secure", 1, PANICS, (PAR, ".map(|&m| encryptor.try_encrypt_secure(m))", "fn"),
     "Sequential fallback (compiled by default). Delegates to `try_encrypt_secure` (observed on main).",
     "Fixed in `try_encrypt_poly_secure`.",
     [T + "encryptor_try_entry_points_refuse_a_short_public_key"]),

    (FHE, "try_new", 0, PANICS,
     (FHE, "let dual_rns = DualRNSContext::for_fhe(&config.primes, config.n);", "fn"),
     "#115 made the security screen fallible, but the shape of the configuration still reached the "
     "infallible constructors: `(ap - 1) % two_n` with `n = 0` divides by zero; `RNSContext::new` "
     "asserts a power-of-two `n` and distinct primes; `MontgomeryContext::new` asserts odd, `> 1`, "
     "`< 2^63`; `NTTEngine::new` expects an NTT prime; `DualRNSContext::new` asserts main and anchor "
     "primes disjoint (a caller choosing the NTT prime 2013265921 hits it). All observed on main, "
     "where `n = 1` on the other hand constructs in release.",
     "`DualRNSContext::validate_fhe_basis` first: every one of those conditions is a `ConfigError` "
     "(so is `n = 1`, which the FFT engine now refuses). The infallible constructors keep their "
     "assertions as invariants this check establishes.",
     [T + "rns_fhe_try_new_refuses_malformed_ring_degree_and_main_basis"]),
    (FHE, "try_decrypt_auto", 0, PANICS,
     (FHE, "let (decoded, margin) = self.decrypt_auto_with_diagnostics(ct, keys)?;", "fn"),
     "Delegates to the infallible `decrypt` / `decrypt_dual` on an unvalidated ciphertext and key: "
     "`assert!` on the level in `is_upper_half_main`, `assert_eq!` in `RNSContext::to_int`, "
     "out-of-bounds limbs in the transform. Observed on main: a one-lane dual ciphertext and a "
     "single-route ciphertext with a dropped lane both panic.",
     "Shape-only admission of the ciphertext and key for the matching regime "
     "(`check_dual_decrypt_shape`, `check_single_decrypt_shape`, which also bounds the `u128` decode "
     "range).",
     [T + "rns_fhe_try_decrypt_dual_refuses_malformed_ciphertexts_and_keys",
      T + "rns_fhe_try_decrypt_auto_refuses_malformed_single_route_operands"]),
    (FHE, "try_decrypt_dual", 0, PANICS,
     (FHE, "let (decoded, margin) = self.decrypt_dual_with_diagnostics(ct, sk);", "fn"),
     "Same infallible decrypt, no validation; the old `Result<u64, NoiseExhausted>` could not report "
     "an input error. Observed on main: a one-lane ciphertext panics \"decrypt centering requires a "
     "supported level of at least two lanes\"; an extra lane slices past the configured primes.",
     "`check_dual_decrypt_shape` first; returns `Nine65Result<u64>` with `NoiseBudgetExhausted` for a "
     "negative margin. `decrypt_dual_with_diagnostics` keeps the explicit panic.",
     [T + "rns_fhe_try_decrypt_dual_refuses_malformed_ciphertexts_and_keys"]),
    (FHE, "try_decrypt_dual_scalar", 0, CLEAN, (FHE, "self.validate_dual_ciphertext(ct)?;", "fn"),
     "Complete prefix: ciphertext shape and canonical residues, context metadata, level of at least "
     "two, `Q_level * t` within U256, key shape and canonical residues. The `assert!`s of "
     "`is_upper_half_main` are unreachable after it.", "none", []),
    (FHE, "try_mul_dual_symmetric", 0, CLEAN, (FHE, 'message: "invalid symmetric secret key".into(),', "fn"),
     "Key shape and canonical residues are checked here, ciphertext shape and residues in "
     "`try_mul_dual_symmetric_with_s2`; the evaluator returns typed errors.", "none", []),

    (MAN, "try_to_u128", 0, CLEAN, (MAN, "if self.limbs.len() > 2 {", "fn"),
     "Length check, then `get(..).unwrap_or(0)`.", "none", []),
    (MAN, "try_to_u256", 0, CLEAN, (MAN, "if self.limbs.len() > 4 {", "fn"),
     "Length check, then `get(..).unwrap_or(0)`.", "none", []),
    (PMOD, "try_rns_product", 0, CLEAN,
     (PMOD, ".try_fold(1u128, |acc, &prime| acc.checked_mul(prime as u128))", "fn"),
     "Checked fold.", "none", []),
    (PMOD, "try_rns_product_u256", 0, CLEAN,
     (PMOD, "crate::arithmetic::rns::U256::checked_product_u64s(&self.primes)", "fn"),
     "Checked 256-bit product.", "none", []),
]


def git_show(path):
    return subprocess.run(["git", "-C", REPO, "show", "{}:{}".format(AUDITED_COMMIT, path)],
                          check=True, capture_output=True, text=True).stdout


def enumerate_functions(text):
    found = []
    for number, line in enumerate(text.split("\n"), start=1):
        match = ENUM_RE.search(line)
        if match:
            found.append((number, match.group(2), "pub(crate)" if match.group(1) else "pub"))
    return found


def main():
    audited = {}
    current = {}

    def audited_text(path):
        if path not in audited:
            audited[path] = git_show(path)
        return audited[path]

    def current_text(path):
        if path not in current:
            with open(os.path.join(REPO, path), "r", encoding="utf-8") as handle:
                current[path] = handle.read()
        return current[path]

    listing = subprocess.run(
        ["git", "-C", REPO, "grep", "-n", "-E", r"pub(\(crate\))? fn try_", AUDITED_COMMIT, "--",
         "crates/nine65/src", "crates/fhe-service/src"],
        check=True, capture_output=True, text=True).stdout.strip().split("\n")
    enumerated = []
    for entry in listing:
        _, path, number, rest = entry.split(":", 3)
        name = ENUM_RE.search(rest).group(2)
        enumerated.append((path, int(number), name))

    records = []
    used = set()
    for path, name, occurrence, verdict, evidence, why, action, tests in ROWS:
        before = [f for f in enumerate_functions(audited_text(path)) if f[1] == name]
        after = [f for f in enumerate_functions(current_text(path)) if f[1] == name]
        if occurrence >= len(before) or occurrence >= len(after):
            sys.exit("row {} {}#{} does not resolve".format(path, name, occurrence))
        line_before, _, visibility = before[occurrence]
        line_after = after[occurrence][0]
        key = (path, line_before, name)
        if key not in enumerated or key in used:
            sys.exit("row {} is not a distinct enumerated function".format(key))
        used.add(key)

        ev_path, marker, start = evidence
        lines = audited_text(ev_path).split("\n")
        first = line_before if (start == "fn" and ev_path == path) else 1
        ev_line = None
        for number in range(first, len(lines) + 1):
            if marker in lines[number - 1]:
                ev_line = number
                break
        if ev_line is None:
            sys.exit("evidence marker not found for {} {}: {!r}".format(path, name, marker))
        records.append({
            "function": name,
            "visibility": visibility,
            "file": path,
            "line_at_audited_commit": line_before,
            "line_in_this_tree": line_after,
            "verdict": verdict,
            "evidence": {
                "file": ev_path,
                "line_at_audited_commit": ev_line,
                "source_line": lines[ev_line - 1].strip(),
            },
            "why": why,
            "action": action,
            "tests": tests,
        })

    missing = [entry for entry in enumerated if entry not in used]
    if missing or len(records) != len(enumerated):
        sys.exit("rows do not cover the enumeration: missing {}".format(missing))

    def tally(prefix):
        return sum(1 for record in records if record["verdict"].startswith(prefix))

    counts = {
        "enumerated": len(enumerated),
        "clean": tally(CLEAN),
        "panics_on_invalid_input": tally(PANICS),
        "panics_only_on_internal_invariant": tally(INVARIANT),
        "test_only": tally("test-only"),
        "changed": sum(1 for record in records if record["action"] != "none"),
    }
    if counts["clean"] + counts["panics_on_invalid_input"] + \
            counts["panics_only_on_internal_invariant"] + counts["test_only"] != counts["enumerated"]:
        sys.exit("verdict tally does not add up: {}".format(counts))

    logs = {}
    logs_dir = os.path.join(HERE, "logs")
    if os.path.isdir(logs_dir):
        for name in sorted(os.listdir(logs_dir)):
            with open(os.path.join(logs_dir, name), "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
            logs[name] = {
                "bytes": len(text.encode("utf-8")),
                "result_lines": [line for line in text.split("\n")
                                 if line.startswith("test result:") or line.startswith("EXIT=")
                                 or line.startswith("START ") or line.startswith("END ")
                                 or line.startswith("check_try_api_prefix") or line.startswith("VIOLATION")
                                 or "RATCHET" in line or line.startswith("No-floats")],
            }

    manifest = {
        "issue": 85,
        "item": 4,
        "audited_commit": AUDITED_COMMIT,
        "enumeration_command": "git grep -n -E 'pub(\\(crate\\))? fn try_' -- crates/nine65/src crates/fhe-service/src",
        "counts": counts,
        "functions": records,
        "logs": logs,
    }
    with open(os.path.join(HERE, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=1, sort_keys=False)
        handle.write("\n")

    def cell(text):
        return text.replace("|", "\\|").replace("\n", " ")

    out = ["| # | function | file:line (dc76788 / this tree) | verdict | evidence (dc76788) | why | action | test |",
           "|---|---|---|---|---|---|---|---|"]
    for index, record in enumerate(records, start=1):
        tests = "<br>".join("`{}`".format(test) for test in record["tests"]) or "-"
        out.append("| {} | `{}` | `{}:{}` / `:{}` | {} | `{}:{}`: `{}` | {} | {} | {} |".format(
            index, record["function"], record["file"].replace("crates/nine65/src/", ""),
            record["line_at_audited_commit"], record["line_in_this_tree"], cell(record["verdict"]),
            record["evidence"]["file"].replace("crates/nine65/src/", "").replace("crates/", ""),
            record["evidence"]["line_at_audited_commit"], cell(record["evidence"]["source_line"]),
            cell(record["why"]), cell(record["action"]), tests))
    with open(os.path.join(HERE, "rows.md"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(out) + "\n")

    def read_log(name):
        with open(os.path.join(logs_dir, name), "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().rstrip("\n").split("\n")

    def keep(name, prefixes):
        return [line for line in read_log(name) if line.startswith(prefixes)]

    probe_lines = [line for line in read_log("probe_main_dc76788.log")
                   if line.startswith(("#", "PROBE", "test result", "EXIT="))]
    gate_lines = (read_log("gate_on_dc76788.log") + [""] + read_log("gate_on_this_tree.log")
                  + [""] + read_log("gate_self_test.log"))
    verify = []
    verify.append("$ cargo test --release -p nine65 --lib --no-fail-fast")
    verify += keep("nine65_lib_release.log", ("START ", "test result:", "EXIT=", "END "))
    verify.append("")
    verify.append("$ cargo test --release -p fhe-service --no-fail-fast")
    verify += keep("fhe_service_release.log", ("START ", "     Running", "test result:", "EXIT=", "END "))
    verify.append("")
    verify += read_log("cargo_check_workspace.log")
    verify.append("")
    verify += read_log("cargo_fmt_check.log")
    verify.append("")
    verify += read_log("check_no_floats.log")
    verify.append("")
    for name in ("check_no_panics_ratchet_dc76788.log", "check_no_panics_ratchet.log"):
        lines = read_log(name)
        verify.append(lines[0])
        verify += [line for line in lines[1:] if "[FAIL]" in line or "[PASS]" in line
                   or "RATCHET REGRESSION" in line or line.startswith("EXIT=")]
        verify.append("")
    scratch = re.compile(r"/tmp/claude-[^ )]*/scratchpad")
    verify = [scratch.sub("<scratchpad>", line) for line in verify]

    with open(os.path.join(HERE, "TRY_API_AUDIT.template.md"), "r", encoding="utf-8") as handle:
        template = handle.read()
    with open(os.path.join(HERE, "rows.md"), "r", encoding="utf-8") as handle:
        rows_md = handle.read().rstrip("\n")
    replacements = {
        "{{N_ENUM}}": str(counts["enumerated"]),
        "{{N_CLEAN}}": str(counts["clean"]),
        "{{N_PANICS}}": str(counts["panics_on_invalid_input"]),
        "{{N_INV}}": str(counts["panics_only_on_internal_invariant"]),
        "{{N_TEST}}": str(counts["test_only"]),
        "{{N_CHANGED}}": str(counts["changed"]),
        "{{ROWS}}": rows_md,
        "{{PROBE_LINES}}": "\n".join(probe_lines),
        "{{GATE_LINES}}": "\n".join(gate_lines),
        "{{VERIFY_LINES}}": "\n".join(verify).rstrip("\n"),
    }
    document = template
    for key, value in replacements.items():
        if key not in document:
            sys.exit("template placeholder missing: " + key)
        document = document.replace(key, value)
    if "{{" in document:
        sys.exit("unresolved placeholder in the assembled document")
    target = os.path.join(REPO, "docs", "execution", "2026-12-08", "TRY_API_AUDIT.md")
    with open(target, "w", encoding="utf-8") as handle:
        handle.write(document)

    print("build_audit: {} functions; counts {}".format(len(records), counts))


if __name__ == "__main__":
    main()
