//! Issue #85 item 4: fallible `try_*` APIs must refuse invalid caller input
//! with a typed error. Every test here feeds an input that used to reach an
//! `assert!`, an `expect`, a division by zero or an out-of-bounds index
//! through a `Result`-returning entry point, and asserts `Err` (the test
//! harness fails on any panic). The audit table is
//! `docs/execution/2026-12-08/TRY_API_AUDIT.md`.

use crate::arithmetic::NTTEngine;
use crate::entropy::ShadowHarvester;
use crate::errors::Nine65Error;
use crate::keys::{EvaluationKey, KeySet, PublicKey, SecretKey};
use crate::ops::encrypt::{BFVEncoder, BFVEncryptor, Ciphertext};
use crate::ops::homomorphic::{BFVEvaluator, TrackedEvaluator};
use crate::ops::parallel::ParallelEncryptor;
use crate::ops::rns_fhe::{AutoCiphertext, AutoKeys, RNSFHEContext};
use crate::params::FHEConfig;
use crate::ring::RingPolynomial;

const Q: u64 = 998_244_353;
const N: usize = 1024;

fn single_config() -> FHEConfig {
    FHEConfig {
        name: "try_api_boundary",
        n: N,
        q: Q,
        t: 2053,
        eta: 2,
        primes: vec![Q],
        security_bits: 36,
    }
}

struct Fixture {
    config: FHEConfig,
    ntt: NTTEngine,
    keys: KeySet,
    encoder: BFVEncoder,
    rng: ShadowHarvester,
}

fn fixture() -> Fixture {
    let config = single_config();
    let ntt = NTTEngine::new(config.q, config.n);
    let mut rng = ShadowHarvester::with_seed(0x8504_0001);
    let keys = KeySet::generate(&config, &ntt, &mut rng);
    let encoder = BFVEncoder::new(&config);
    Fixture {
        config,
        ntt,
        keys,
        encoder,
        rng,
    }
}

fn truncated(poly: &RingPolynomial) -> RingPolynomial {
    let mut coeffs = poly.coeffs.clone();
    coeffs.truncate(coeffs.len() / 2);
    RingPolynomial::from_coeffs_unchecked(coeffs, poly.q)
}

fn short_ciphertext(ct: &Ciphertext) -> Ciphertext {
    Ciphertext {
        c0: truncated(&ct.c0),
        c1: ct.c1.clone(),
    }
}

// ---------------------------------------------------------------------------
// BFVEncoder
// ---------------------------------------------------------------------------

/// `q = 0` reached `% q` (division by zero) and `n = 0` reached `coeffs[0]`.
#[test]
fn encoder_try_encode_refuses_zero_modulus_and_zero_degree() {
    let zero_q = BFVEncoder {
        q: 0,
        t: 5,
        delta: 0,
        n: 4,
    };
    let unit_q = BFVEncoder { q: 1, ..zero_q };
    let zero_n = BFVEncoder {
        q: 17,
        t: 5,
        delta: 3,
        n: 0,
    };
    for encoder in [&zero_q, &unit_q, &zero_n] {
        assert!(matches!(
            encoder.try_encode(1),
            Err(Nine65Error::ConfigError { .. })
        ));
        assert!(matches!(
            encoder.try_encode_vector(&[]),
            Err(Nine65Error::ConfigError { .. })
        ));
        assert!(matches!(
            encoder.try_encode_vector(&[1]),
            Err(Nine65Error::ConfigError { .. })
        ));
    }
    // A plaintext modulus of zero admits no message at all.
    let zero_t = BFVEncoder {
        q: 17,
        t: 0,
        delta: 0,
        n: 4,
    };
    assert!(matches!(
        zero_t.try_encode(0),
        Err(Nine65Error::MessageOutOfBounds { .. })
    ));
    // The well-formed encoder is unaffected.
    let good = BFVEncoder::new(&single_config());
    assert_eq!(good.try_encode(7).expect("encode").coeffs.len(), N);
}

// ---------------------------------------------------------------------------
// BFVEncryptor / ParallelEncryptor
// ---------------------------------------------------------------------------

/// A public key shorter than the engine degree indexed out of bounds inside
/// the transform, through every fallible encryption entry point.
#[test]
fn encryptor_try_entry_points_refuse_a_short_public_key() {
    let mut f = fixture();
    let short_pk = PublicKey {
        pk0: truncated(&f.keys.public_key.pk0),
        pk1: f.keys.public_key.pk1.clone(),
    };
    let encryptor = BFVEncryptor::new(&short_pk, &f.encoder, &f.ntt, f.config.eta);
    let plaintext = f.encoder.try_encode(3).expect("plaintext");
    let expected = |result: crate::errors::Nine65Result<Ciphertext>| {
        assert!(matches!(
            result,
            Err(Nine65Error::InvalidPolynomialDegree {
                got: 512,
                expected: 1024
            })
        ));
    };
    expected(encryptor.try_encrypt(3, &mut f.rng));
    expected(encryptor.try_encrypt_seeded(3, 9));
    expected(encryptor.try_encrypt_with_rng(3, &mut f.rng));
    expected(encryptor.try_encrypt_secure(3));
    expected(encryptor.try_encrypt_poly(&plaintext, &mut f.rng));
    expected(encryptor.try_encrypt_poly_with_rng(&plaintext, &mut f.rng));
    expected(encryptor.try_encrypt_poly_secure(&plaintext));

    let parallel = ParallelEncryptor::new(&short_pk, &f.encoder, &f.ntt, f.config.eta);
    assert!(matches!(
        parallel.try_encrypt_batch_par_secure(&[1, 2, 3]),
        Err(Nine65Error::InvalidPolynomialDegree { .. })
    ));
}

/// A plaintext of the wrong length or modulus, an engine of another degree
/// and an encoder over another modulus are all refused before sampling.
#[test]
fn encryptor_try_encrypt_poly_refuses_mismatched_plaintext_engine_and_encoder() {
    let mut f = fixture();
    let encryptor = BFVEncryptor::new(&f.keys.public_key, &f.encoder, &f.ntt, f.config.eta);
    let good = f.encoder.try_encode(3).expect("plaintext");

    let short = truncated(&good);
    let mut long_coeffs = good.coeffs.clone();
    long_coeffs.extend_from_slice(&[0; 8]);
    let long = RingPolynomial::from_coeffs_unchecked(long_coeffs, Q);
    for plaintext in [&short, &long] {
        assert!(matches!(
            encryptor.try_encrypt_poly(plaintext, &mut f.rng),
            Err(Nine65Error::InvalidPolynomialDegree { .. })
        ));
        assert!(matches!(
            encryptor.try_encrypt_poly_with_rng(plaintext, &mut f.rng),
            Err(Nine65Error::InvalidPolynomialDegree { .. })
        ));
        assert!(matches!(
            encryptor.try_encrypt_poly_secure(plaintext),
            Err(Nine65Error::InvalidPolynomialDegree { .. })
        ));
    }
    let other_modulus = RingPolynomial::from_coeffs_unchecked(good.coeffs.clone(), 985_661_441);
    assert!(matches!(
        encryptor.try_encrypt_poly_secure(&other_modulus),
        Err(Nine65Error::ConfigError { .. })
    ));

    let half_engine = NTTEngine::new(Q, N / 2);
    let wrong_engine = BFVEncryptor::new(&f.keys.public_key, &f.encoder, &half_engine, 2);
    assert!(matches!(
        wrong_engine.try_encrypt_secure(3),
        Err(Nine65Error::InvalidPolynomialDegree { .. })
    ));

    let other_encoder = BFVEncoder {
        q: 985_661_441,
        ..BFVEncoder::new(&f.config)
    };
    let wrong_encoder = BFVEncryptor::new(&f.keys.public_key, &other_encoder, &f.ntt, 2);
    assert!(matches!(
        wrong_encoder.try_encrypt_secure(3),
        Err(Nine65Error::ConfigError { .. })
    ));

    // The matching pieces still encrypt.
    assert!(encryptor.try_encrypt_secure(3).is_ok());
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

/// `q = 0` reached `% q` in `RingPolynomial::from_coeffs`; a configuration
/// whose degree differs from the engine's reached an out-of-bounds slice.
#[test]
fn key_generation_try_entry_points_refuse_degenerate_and_mismatched_inputs() {
    let f = fixture();

    let zero_q = FHEConfig {
        q: 0,
        ..single_config()
    };
    let zero_n = FHEConfig {
        n: 0,
        ..single_config()
    };
    for config in [&zero_q, &zero_n] {
        assert!(matches!(
            SecretKey::try_generate_secure(config),
            Err(Nine65Error::ConfigError { .. })
        ));
        assert!(KeySet::try_generate_secure(config, &f.ntt).is_err());
        assert!(PublicKey::try_generate_secure(&f.keys.secret_key, config, &f.ntt).is_err());
        assert!(EvaluationKey::try_generate_secure(&f.keys.secret_key, config, &f.ntt).is_err());
    }

    let other_degree = FHEConfig {
        n: N * 2,
        ..single_config()
    };
    assert!(matches!(
        KeySet::try_generate_secure(&other_degree, &f.ntt),
        Err(Nine65Error::InvalidPolynomialDegree {
            got: 2048,
            expected: 1024
        })
    ));
    let other_modulus = FHEConfig {
        q: 985_661_441,
        ..single_config()
    };
    assert!(matches!(
        KeySet::try_generate_secure(&other_modulus, &f.ntt),
        Err(Nine65Error::ConfigError { .. })
    ));

    let short_secret = SecretKey {
        s: truncated(&f.keys.secret_key.s),
    };
    assert!(matches!(
        PublicKey::try_generate_secure(&short_secret, &f.config, &f.ntt),
        Err(Nine65Error::InvalidPolynomialDegree {
            got: 512,
            expected: 1024
        })
    ));
    assert!(matches!(
        EvaluationKey::try_generate_secure(&short_secret, &f.config, &f.ntt),
        Err(Nine65Error::InvalidPolynomialDegree { .. })
    ));

    // The matching pieces still generate.
    assert!(KeySet::try_generate_secure(&f.config, &f.ntt).is_ok());
}

// ---------------------------------------------------------------------------
// BFVEvaluator / TrackedEvaluator
// ---------------------------------------------------------------------------

/// A zero `decomp_base` divided by zero in the digit decomposition and
/// `levels > rlk.len()` indexed out of bounds.
#[test]
fn evaluator_try_relinearize_refuses_malformed_keys_and_operands() {
    let mut f = fixture();
    let encryptor = BFVEncryptor::new(&f.keys.public_key, &f.encoder, &f.ntt, f.config.eta);
    let ct = encryptor.encrypt(3, &mut f.rng);
    let (c0, c1, c2) = (ct.c0.clone(), ct.c1.clone(), ct.c1.clone());

    let no_key = BFVEvaluator::new(&f.ntt, &f.encoder, None);
    assert!(matches!(
        no_key.try_relinearize(&c0, &c1, &c2),
        Err(Nine65Error::KeyRegimeMismatch { .. })
    ));

    let mut zero_base = f.keys.eval_key.clone();
    zero_base.decomp_base = 0;
    let mut odd_base = f.keys.eval_key.clone();
    odd_base.decomp_base = 3;
    let mut extra_levels = f.keys.eval_key.clone();
    extra_levels.levels += 1;
    let mut huge_levels = f.keys.eval_key.clone();
    huge_levels.levels = usize::MAX;
    let mut no_levels = f.keys.eval_key.clone();
    no_levels.levels = 0;
    no_levels.rlk.clear();
    for key in [
        &zero_base,
        &odd_base,
        &extra_levels,
        &huge_levels,
        &no_levels,
    ] {
        let evaluator = BFVEvaluator::new(&f.ntt, &f.encoder, Some(key));
        assert!(matches!(
            evaluator.try_relinearize(&c0, &c1, &c2),
            Err(Nine65Error::InvalidParameter { .. })
        ));
    }

    let mut short_component = f.keys.eval_key.clone();
    short_component.rlk[0].1 = truncated(&short_component.rlk[0].1);
    let evaluator = BFVEvaluator::new(&f.ntt, &f.encoder, Some(&short_component));
    assert!(matches!(
        evaluator.try_relinearize(&c0, &c1, &c2),
        Err(Nine65Error::InvalidPolynomialDegree { .. })
    ));

    let evaluator = BFVEvaluator::new(&f.ntt, &f.encoder, Some(&f.keys.eval_key));
    assert!(matches!(
        evaluator.try_relinearize(&c0, &c1, &truncated(&c2)),
        Err(Nine65Error::InvalidPolynomialDegree { .. })
    ));
    assert!(evaluator.try_relinearize(&c0, &c1, &c2).is_ok());
}

/// `TrackedEvaluator::try_add_plain(m >= t)` panicked through the infallible
/// `add_plain`; it is now `MessageOutOfBounds` and debits nothing.
#[test]
fn tracked_try_add_plain_refuses_out_of_range_message_without_charging() {
    let mut f = fixture();
    let encryptor = BFVEncryptor::new(&f.keys.public_key, &f.encoder, &f.ntt, f.config.eta);
    let ct = encryptor.encrypt(3, &mut f.rng);
    let mut tracked =
        TrackedEvaluator::with_budget(BFVEvaluator::new(&f.ntt, &f.encoder, None), &f.config, 40);
    let before = tracked.budget().remaining_millibits();

    for message in [f.config.t, f.config.t + 1, u64::MAX] {
        assert!(matches!(
            tracked.try_add_plain(&ct, message),
            Err(Nine65Error::MessageOutOfBounds { modulus: 2053, .. })
        ));
    }
    assert_eq!(tracked.budget().remaining_millibits(), before);

    assert!(tracked.try_add_plain(&ct, f.config.t - 1).is_ok());
    assert!(tracked.budget().remaining_millibits() < before);
}

/// Malformed operands and a missing evaluation key are typed refusals that
/// debit nothing; `try_relinearize` without a key used to hit an `expect`
/// and `try_mul_no_relin` on a short polynomial an out-of-bounds slice.
#[test]
fn tracked_operations_refuse_malformed_operands_without_charging() {
    let mut f = fixture();
    let encryptor = BFVEncryptor::new(&f.keys.public_key, &f.encoder, &f.ntt, f.config.eta);
    let ct = encryptor.encrypt(3, &mut f.rng);
    let short = short_ciphertext(&ct);
    let mut tracked =
        TrackedEvaluator::with_budget(BFVEvaluator::new(&f.ntt, &f.encoder, None), &f.config, 40);
    let before = tracked.budget().remaining_millibits();

    let degree = |error: Nine65Error| {
        assert!(matches!(
            error,
            Nine65Error::InvalidPolynomialDegree {
                got: 512,
                expected: 1024
            }
        ));
    };
    degree(tracked.try_add(&short, &ct).unwrap_err());
    degree(tracked.try_add(&ct, &short).unwrap_err());
    degree(tracked.try_sub(&short, &ct).unwrap_err());
    degree(tracked.try_negate(&short).unwrap_err());
    degree(tracked.try_add_plain(&short, 1).unwrap_err());
    degree(tracked.try_mul_plain(&short, 2).unwrap_err());
    degree(tracked.try_mul_no_relin(&short, &ct).unwrap_err());
    degree(tracked.try_mul_no_relin(&ct, &short).unwrap_err());
    assert!(matches!(
        tracked.try_relinearize(&ct.c0, &ct.c1, &ct.c1),
        Err(Nine65Error::KeyRegimeMismatch { .. })
    ));
    assert_eq!(tracked.budget().remaining_millibits(), before);
}

/// An exhausted ledger still refuses, now as the existing typed variant.
#[test]
fn tracked_budget_exhaustion_is_noise_budget_exhausted() {
    let mut f = fixture();
    let encryptor = BFVEncryptor::new(&f.keys.public_key, &f.encoder, &f.ntt, f.config.eta);
    let ct = encryptor.encrypt(3, &mut f.rng);
    let mut tracked =
        TrackedEvaluator::with_budget(BFVEvaluator::new(&f.ntt, &f.encoder, None), &f.config, 0);
    assert!(matches!(
        tracked.try_add(&ct, &ct),
        Err(Nine65Error::NoiseBudgetExhausted { .. })
    ));
}

// ---------------------------------------------------------------------------
// RNSFHEContext
// ---------------------------------------------------------------------------

fn rns_config(n: usize, primes: Vec<u64>) -> FHEConfig {
    FHEConfig {
        name: "try_api_boundary_rns",
        n,
        q: primes.first().copied().unwrap_or(0),
        t: 65_537,
        eta: 2,
        primes,
        security_bits: 0,
    }
}

/// Each of these shapes used to reach a construction-time `assert!` (or a
/// division by zero for `n = 0`) inside `DualRNSContext::for_fhe`,
/// `RNSContext::new`, `MontgomeryContext::new` or `NTTEngine::new`.
#[test]
fn rns_fhe_try_new_refuses_malformed_ring_degree_and_main_basis() {
    let good = [998_244_353_u64, 985_661_441, 754_974_721];
    let anchor = 2_013_265_921_u64; // canonical anchor prime, itself NTT-friendly

    let cases: Vec<(&str, FHEConfig)> = vec![
        ("n = 0", rns_config(0, good.to_vec())),
        ("n = 1", rns_config(1, good.to_vec())),
        ("n not a power of two", rns_config(1000, good.to_vec())),
        (
            "n beyond the canonical anchors",
            rns_config(1 << 20, good.to_vec()),
        ),
        ("n = usize::MAX", rns_config(usize::MAX, good.to_vec())),
        ("zero modulus", rns_config(1024, vec![good[0], 0])),
        ("unit modulus", rns_config(1024, vec![good[0], 1])),
        ("even modulus", rns_config(1024, vec![good[0], 4])),
        ("composite modulus", rns_config(1024, vec![good[0], 2049])),
        (
            "modulus above 2^63",
            rns_config(1024, vec![good[0], u64::MAX]),
        ),
        (
            "prime without 2N | q - 1",
            rns_config(1024, vec![good[0], 7]),
        ),
        ("repeated prime", rns_config(1024, vec![good[0], good[0]])),
        ("anchor collision", rns_config(1024, vec![good[0], anchor])),
    ];
    for (label, config) in cases {
        assert!(
            matches!(
                RNSFHEContext::try_new(&config),
                Err(Nine65Error::ConfigError { .. })
            ),
            "{label}"
        );
    }

    // Existing typed refusals keep their place, and a well-formed basis
    // still constructs.
    assert!(RNSFHEContext::try_new(&rns_config(1024, vec![good[0]])).is_err());
    let zero_t = FHEConfig {
        t: 0,
        ..rns_config(1024, good.to_vec())
    };
    assert!(RNSFHEContext::try_new(&zero_t).is_err());
    assert!(RNSFHEContext::try_new(&rns_config(1024, good.to_vec())).is_ok());
}

/// A dual ciphertext or key whose shape disagrees with the context used to
/// reach `assert!` in `is_upper_half_main`, a slice past the configured
/// primes, or an out-of-bounds limb index inside the infallible decrypt.
#[test]
fn rns_fhe_try_decrypt_dual_refuses_malformed_ciphertexts_and_keys() {
    let config = rns_config(1024, vec![998_244_353, 985_661_441, 754_974_721]);
    let ctx = RNSFHEContext::try_new(&config).expect("context");
    let mut rng = ShadowHarvester::with_seed(0x8504_0002);
    let keys = ctx.generate_keys_dual(&mut rng);
    let ct = ctx.encrypt_dual(5, &keys.public_key, &mut rng);
    assert_eq!(ctx.try_decrypt_dual(&ct, &keys.secret_key).ok(), Some(5));

    let mut one_lane = ct.clone();
    one_lane.c0.main.truncate(1);
    one_lane.c1.main.truncate(1);
    one_lane.level = 1;

    let mut no_lanes = ct.clone();
    no_lanes.c0.main.clear();
    no_lanes.c1.main.clear();
    no_lanes.level = 0;

    let mut stale_level = ct.clone();
    stale_level.level = 2;

    let mut extra_lane = ct.clone();
    extra_lane.c0.main.push(vec![0; 1024]);
    extra_lane.c1.main.push(vec![0; 1024]);
    extra_lane.level = 4;

    let mut short_limb = ct.clone();
    short_limb.c1.main[1].truncate(8);

    let mut empty_limb = ct.clone();
    empty_limb.c0.main[0].clear();

    let mut missing_anchor = ct.clone();
    missing_anchor.c0.anchor.pop();
    missing_anchor.c1.anchor.pop();

    let mut other_degree = ct.clone();
    for poly in [&mut other_degree.c0, &mut other_degree.c1] {
        poly.n = 512;
        for limb in poly.main.iter_mut().chain(poly.anchor.iter_mut()) {
            limb.truncate(512);
        }
    }

    for (label, bad) in [
        ("one lane", &one_lane),
        ("no lanes", &no_lanes),
        ("stale level", &stale_level),
        ("extra lane", &extra_lane),
        ("short limb", &short_limb),
        ("empty limb", &empty_limb),
        ("missing anchor", &missing_anchor),
        ("other degree", &other_degree),
    ] {
        assert!(
            ctx.try_decrypt_dual(bad, &keys.secret_key).is_err(),
            "{label}"
        );
        let auto_ct = AutoCiphertext::Dual(bad.clone());
        let auto_keys = AutoKeys::Dual(ctx.generate_keys_dual(&mut rng));
        assert!(
            ctx.try_decrypt_auto(&auto_ct, &auto_keys).is_err(),
            "{label}"
        );
    }

    let mut short_key = keys.secret_key.clone();
    short_key.s.main.truncate(2);
    let mut ragged_key = keys.secret_key.clone();
    ragged_key.s.main[2].truncate(8);
    let mut anchorless_key = keys.secret_key.clone();
    anchorless_key.s.anchor.clear();
    for (label, bad) in [
        ("key with fewer lanes than the ciphertext", &short_key),
        ("key with a short limb", &ragged_key),
        ("key without anchors", &anchorless_key),
    ] {
        assert!(
            matches!(
                ctx.try_decrypt_dual(&ct, bad),
                Err(Nine65Error::InvalidParameter { .. })
            ),
            "{label}"
        );
    }
}

/// The single-RNS route of `try_decrypt_auto` delegates to the infallible
/// `decrypt`; a malformed ciphertext or key reached `assert_eq!` in
/// `RNSContext::to_int` or an out-of-bounds slice in the transform.
#[test]
fn rns_fhe_try_decrypt_auto_refuses_malformed_single_route_operands() {
    // Two 30-bit lanes with t = 2^30: Delta^2 <= Q, so the router selects the
    // single-RNS regime.
    let config = FHEConfig {
        t: 1 << 30,
        ..rns_config(1024, vec![998_244_353, 985_661_441])
    };
    let ctx = RNSFHEContext::try_new(&config).expect("context");
    let mut rng = ShadowHarvester::with_seed(0x8504_0003);
    let keys = ctx.generate_keys_auto(&mut rng);
    assert!(!keys.is_dual(), "fixture must select the single-RNS route");
    let ct = ctx.encrypt_auto(5, &keys, &mut rng).expect("encrypt");
    assert_eq!(ctx.try_decrypt_auto(&ct, &keys).ok(), Some(5));

    let AutoCiphertext::Single(single) = &ct else {
        panic!("fixture must produce a single-RNS ciphertext");
    };

    let mut dropped_lane = single.clone();
    dropped_lane.c1.limbs.pop();
    let mut short_limb = single.clone();
    short_limb.c0.limbs[0].truncate(8);
    let mut stale_count = single.clone();
    stale_count.num_primes = 3;
    for (label, bad) in [
        ("dropped lane", dropped_lane),
        ("short limb", short_limb),
        ("stale lane count", stale_count),
    ] {
        assert!(
            ctx.try_decrypt_auto(&AutoCiphertext::Single(bad), &keys)
                .is_err(),
            "{label}"
        );
    }

    let mut bad_keys = ctx.generate_keys(&mut rng);
    bad_keys.secret_key.s.limbs[1].truncate(8);
    assert!(matches!(
        ctx.try_decrypt_auto(&ct, &AutoKeys::Single(bad_keys)),
        Err(Nine65Error::InvalidParameter { .. })
    ));
    let mut lane_short_keys = ctx.generate_keys(&mut rng);
    lane_short_keys.secret_key.s.limbs.pop();
    assert!(matches!(
        ctx.try_decrypt_auto(&ct, &AutoKeys::Single(lane_short_keys)),
        Err(Nine65Error::InvalidParameter { .. })
    ));
}
