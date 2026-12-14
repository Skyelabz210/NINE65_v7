//! Throwaway probe (NOT committed): observed behaviour of main dc76788 on the
//! inputs the issue #85 item 4 audit classifies as panics-on-invalid-input.
use crate::arithmetic::transcendental_backend::{try_exp_integer_exact, try_ln_integer_exact};
use crate::arithmetic::{NTTEngine, NTTEngineFFT, RNSContext};
use crate::entropy::ShadowHarvester;
use crate::keys::{EvaluationKey, KeySet, PublicKey, SecretKey};
use crate::ops::encrypt::{BFVEncoder, BFVEncryptor, Ciphertext};
use crate::ops::homomorphic::{BFVEvaluator, TrackedEvaluator};
use crate::ops::rns_fhe::{AutoCiphertext, AutoKeys, RNSFHEContext};
use crate::params::FHEConfig;
use crate::ring::RingPolynomial;
use std::panic::{catch_unwind, AssertUnwindSafe};

fn probe<T: std::fmt::Debug>(name: &str, f: impl FnOnce() -> T) {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => {
            let mut text = format!("{v:?}");
            if text.len() > 150 {
                text.truncate(150);
                text.push_str("...");
            }
            println!("PROBE {name} => returned {text}");
        }
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "<non-string panic>".to_string());
            let mut msg = msg.replace('\n', " ");
            if msg.len() > 170 {
                msg.truncate(170);
                msg.push_str("...");
            }
            println!("PROBE {name} => PANICKED: {msg}");
        }
    }
}

const Q: u64 = 998_244_353;
const N: usize = 1024;

fn single_config() -> FHEConfig {
    FHEConfig { name: "probe", n: N, q: Q, t: 2053, eta: 2, primes: vec![Q], security_bits: 36 }
}
fn rns_config(n: usize, primes: Vec<u64>) -> FHEConfig {
    FHEConfig { name: "probe_rns", n, q: primes.first().copied().unwrap_or(0), t: 65_537, eta: 2, primes, security_bits: 0 }
}
fn truncated(poly: &RingPolynomial) -> RingPolynomial {
    let mut coeffs = poly.coeffs.clone();
    coeffs.truncate(coeffs.len() / 2);
    RingPolynomial::from_coeffs_unchecked(coeffs, poly.q)
}

#[test]
fn wr8fin_probe_main_behaviour() {
    println!("PROBE build: debug_assertions={} ", cfg!(debug_assertions));

    // rns
    let primes = vec![998244353u64, 985661441, 754974721];
    let rns = RNSContext::new(primes.clone(), 4096);
    probe("rns try_to_int_level(level = primes+1)", || rns.try_to_int_level(&[0, 0, 0, 0], 4));
    probe("rns try_to_int_level(len 1, level 2)", || rns.try_to_int_level(&[1], 2));
    let wide = [6219777024001u64, 6219777024049, 6219777024077];
    let product = wide.iter().fold(1u128, |a, &p| a * p as u128);
    let full = RNSContext::new(wide.to_vec(), 2);
    let top: Vec<u64> = wide.iter().map(|&p| p - 1).collect();
    println!("PROBE rns wide product = {product} (bits {}), expected value Q-1 = {}", 128 - product.leading_zeros(), product - 1);
    probe("rns try_to_int_level(Q in (2^127,2^128), residues of Q-1)", || full.try_to_int_level(&top, 3));
    probe("rns to_int(Q in (2^127,2^128), residues of Q-1)", || full.to_int(&top));

    // ntt
    probe("ntt_fft try_new(q, n = 1)", || NTTEngineFFT::try_new(Q, 1).map(|e| e.n));

    // transcendentals
    let scale = 1_000_000_000_i128;
    for k in [22_i128, 23, 24, 30, 100] {
        probe(&format!("try_exp_integer_exact({k})"), || try_exp_integer_exact(k * scale, scale));
        probe(&format!("try_exp_integer_exact(-{k})"), || try_exp_integer_exact(-k * scale, scale));
    }
    probe("try_ln_integer_exact(i64::MAX, 2^30)", || try_ln_integer_exact(i128::from(i64::MAX), 1 << 30));

    // encoder
    probe("encoder q=0 try_encode(1)", || BFVEncoder { q: 0, t: 5, delta: 0, n: 4 }.try_encode(1).map(|p| p.coeffs.len()));
    probe("encoder n=0 try_encode(1)", || BFVEncoder { q: 17, t: 5, delta: 3, n: 0 }.try_encode(1).map(|p| p.coeffs.len()));
    probe("encoder q=0 try_encode_vector([1])", || BFVEncoder { q: 0, t: 5, delta: 0, n: 4 }.try_encode_vector(&[1]).map(|p| p.coeffs.len()));

    // fixture
    let config = single_config();
    let ntt = NTTEngine::new(config.q, config.n);
    let mut rng = ShadowHarvester::with_seed(0x8504_0001);
    let keys = KeySet::generate(&config, &ntt, &mut rng);
    let encoder = BFVEncoder::new(&config);
    let short_pk = PublicKey { pk0: truncated(&keys.public_key.pk0), pk1: keys.public_key.pk1.clone() };
    let good_enc = BFVEncryptor::new(&keys.public_key, &encoder, &ntt, config.eta);
    let ct = good_enc.encrypt(3, &mut rng);
    let short_ct = Ciphertext { c0: truncated(&ct.c0), c1: ct.c1.clone() };

    // encryptor
    {
        let e = BFVEncryptor::new(&short_pk, &encoder, &ntt, config.eta);
        probe("encryptor short pk try_encrypt_secure", || e.try_encrypt_secure(3).map(|c| c.c0.coeffs.len()));
        let mut r2 = ShadowHarvester::with_seed(1);
        probe("encryptor short pk try_encrypt", || e.try_encrypt(3, &mut r2).map(|c| c.c0.coeffs.len()));
        let pt = encoder.try_encode(3).unwrap();
        probe("encryptor short plaintext try_encrypt_poly_secure", || good_enc.try_encrypt_poly_secure(&truncated(&pt)).map(|c| (c.c0.coeffs.len(), c.c1.coeffs.len())));
        let half = NTTEngine::new(Q, N / 2);
        let e2 = BFVEncryptor::new(&keys.public_key, &encoder, &half, 2);
        probe("encryptor engine n/2 try_encrypt_secure", || e2.try_encrypt_secure(3).map(|c| c.c0.coeffs.len()));
        let par = crate::ops::parallel::ParallelEncryptor::new(&short_pk, &encoder, &ntt, config.eta);
        probe("parallel short pk try_encrypt_batch_par_secure", || par.try_encrypt_batch_par_secure(&[1, 2]).map(|v| v.len()));
    }

    // keys
    let zero_q = FHEConfig { q: 0, ..single_config() };
    probe("SecretKey::try_generate_secure(q = 0)", || SecretKey::try_generate_secure(&zero_q).map(|k| k.s.coeffs.len()));
    probe("KeySet::try_generate_secure(q = 0)", || KeySet::try_generate_secure(&zero_q, &ntt).map(|_| "ok"));
    let short_sk = SecretKey { s: truncated(&keys.secret_key.s) };
    probe("PublicKey::try_generate_secure(short sk)", || PublicKey::try_generate_secure(&short_sk, &config, &ntt).map(|k| k.pk0.coeffs.len()));
    probe("EvaluationKey::try_generate_secure(short sk)", || EvaluationKey::try_generate_secure(&short_sk, &config, &ntt).map(|k| k.levels));
    let half_cfg = FHEConfig { n: N / 2, ..single_config() };
    probe("KeySet::try_generate_secure(config n/2 vs engine n)", || KeySet::try_generate_secure(&half_cfg, &ntt).map(|_| "ok"));

    // evaluator
    {
        let mut zero_base = keys.eval_key.clone();
        zero_base.decomp_base = 0;
        let ev = BFVEvaluator::new(&ntt, &encoder, Some(&zero_base));
        probe("try_relinearize(decomp_base = 0)", || ev.try_relinearize(&ct.c0, &ct.c1, &ct.c1).map(|c| c.c0.coeffs.len()));
        let mut extra = keys.eval_key.clone();
        extra.levels += 1;
        let ev = BFVEvaluator::new(&ntt, &encoder, Some(&extra));
        probe("try_relinearize(levels = rlk.len() + 1)", || ev.try_relinearize(&ct.c0, &ct.c1, &ct.c1).map(|c| c.c0.coeffs.len()));
        let ev = BFVEvaluator::new(&ntt, &encoder, Some(&keys.eval_key));
        probe("try_relinearize(short c2)", || ev.try_relinearize(&ct.c0, &ct.c1, &truncated(&ct.c1)).map(|c| c.c0.coeffs.len()));
    }
    {
        let mut tracked = TrackedEvaluator::with_budget(BFVEvaluator::new(&ntt, &encoder, None), &config, 40);
        probe("tracked try_add_plain(m = t)", || tracked.try_add_plain(&ct, config.t).map(|c| c.c0.coeffs.len()));
        let mut tracked = TrackedEvaluator::with_budget(BFVEvaluator::new(&ntt, &encoder, None), &config, 40);
        probe("tracked try_relinearize(no key)", || tracked.try_relinearize(&ct.c0, &ct.c1, &ct.c1).map(|c| c.c0.coeffs.len()));
        let mut tracked = TrackedEvaluator::with_budget(BFVEvaluator::new(&ntt, &encoder, None), &config, 60);
        probe("tracked try_mul_no_relin(short ct)", || tracked.try_mul_no_relin(&short_ct, &ct).map(|t| t.0.coeffs.len()));
        let mut tracked = TrackedEvaluator::with_budget(BFVEvaluator::new(&ntt, &encoder, None), &config, 40);
        probe("tracked try_add(short ct)", || tracked.try_add(&short_ct, &ct).map(|c| (c.c0.coeffs.len(), c.c1.coeffs.len())));
        probe("tracked try_negate(short ct)", || tracked.try_negate(&short_ct).map(|c| (c.c0.coeffs.len(), c.c1.coeffs.len())));
    }

    // RNSFHEContext::try_new
    let good = [998_244_353_u64, 985_661_441, 754_974_721];
    let cases: Vec<(&str, FHEConfig)> = vec![
        ("n = 0", rns_config(0, good.to_vec())),
        ("n = 1", rns_config(1, good.to_vec())),
        ("n = 1000", rns_config(1000, good.to_vec())),
        ("n = 2^20", rns_config(1 << 20, good.to_vec())),
        ("zero modulus", rns_config(1024, vec![good[0], 0])),
        ("unit modulus", rns_config(1024, vec![good[0], 1])),
        ("even modulus", rns_config(1024, vec![good[0], 4])),
        ("composite modulus 2049", rns_config(1024, vec![good[0], 2049])),
        ("modulus u64::MAX", rns_config(1024, vec![good[0], u64::MAX])),
        ("prime 7 without 2N | q-1", rns_config(1024, vec![good[0], 7])),
        ("repeated prime", rns_config(1024, vec![good[0], good[0]])),
        ("anchor collision 2013265921", rns_config(1024, vec![good[0], 2_013_265_921])),
    ];
    for (label, cfg) in cases {
        probe(&format!("RNSFHEContext::try_new({label})"), || RNSFHEContext::try_new(&cfg).map(|_| "Ok(context)"));
    }

    // dual decrypt
    let config3 = rns_config(1024, good.to_vec());
    let ctx = RNSFHEContext::try_new(&config3).expect("context");
    let mut rng = ShadowHarvester::with_seed(0x8504_0002);
    let dkeys = ctx.generate_keys_dual(&mut rng);
    let dct = ctx.encrypt_dual(5, &dkeys.public_key, &mut rng);
    probe("try_decrypt_dual(valid)", || ctx.try_decrypt_dual(&dct, &dkeys.secret_key));
    let mut one_lane = dct.clone();
    one_lane.c0.main.truncate(1);
    one_lane.c1.main.truncate(1);
    one_lane.level = 1;
    probe("try_decrypt_dual(one lane)", || ctx.try_decrypt_dual(&one_lane, &dkeys.secret_key));
    let mut extra_lane = dct.clone();
    extra_lane.c0.main.push(vec![0; 1024]);
    extra_lane.c1.main.push(vec![0; 1024]);
    extra_lane.level = 4;
    probe("try_decrypt_dual(extra lane)", || ctx.try_decrypt_dual(&extra_lane, &dkeys.secret_key));
    let mut short_limb = dct.clone();
    short_limb.c1.main[1].truncate(8);
    probe("try_decrypt_dual(short limb)", || ctx.try_decrypt_dual(&short_limb, &dkeys.secret_key));
    let mut short_key = dkeys.secret_key.clone();
    short_key.s.main.truncate(2);
    probe("try_decrypt_dual(key with fewer lanes)", || ctx.try_decrypt_dual(&dct, &short_key));
    let auto_keys = AutoKeys::Dual(ctx.generate_keys_dual(&mut rng));
    probe("try_decrypt_auto(Dual, one lane)", || ctx.try_decrypt_auto(&AutoCiphertext::Dual(one_lane.clone()), &auto_keys));

    // single route
    let cfg_single = FHEConfig { t: 1 << 30, ..rns_config(1024, vec![998_244_353, 985_661_441]) };
    let sctx = RNSFHEContext::try_new(&cfg_single).expect("context");
    let mut rng = ShadowHarvester::with_seed(0x8504_0003);
    let skeys = sctx.generate_keys_auto(&mut rng);
    let sct = sctx.encrypt_auto(5, &skeys, &mut rng).expect("encrypt");
    probe("try_decrypt_auto(Single, valid)", || sctx.try_decrypt_auto(&sct, &skeys));
    if let AutoCiphertext::Single(single) = &sct {
        let mut dropped = single.clone();
        dropped.c1.limbs.pop();
        probe("try_decrypt_auto(Single, dropped lane)", || sctx.try_decrypt_auto(&AutoCiphertext::Single(dropped), &skeys));
        let mut short = single.clone();
        short.c0.limbs[0].truncate(8);
        probe("try_decrypt_auto(Single, short limb)", || sctx.try_decrypt_auto(&AutoCiphertext::Single(short), &skeys));
    }

    // exact decrypt
    let cfg16 = FHEConfig { n: 16, primes: vec![998244353, 985661441, 754974721, 469762049], q: 998244353, t: 65537, eta: 3, security_bits: 80, name: "probe16" };
    let ectx = RNSFHEContext::new(&cfg16);
    let ev = ectx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x8504_0004);
    let ekeys = ectx.generate_keys(&mut rng);
    let ect = ectx.encrypt(7, &ekeys.public_key, &mut rng);
    probe("try_decrypt_exact(valid)", || ev.try_decrypt_exact(&ect, &ekeys.secret_key));
    let mut short_sk = ekeys.secret_key.clone();
    short_sk.s.limbs[2].truncate(8);
    probe("try_decrypt_exact(short key limb)", || ev.try_decrypt_exact(&ect, &short_sk));
}

#[test]
fn wr8fin_probe_main_behaviour_2() {
    println!("PROBE2 build: debug_assertions={}", cfg!(debug_assertions));
    // u128 CRT accumulator wrap: residues whose CRT terms are q_i - 1 on
    // lanes 0 and 1 (computed with exact integers outside this crate).
    let wide = [6219777024001u64, 6219777024049, 6219777024077];
    let full = RNSContext::new(wide.to_vec(), 2);
    let residues = [6219777020353u64, 1344, 0];
    let expected: u128 = 240615969178532831399820438972103679923;
    for (i, &p) in wide.iter().enumerate() {
        assert_eq!((expected % p as u128) as u64, residues[i]);
    }
    println!("PROBE2 expected CRT value = {expected}");
    probe("rns to_int(wrapping residues)", || full.to_int(&residues));
    probe("rns try_to_int_level(wrapping residues, full level)", || full.try_to_int_level(&residues, 3));
    probe("rns to_int_level(wrapping residues, full level)", || full.to_int_level(&residues, 3));
    let mut chain = wide.to_vec();
    chain.push(998244353);
    let partial = RNSContext::new(chain, 2);
    probe("rns try_to_int_level(wrapping residues, partial level 3 of 4)", || partial.try_to_int_level(&residues, 3));

    // try_add_auto with a malformed wrapped ciphertext.
    use crate::ops::auto_bootstrap::{AutoBootstrapEvaluator, TrackedCiphertext};
    use crate::ops::bootstrap::ClockworkBootstrap;
    use crate::params::SecureConfig;
    let config = SecureConfig::secure_128_deep().into_config();
    let ctx = RNSFHEContext::try_new(&config).expect("context");
    let boot = ClockworkBootstrap::new(&config).expect("bootstrap");
    let mut rng = ShadowHarvester::with_seed(0x8504_0005);
    let keys = ctx.generate_keys_dual_full(&mut rng);
    let boot_keys = boot.generate_keys(&keys.secret_key, &mut rng).expect("bootstrap keys");
    let mut evaluator = AutoBootstrapEvaluator::new(&ctx, &boot, &boot_keys.bsk, &boot_keys.ksk, &keys.eval_key, &config);
    let good = TrackedCiphertext::fresh(ctx.encrypt_dual(3, &keys.public_key, &mut rng), &config);
    let other = TrackedCiphertext::fresh(ctx.encrypt_dual(4, &keys.public_key, &mut rng), &config);
    let describe = |r: crate::errors::Nine65Result<TrackedCiphertext>| {
        r.map(|t| (t.ct.level, t.ct.c0.main.len(), t.ct.c0.main.iter().map(|l| l.len()).collect::<Vec<_>>()))
    };
    let mut one_lane = good.clone();
    one_lane.ct.c0.main.truncate(1);
    one_lane.ct.c1.main.truncate(1);
    one_lane.ct.level = 1;
    probe("try_add_auto(one lane, level 1)", || describe(evaluator.try_add_auto(&one_lane, &other)));
    let mut stale = good.clone();
    stale.ct.level -= 1;
    probe("try_add_auto(stale level = main.len() - 1)", || describe(evaluator.try_add_auto(&stale, &other)));
    let mut short_limb = good.clone();
    short_limb.ct.c1.main[0].truncate(8);
    probe("try_add_auto(short limb)", || describe(evaluator.try_add_auto(&short_limb, &other)));
    let mut extra = good.clone();
    extra.ct.c0.main.push(vec![0; config.n]);
    extra.ct.c1.main.push(vec![0; config.n]);
    extra.ct.level += 1;
    probe("try_add_auto(extra lane, level = lanes + 1)", || describe(evaluator.try_add_auto(&extra, &other)));
    let mut missing_anchor = good.clone();
    missing_anchor.ct.c0.anchor.pop();
    missing_anchor.ct.c1.anchor.pop();
    probe("try_add_auto(missing anchor)", || describe(evaluator.try_add_auto(&missing_anchor, &other)));
}
