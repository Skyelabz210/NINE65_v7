//! WR-8 (PR #115) before/after performance evidence harness.
//!
//! PR #115 merged as `a79288b1bf2a3d07e992fc7eeedf7f2cbabe8b4b` (first parent
//! `09edef24c458cc4f93f0140f2614f561f502f118`) without the before/after
//! measurements its issues mandate. The evidence record is
//! `docs/execution/2026-12-08/WR8_PERF_EVIDENCE.md`; the measured copy of
//! this file used only the API common to both commits. This copy is the
//! same harness plus the two context-bound decode entry points #115 added
//! (`decode_dual_ciphertext_{json,bytes}`), kept as a reproducible target
//! on later commits. It measures:
//!
//! - issue #85: `RNSFHEContext::try_new` for every named config, then the
//!   first encrypt, public multiply and decrypt on the new context;
//! - issue #86: JSON / bincode encode and validated decode of a ciphertext
//!   and a `DualRNSKeySet`, byte counts, digests, the context-bound decode
//!   (`from_*_validated` + `validate_dual_ciphertext`, the pre-#115 spelling
//!   of what #115 named `decode_dual_ciphertext_*`), and the first arithmetic
//!   use after decode;
//! - issue #84: the exact `(decoded, margin)` vector and `try_decrypt_dual`
//!   outcome of `decrypt_dual_with_diagnostics` over a fixed seeded corpus,
//!   plus per-call medians on positive- and negative-branch ciphertexts on
//!   both the U256 (full level) and u128 (level 3) routes.
//!
//! Every timed call is followed by an assertion that its output is the exact
//! expected value (plaintext, digest or re-encoded bytes). Timings are raw
//! `u128` nanoseconds; medians are the middle element of an odd-length
//! sorted sample (no interpolation). No floating point appears anywhere.
//!
//! The seeded corpus (keys + ciphertexts) is generated once with
//! `ShadowHarvester` in an `allow_insecure` build (test
//! `wr8_00_generate_seeded_corpus`) and then loaded from bincode files by
//! `wr8_10_measure`, so a plain `--release` build without `allow_insecure`
//! measures exactly the same inputs. That matters for #85: the production
//! screen inside `try_new` is compiled to a no-op under
//! `cfg(any(test, debug_assertions, feature = "allow_insecure"))`, so only a
//! plain release build exercises the code path #85 changed.
//!
//! Environment:
//! - `WR8_OUT_DIR` (required): where results JSON (and the generated corpus)
//!   are written.
//! - `WR8_CORPUS_DIR` (required by `wr8_10_measure`): directory holding
//!   `corpus_<config>.bin` and `keys_<config>.bin` from a generate run.
//! - `WR8_RUN_LABEL` (optional): label copied into the results file name.
//! - `WR8_CONFIGS` (optional): comma-separated subset of the named configs
//!   to measure in this invocation (default: all four).
//!
//! Run (plain release; production screen active):
//!   WR8_OUT_DIR=... WR8_CORPUS_DIR=... cargo test -p nine65 --release \
//!     --features serde --test wr8_perf_evidence -- --ignored --nocapture \
//!     --test-threads=1 wr8_10_measure
//!
//! Run (seeded corpus generation; needs `allow_insecure`, which post-#115
//! release builds reject unless debug assertions are on):
//!   RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" WR8_OUT_DIR=... \
//!     cargo test -p nine65 --release --features allow_insecure,serde \
//!     --test wr8_perf_evidence -- --ignored --nocapture --test-threads=1 \
//!     wr8_00_generate_seeded_corpus

use nine65::ops::rns_fhe::{DualRNSCiphertext, DualRNSFullKeySet, DualRNSKeySet, RNSFHEContext};
use nine65::params::secure_configs::SecureConfig;
use nine65::params::FHEConfig;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

/// Samples per timed operation. Odd, so the median is one sample.
const ROUNDS: usize = 21;

type Corpus = Vec<(String, u64, DualRNSCiphertext)>;

fn median_ns(values: &[u128]) -> u128 {
    let mut v = values.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

/// `required_mb` of a `try_decrypt_dual` refusal.
///
/// `try_decrypt_dual` returned `Result<u64, NoiseExhausted>` when the
/// measured copy of this harness ran; since the issue #85 item 4 audit it
/// returns `Nine65Result<u64>` so it can also refuse a malformed operand.
/// A negative diagnostic margin is `NoiseBudgetExhausted` with the same
/// `required_mb` figure. Any other refusal on this seeded, well-formed corpus
/// would be a behaviour change, so it fails the run instead of being
/// recorded as a noise outcome.
fn noise_required_mb(error: &nine65::errors::Nine65Error) -> i64 {
    match error {
        nine65::errors::Nine65Error::NoiseBudgetExhausted { required_mb, .. } => *required_mb,
        other => {
            panic!("try_decrypt_dual refused a corpus ciphertext for a non-noise reason: {other}")
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut s = String::with_capacity(64);
    for b in digest.iter() {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn ct_digest(ct: &DualRNSCiphertext) -> String {
    sha256_hex(&ct.to_bytes().expect("ciphertext bincode encode"))
}

fn named_configs() -> Vec<(&'static str, SecureConfig)> {
    vec![
        ("secure_128", SecureConfig::secure_128()),
        ("secure_128_deep", SecureConfig::secure_128_deep()),
        ("secure_192", SecureConfig::secure_192()),
        ("secure_256", SecureConfig::secure_256()),
    ]
}

fn build_mode() -> &'static str {
    if cfg!(feature = "allow_insecure") && cfg!(debug_assertions) {
        "release+debug-assertions+allow_insecure"
    } else if cfg!(feature = "allow_insecure") {
        "allow_insecure-without-debug-assertions"
    } else if cfg!(debug_assertions) {
        "debug-assertions"
    } else {
        "plain-release"
    }
}

fn loadavg() -> String {
    fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .trim()
        .to_string()
}

fn env_dir(name: &str) -> PathBuf {
    PathBuf::from(
        std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set for this harness")),
    )
}

fn json_u128s(values: &[u128]) -> String {
    let parts: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    format!("[{}]", parts.join(","))
}

fn json_u64s(values: &[u64]) -> String {
    let parts: Vec<String> = values.iter().map(|v| v.to_string()).collect();
    format!("[{}]", parts.join(","))
}

/// Timed-sample record: `{"config":..,"op":..,"median_ns":..,"samples_ns":[..], extra}`.
fn timing_record(config: &str, op: &str, samples: &[u128], extra: &str) -> String {
    let sep = if extra.is_empty() { "" } else { "," };
    format!(
        "{{\"config\":\"{config}\",\"op\":\"{op}\",\"median_ns\":{},\"samples_ns\":{}{sep}{extra}}}",
        median_ns(samples),
        json_u128s(samples)
    )
}

#[cfg(feature = "allow_insecure")]
/// Plaintexts in the seeded corpus: both ends, the positive/negative
/// boundary around `t/2`, and a few interior values.
fn corpus_plaintexts(t: u64) -> Vec<u64> {
    vec![0, 1, 2, 3, 42, t / 2 - 1, t / 2, t / 2 + 1, t - 2, t - 1]
}

#[cfg(feature = "allow_insecure")]
/// `(a, b)` pairs multiplied with `mul_dual_public` to add depth-1
/// ciphertexts (larger noise) to the corpus, including negative-branch
/// products.
fn corpus_products(t: u64) -> Vec<(u64, u64)> {
    vec![(1, 2), (42, 3), (t - 1, 2), (t - 2, 1), (t / 2 + 1, 1)]
}

/// The level the corpus also carries every fresh ciphertext at. Level 3 of
/// every named chain has `Q_3 * t < 2^128`, so diagnostics take the u128
/// route there, while full-level ciphertexts take the U256 route.
const LOW_LEVEL: usize = 3;

fn find<'a>(corpus: &'a Corpus, label: &str) -> &'a DualRNSCiphertext {
    &corpus
        .iter()
        .find(|(l, _, _)| l == label)
        .unwrap_or_else(|| panic!("corpus entry {label} missing"))
        .2
}

fn load_corpus(name: &str) -> (DualRNSFullKeySet, Corpus, String, String) {
    let dir = env_dir("WR8_CORPUS_DIR");
    let key_bytes = fs::read(dir.join(format!("keys_{name}.bin"))).expect("read keys");
    let corpus_bytes = fs::read(dir.join(format!("corpus_{name}.bin"))).expect("read corpus");
    let (keys, used): (DualRNSFullKeySet, usize) =
        bincode::decode_from_slice(&key_bytes, bincode::config::standard()).expect("decode keys");
    assert_eq!(used, key_bytes.len(), "keys file has trailing bytes");
    let (corpus, used): (Corpus, usize) =
        bincode::decode_from_slice(&corpus_bytes, bincode::config::standard())
            .expect("decode corpus");
    assert_eq!(used, corpus_bytes.len(), "corpus file has trailing bytes");
    (
        keys,
        corpus,
        sha256_hex(&key_bytes),
        sha256_hex(&corpus_bytes),
    )
}

// ---------------------------------------------------------------------------
// Seeded corpus generation (allow_insecure only: ShadowHarvester is refused by
// `require_secure_rng` in a production build)
// ---------------------------------------------------------------------------

#[cfg(feature = "allow_insecure")]
#[test]
#[ignore = "WR-8 evidence: seeded corpus generation; run explicitly"]
fn wr8_00_generate_seeded_corpus() {
    use nine65::entropy::ShadowHarvester;

    let dir = env_dir("WR8_OUT_DIR").join("corpus");
    fs::create_dir_all(&dir).expect("create corpus dir");
    let mut digests = Vec::new();
    for (ci, (name, secure)) in named_configs().into_iter().enumerate() {
        let cfg: FHEConfig = secure.config.clone();
        let t = cfg.t;
        let ctx = RNSFHEContext::try_new(&cfg).expect("named config constructs");
        let mut rng = ShadowHarvester::with_seed(0x5752_3800 + ci as u64);
        let keys = ctx.generate_keys_dual_full(&mut rng);
        let mut corpus: Corpus = Vec::new();
        let mut fresh = Vec::new();
        for m in corpus_plaintexts(t) {
            let ct = ctx.encrypt_dual(m, &keys.public_key, &mut rng);
            assert_eq!(
                ctx.decrypt_dual(&ct, &keys.secret_key),
                m,
                "{name} fresh {m}"
            );
            fresh.push((m, ct.clone()));
            corpus.push((format!("fresh_m{m}"), m, ct));
        }
        for (a, b) in corpus_products(t) {
            let ca = ctx.encrypt_dual(a, &keys.public_key, &mut rng);
            let cb = ctx.encrypt_dual(b, &keys.public_key, &mut rng);
            let prod = ctx
                .mul_dual_public(&ca, &cb, &keys.eval_key)
                .expect("mul_dual_public");
            let expected = ((a as u128 * b as u128) % t as u128) as u64;
            assert_eq!(ctx.decrypt_dual(&prod, &keys.secret_key), expected);
            corpus.push((format!("mul_{a}x{b}"), expected, prod));
        }
        for (m, ct) in &fresh {
            let low = ctx
                .mod_switch_ct_to_level(ct, LOW_LEVEL)
                .expect("mod switch to level 3");
            assert_eq!(low.c0.main.len(), LOW_LEVEL);
            assert_eq!(
                ctx.decrypt_dual(&low, &keys.secret_key),
                *m,
                "{name} lvl3 {m}"
            );
            corpus.push((format!("lvl{LOW_LEVEL}_m{m}"), *m, low));
        }
        let key_bytes =
            bincode::encode_to_vec(&keys, bincode::config::standard()).expect("encode keys");
        let corpus_bytes =
            bincode::encode_to_vec(&corpus, bincode::config::standard()).expect("encode corpus");
        fs::write(dir.join(format!("keys_{name}.bin")), &key_bytes).expect("write keys");
        fs::write(dir.join(format!("corpus_{name}.bin")), &corpus_bytes).expect("write corpus");
        println!(
            "corpus {name}: keys {} bytes sha256 {} ; corpus {} entries {} bytes sha256 {}",
            key_bytes.len(),
            sha256_hex(&key_bytes),
            corpus.len(),
            corpus_bytes.len(),
            sha256_hex(&corpus_bytes)
        );
        digests.push(format!(
            "{{\"config\":\"{name}\",\"seed\":{},\"keys_bytes\":{},\"keys_sha256\":\"{}\",\"corpus_entries\":{},\"corpus_bytes\":{},\"corpus_sha256\":\"{}\"}}",
            0x5752_3800u64 + ci as u64,
            key_bytes.len(),
            sha256_hex(&key_bytes),
            corpus.len(),
            corpus_bytes.len(),
            sha256_hex(&corpus_bytes)
        ));
    }
    let out = format!(
        "{{\"schema\":\"wr8-perf-corpus-v1\",\"build_mode\":\"{}\",\"configs\":[{}]}}\n",
        build_mode(),
        digests.join(",")
    );
    fs::write(dir.join("corpus_digests.json"), out).expect("write digests");
}

// ---------------------------------------------------------------------------
// Measurement
// ---------------------------------------------------------------------------

/// Encrypt for the "first encrypt after construction" sample. Seeded in an
/// `allow_insecure` build (so the output digest is comparable across
/// commits); OS randomness otherwise (only the decrypted plaintext is then
/// comparable).
#[cfg(feature = "allow_insecure")]
fn first_encrypt(
    ctx: &RNSFHEContext,
    m: u64,
    keys: &DualRNSFullKeySet,
) -> (DualRNSCiphertext, u128) {
    let mut rng = nine65::entropy::ShadowHarvester::with_seed(0x5752_3885);
    let t0 = Instant::now();
    let ct = ctx.encrypt_dual(m, &keys.public_key, &mut rng);
    (ct, t0.elapsed().as_nanos())
}

#[cfg(not(feature = "allow_insecure"))]
fn first_encrypt(
    ctx: &RNSFHEContext,
    m: u64,
    keys: &DualRNSFullKeySet,
) -> (DualRNSCiphertext, u128) {
    let t0 = Instant::now();
    let ct = ctx.encrypt_dual_secure(m, &keys.public_key);
    (ct, t0.elapsed().as_nanos())
}

/// Issue #85: construction plus the first encrypt / multiply / decrypt.
fn measure_construction(
    name: &str,
    cfg: &FHEConfig,
    keys: &DualRNSFullKeySet,
    corpus: &Corpus,
    recs: &mut Vec<String>,
) {
    let seeded = cfg!(feature = "allow_insecure");
    let rhs = find(corpus, "fresh_m2");
    let (m, expected_prod) = (7u64, 14u64);
    let (mut cons, mut enc, mut mul, mut dec) = (vec![], vec![], vec![], vec![]);
    let mut enc_digest: Option<String> = None;
    let mut mul_digest: Option<String> = None;
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let built = RNSFHEContext::try_new(cfg);
        cons.push(t0.elapsed().as_nanos());
        let ctx = built.expect("named config must construct");
        assert_eq!(ctx.n, cfg.n);
        assert_eq!(ctx.t, cfg.t);
        assert_eq!(ctx.config.primes, cfg.primes);

        let (ct, e_ns) = first_encrypt(&ctx, m, keys);
        enc.push(e_ns);

        let t2 = Instant::now();
        let prod = ctx.mul_dual_public(&ct, rhs, &keys.eval_key);
        mul.push(t2.elapsed().as_nanos());
        let prod = prod.expect("first mul_dual_public");

        let t3 = Instant::now();
        let got = ctx.decrypt_dual(&prod, &keys.secret_key);
        dec.push(t3.elapsed().as_nanos());
        assert_eq!(got, expected_prod, "{name}: first decrypt of 7*2");
        assert_eq!(
            ctx.decrypt_dual(&ct, &keys.secret_key),
            m,
            "{name}: first encrypt"
        );

        if seeded {
            let (ed, md) = (ct_digest(&ct), ct_digest(&prod));
            assert_eq!(enc_digest.get_or_insert_with(|| ed.clone()), &ed);
            assert_eq!(mul_digest.get_or_insert_with(|| md.clone()), &md);
        }
    }
    let digest_field = |d: &Option<String>| match d {
        Some(s) => format!("\"{s}\""),
        None => "null".to_string(),
    };
    let extra = format!(
        "\"issue\":85,\"plaintext\":{m},\"rhs\":\"fresh_m2\",\"decrypted\":{expected_prod},\"encrypt_sha256\":{},\"mul_sha256\":{}",
        digest_field(&enc_digest),
        digest_field(&mul_digest)
    );
    recs.push(timing_record(name, "try_new", &cons, &extra));
    recs.push(timing_record(name, "first_encrypt", &enc, &extra));
    recs.push(timing_record(name, "first_mul_dual_public", &mul, &extra));
    recs.push(timing_record(name, "first_decrypt_dual", &dec, &extra));
    println!(
        "| #85 | {name} | try_new {} | first encrypt {} | first mul {} | first decrypt {} |",
        median_ns(&cons),
        median_ns(&enc),
        median_ns(&mul),
        median_ns(&dec)
    );
}

/// Issue #86: encode / validated decode / first use after decode.
fn measure_serde(
    name: &str,
    ctx: &RNSFHEContext,
    keys: &DualRNSFullKeySet,
    corpus: &Corpus,
    recs: &mut Vec<String>,
) {
    let ct = find(corpus, "fresh_m42").clone();
    let ks = DualRNSKeySet {
        secret_key: keys.secret_key.clone(),
        public_key: keys.public_key.clone(),
    };
    let ct_json_ref = ct.to_json().expect("ct json");
    let ct_bin_ref = ct.to_bytes().expect("ct bincode");
    let ks_json_ref = ks.to_json().expect("keyset json");
    let ks_bin_ref = ks.to_bytes().expect("keyset bincode");
    let bytes_extra =
        |len: usize, sha: &str| format!("\"issue\":86,\"bytes\":{len},\"sha256\":\"{sha}\"");
    let ct_json_x = bytes_extra(ct_json_ref.len(), &sha256_hex(ct_json_ref.as_bytes()));
    let ct_bin_x = bytes_extra(ct_bin_ref.len(), &sha256_hex(&ct_bin_ref));
    let ks_json_x = bytes_extra(ks_json_ref.len(), &sha256_hex(ks_json_ref.as_bytes()));
    let ks_bin_x = bytes_extra(ks_bin_ref.len(), &sha256_hex(&ks_bin_ref));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = ct.to_json();
        s.push(t0.elapsed().as_nanos());
        assert_eq!(out.expect("ct json"), ct_json_ref);
    }
    recs.push(timing_record(name, "ct_to_json", &s, &ct_json_x));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = ct.to_bytes();
        s.push(t0.elapsed().as_nanos());
        assert_eq!(out.expect("ct bincode"), ct_bin_ref);
    }
    recs.push(timing_record(name, "ct_to_bincode", &s, &ct_bin_x));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = DualRNSCiphertext::from_json_validated(&ct_json_ref);
        s.push(t0.elapsed().as_nanos());
        assert_eq!(out.expect("ct json decode").to_bytes().unwrap(), ct_bin_ref);
    }
    recs.push(timing_record(
        name,
        "ct_from_json_validated",
        &s,
        &ct_json_x,
    ));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = DualRNSCiphertext::from_bytes_validated(&ct_bin_ref);
        s.push(t0.elapsed().as_nanos());
        assert_eq!(
            out.expect("ct bincode decode").to_bytes().unwrap(),
            ct_bin_ref
        );
    }
    recs.push(timing_record(
        name,
        "ct_from_bincode_validated",
        &s,
        &ct_bin_x,
    ));

    // Context-bound decode. #115 added `decode_dual_ciphertext_{json,bytes}`
    // (= `from_*_validated` + `validate_dual_ciphertext`); both halves exist
    // on the pre-#115 commit, so this composite is the closest pre-existing
    // path and is measured identically on both commits.
    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = DualRNSCiphertext::from_json_validated(&ct_json_ref)
            .and_then(|d| ctx.validate_dual_ciphertext(&d).map(|()| d));
        s.push(t0.elapsed().as_nanos());
        assert_eq!(
            out.expect("ctx json decode").to_bytes().unwrap(),
            ct_bin_ref
        );
    }
    recs.push(timing_record(name, "ct_ctx_decode_json", &s, &ct_json_x));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = DualRNSCiphertext::from_bytes_validated(&ct_bin_ref)
            .and_then(|d| ctx.validate_dual_ciphertext(&d).map(|()| d));
        s.push(t0.elapsed().as_nanos());
        assert_eq!(
            out.expect("ctx bincode decode").to_bytes().unwrap(),
            ct_bin_ref
        );
    }
    recs.push(timing_record(name, "ct_ctx_decode_bincode", &s, &ct_bin_x));

    // The named context-bound entry points PR #115 introduced. They do not
    // exist on 09edef24c458cc4f93f0140f2614f561f502f118, which is why the
    // before/after comparison above uses the composite; on commits that have
    // them, they are measured as well.
    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = ctx.decode_dual_ciphertext_json(&ct_json_ref);
        s.push(t0.elapsed().as_nanos());
        assert_eq!(
            out.expect("ctx json decode api").to_bytes().unwrap(),
            ct_bin_ref
        );
    }
    recs.push(timing_record(
        name,
        "ct_decode_dual_ciphertext_json_api",
        &s,
        &ct_json_x,
    ));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = ctx.decode_dual_ciphertext_bytes(&ct_bin_ref);
        s.push(t0.elapsed().as_nanos());
        assert_eq!(
            out.expect("ctx bincode decode api").to_bytes().unwrap(),
            ct_bin_ref
        );
    }
    recs.push(timing_record(
        name,
        "ct_decode_dual_ciphertext_bytes_api",
        &s,
        &ct_bin_x,
    ));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = ks.to_json();
        s.push(t0.elapsed().as_nanos());
        assert_eq!(out.expect("keyset json"), ks_json_ref);
    }
    recs.push(timing_record(name, "keyset_to_json", &s, &ks_json_x));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = ks.to_bytes();
        s.push(t0.elapsed().as_nanos());
        assert_eq!(out.expect("keyset bincode"), ks_bin_ref);
    }
    recs.push(timing_record(name, "keyset_to_bincode", &s, &ks_bin_x));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = DualRNSKeySet::from_json_validated(&ks_json_ref);
        s.push(t0.elapsed().as_nanos());
        assert_eq!(
            out.expect("keyset json decode").to_bytes().unwrap(),
            ks_bin_ref
        );
    }
    recs.push(timing_record(
        name,
        "keyset_from_json_validated",
        &s,
        &ks_json_x,
    ));

    let mut s = vec![];
    for _ in 0..ROUNDS {
        let t0 = Instant::now();
        let out = DualRNSKeySet::from_bytes_validated(&ks_bin_ref);
        s.push(t0.elapsed().as_nanos());
        assert_eq!(
            out.expect("keyset bincode decode").to_bytes().unwrap(),
            ks_bin_ref
        );
    }
    recs.push(timing_record(
        name,
        "keyset_from_bincode_validated",
        &s,
        &ks_bin_x,
    ));

    // First arithmetic use after decode, against the in-memory original as
    // a control. Exact digest equality shows decode preserved the
    // representation bit for bit.
    let add_ref = ctx.add_dual(&ct, &ct);
    let add_ref_digest = ct_digest(&add_ref);
    let mul_ref = ctx
        .mul_dual_public(&ct, &ct, &keys.eval_key)
        .expect("reference mul");
    let mul_ref_digest = ct_digest(&mul_ref);
    let t = ctx.t;
    let (sum_pt, prod_pt) = ((42 + 42) % t, ((42u128 * 42) % t as u128) as u64);
    assert_eq!(ctx.decrypt_dual(&add_ref, &keys.secret_key), sum_pt);
    assert_eq!(ctx.decrypt_dual(&mul_ref, &keys.secret_key), prod_pt);
    let x_add =
        format!("\"issue\":86,\"result_sha256\":\"{add_ref_digest}\",\"decrypted\":{sum_pt}");
    let x_mul =
        format!("\"issue\":86,\"result_sha256\":\"{mul_ref_digest}\",\"decrypted\":{prod_pt}");
    let x_dec = "\"issue\":86,\"decrypted\":42".to_string();

    for (op, source) in [("in_memory", 0u8), ("after_bincode_ctx_decode", 1u8)] {
        let (mut add_s, mut mul_s, mut dec_s) = (vec![], vec![], vec![]);
        for _ in 0..ROUNDS {
            let (operand, sk) = if source == 0 {
                (ct.clone(), keys.secret_key.clone())
            } else {
                let d = DualRNSCiphertext::from_bytes_validated(&ct_bin_ref)
                    .and_then(|d| ctx.validate_dual_ciphertext(&d).map(|()| d))
                    .expect("decode");
                let k = DualRNSKeySet::from_bytes_validated(&ks_bin_ref).expect("keyset decode");
                (d, k.secret_key.clone())
            };
            let t0 = Instant::now();
            let sum = ctx.add_dual(&operand, &operand);
            add_s.push(t0.elapsed().as_nanos());
            assert_eq!(ct_digest(&sum), add_ref_digest);

            let t1 = Instant::now();
            let prod = ctx.mul_dual_public(&operand, &operand, &keys.eval_key);
            mul_s.push(t1.elapsed().as_nanos());
            assert_eq!(ct_digest(&prod.expect("mul after decode")), mul_ref_digest);

            let t2 = Instant::now();
            let v = ctx.decrypt_dual(&operand, &sk);
            dec_s.push(t2.elapsed().as_nanos());
            assert_eq!(v, 42);
        }
        recs.push(timing_record(
            name,
            &format!("first_add_dual_{op}"),
            &add_s,
            &x_add,
        ));
        recs.push(timing_record(
            name,
            &format!("first_mul_dual_public_{op}"),
            &mul_s,
            &x_mul,
        ));
        recs.push(timing_record(
            name,
            &format!("decrypt_dual_{op}"),
            &dec_s,
            &x_dec,
        ));
    }
    println!(
        "| #86 | {name} | ct json {} B | ct bincode {} B | keyset json {} B | keyset bincode {} B |",
        ct_json_ref.len(),
        ct_bin_ref.len(),
        ks_json_ref.len(),
        ks_bin_ref.len()
    );
}

/// Issue #84: exact margin vectors and per-call medians.
fn measure_diagnostics(
    name: &str,
    ctx: &RNSFHEContext,
    keys: &DualRNSFullKeySet,
    corpus: &Corpus,
    recs: &mut Vec<String>,
) {
    let sk = &keys.secret_key;
    let t = ctx.t;
    let mut entries = Vec::new();
    for (label, expected, ct) in corpus {
        let (decoded, margin) = ctx.decrypt_dual_with_diagnostics(ct, sk);
        assert_eq!(
            decoded, *expected,
            "{name} {label}: decoded plaintext changed"
        );
        let outcome = match ctx.try_decrypt_dual(ct, sk) {
            Ok(v) => {
                assert_eq!(v, *expected, "{name} {label}: try_decrypt_dual value");
                "\"ok\"".to_string()
            }
            Err(e) => format!("\"err:required_mb={}\"", noise_required_mb(&e)),
        };
        entries.push(format!(
            "{{\"label\":\"{label}\",\"level\":{},\"expected\":{expected},\"upper_half\":{},\"decoded\":{decoded},\"margin\":{margin},\"try_decrypt_dual\":{outcome}}}",
            ct.c0.main.len(),
            *expected > t / 2
        ));
    }
    recs.push(format!(
        "{{\"config\":\"{name}\",\"op\":\"diagnostics_vector\",\"issue\":84,\"entries\":[{}]}}",
        entries.join(",")
    ));

    let low_neg = format!("lvl{LOW_LEVEL}_m{}", t - 1);
    let low_pos = format!("lvl{LOW_LEVEL}_m42");
    let full_neg = format!("fresh_m{}", t - 1);
    for label in [
        "fresh_m42",
        full_neg.as_str(),
        low_pos.as_str(),
        low_neg.as_str(),
    ] {
        let ct = find(corpus, label);
        let expected = corpus
            .iter()
            .find(|(l, _, _)| l == label)
            .map(|(_, e, _)| *e)
            .expect("expected value");
        let (_, margin_ref) = ctx.decrypt_dual_with_diagnostics(ct, sk);
        let mut s = vec![];
        for _ in 0..ROUNDS {
            let t0 = Instant::now();
            let out = ctx.decrypt_dual_with_diagnostics(ct, sk);
            s.push(t0.elapsed().as_nanos());
            assert_eq!(out, (expected, margin_ref));
        }
        let x = format!(
            "\"issue\":84,\"label\":\"{label}\",\"level\":{},\"decoded\":{expected},\"margin\":{margin_ref}",
            ct.c0.main.len()
        );
        recs.push(timing_record(name, "decrypt_dual_with_diagnostics", &s, &x));

        let ok_ref = margin_ref >= 0;
        let mut s = vec![];
        for _ in 0..ROUNDS {
            let t0 = Instant::now();
            let out = ctx.try_decrypt_dual(ct, sk);
            s.push(t0.elapsed().as_nanos());
            match out {
                Ok(v) => {
                    assert!(ok_ref);
                    assert_eq!(v, expected);
                }
                Err(e) => {
                    assert!(!ok_ref);
                    assert_eq!(noise_required_mb(&e), (-margin_ref) as i64);
                }
            }
        }
        let x = format!(
            "\"issue\":84,\"label\":\"{label}\",\"level\":{},\"outcome\":\"{}\"",
            ct.c0.main.len(),
            if ok_ref { "ok" } else { "err" }
        );
        recs.push(timing_record(name, "try_decrypt_dual", &s, &x));
    }
    println!(
        "| #84 | {name} | {} corpus entries recorded |",
        corpus.len()
    );
}

#[test]
#[ignore = "WR-8 evidence: timing measurement; run explicitly with --ignored --nocapture"]
fn wr8_10_measure() {
    let load_start = loadavg();
    println!(
        "WR-8 measure: build mode {} ; loadavg at start: {load_start}",
        build_mode()
    );
    let mut recs = Vec::new();
    let mut corpus_ids = Vec::new();
    // Optional comma-separated config filter, so one invocation can stay
    // short (each config costs minutes, dominated by public multiplies).
    let only: Option<Vec<String>> = std::env::var("WR8_CONFIGS")
        .ok()
        .map(|v| v.split(',').map(|s| s.trim().to_string()).collect());
    for (name, secure) in named_configs() {
        if let Some(list) = &only {
            if !list.iter().any(|n| n == name) {
                continue;
            }
        }
        let cfg = secure.config.clone();
        let (keys, corpus, keys_sha, corpus_sha) = load_corpus(name);
        corpus_ids.push(format!(
            "{{\"config\":\"{name}\",\"n\":{},\"primes\":{},\"t\":{},\"keys_sha256\":\"{keys_sha}\",\"corpus_sha256\":\"{corpus_sha}\",\"corpus_entries\":{}}}",
            cfg.n,
            json_u64s(&cfg.primes),
            cfg.t,
            corpus.len()
        ));
        measure_construction(name, &cfg, &keys, &corpus, &mut recs);
        let ctx = RNSFHEContext::try_new(&cfg).expect("named config constructs");
        measure_serde(name, &ctx, &keys, &corpus, &mut recs);
        measure_diagnostics(name, &ctx, &keys, &corpus, &mut recs);
    }
    let load_end = loadavg();
    println!("WR-8 measure: loadavg at end: {load_end}");
    let label = std::env::var("WR8_RUN_LABEL").unwrap_or_else(|_| "run".to_string());
    let out = format!(
        "{{\"schema\":\"wr8-perf-evidence-v1\",\"run_label\":\"{label}\",\"build_mode\":\"{}\",\"rounds\":{ROUNDS},\"unit\":\"nanoseconds\",\"loadavg_start\":\"{load_start}\",\"loadavg_end\":\"{load_end}\",\"corpus\":[{}],\"records\":[\n{}\n]}}\n",
        build_mode(),
        corpus_ids.join(","),
        recs.join(",\n")
    );
    let dir = env_dir("WR8_OUT_DIR");
    fs::create_dir_all(&dir).expect("create out dir");
    let path = dir.join(format!("nine65_{label}.json"));
    fs::write(&path, out).expect("write results");
    println!("WR-8 results written to {}", path.display());
}
