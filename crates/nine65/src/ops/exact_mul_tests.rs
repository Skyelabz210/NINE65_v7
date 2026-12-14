//! WR-1 §G acceptance gates for the derived-transient exact evaluator.
//!
//! # The oracle
//!
//! Every differential gate here compares against [`BigOracle`], a
//! from-scratch arbitrary-precision signed-integer implementation of BFV
//! multiplication that shares **no code and no state** with the route under
//! test. It has its own limb type, its own schoolbook multiply/divide, its own
//! `O(N^2)` negacyclic convolution and its own rounding. It never calls
//! `MainOnlyBaseExt`, `ExactScaleRound`, `RNSContext`, `NTTEngine`, `U256` or
//! `U512`. That independence is the point: an oracle that reused the kernel
//! would agree with a shared bug.
//!
//! The oracle works on *centered* integer coefficients throughout, which is
//! also how it independently re-derives the WR-1 invariant-5 requirement: if
//! the route were fed residues of the wrapped tensor instead of the centered
//! one, `oracle_rejects_the_wrapped_tensor_shortcut` shows the answers diverge.
//!
//! # Ring degree
//!
//! The oracle is `O(N^2)` in software bigints, so the coefficientwise gates run
//! on a reduced ring degree with the **production main primes and production
//! plaintext modulus**. `production_configs_end_to_end_*` then runs the real
//! `secure_*` configurations at their real `N` against a plaintext oracle.
//! The auxiliary-basis certificates are checked at production `N` in both.

use super::*;
use crate::entropy::ShadowHarvester;
use crate::params::secure_configs::SecureConfig;
use crate::params::FHEConfig;

// ===========================================================================
// Independent arbitrary-precision signed integer (no crate types reused)
// ===========================================================================

/// Sign-magnitude bigint over base 2^32 limbs. Deliberately simple and
/// deliberately unrelated to `U256`/`U512`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Big {
    neg: bool,
    /// Little-endian base-2^32 limbs, no trailing zeros; empty == zero.
    mag: Vec<u32>,
}

impl Big {
    fn zero() -> Self {
        Big {
            neg: false,
            mag: vec![],
        }
    }

    fn from_i128(mut v: i128) -> Self {
        let neg = v < 0;
        if neg {
            v = -v;
        }
        let mut mag = vec![];
        let mut u = v as u128;
        while u > 0 {
            mag.push((u & 0xFFFF_FFFF) as u32);
            u >>= 32;
        }
        Big { neg, mag }
    }

    fn from_u64(v: u64) -> Self {
        Big::from_i128(v as i128)
    }

    fn is_zero(&self) -> bool {
        self.mag.is_empty()
    }

    fn trim(mut mag: Vec<u32>) -> Vec<u32> {
        while mag.last() == Some(&0) {
            mag.pop();
        }
        mag
    }

    /// Compare magnitudes only.
    fn cmp_mag(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
        if a.len() != b.len() {
            return a.len().cmp(&b.len());
        }
        for i in (0..a.len()).rev() {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn add_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(a.len().max(b.len()) + 1);
        let mut carry: u64 = 0;
        for i in 0..a.len().max(b.len()) {
            let s = carry + *a.get(i).unwrap_or(&0) as u64 + *b.get(i).unwrap_or(&0) as u64;
            out.push((s & 0xFFFF_FFFF) as u32);
            carry = s >> 32;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        Big::trim(out)
    }

    /// `a - b`, requires `a >= b` by magnitude.
    fn sub_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(a.len());
        let mut borrow: i64 = 0;
        for i in 0..a.len() {
            let mut d = a[i] as i64 - *b.get(i).unwrap_or(&0) as i64 - borrow;
            if d < 0 {
                d += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(d as u32);
        }
        assert_eq!(borrow, 0, "sub_mag underflow");
        Big::trim(out)
    }

    fn add(&self, other: &Big) -> Big {
        if self.neg == other.neg {
            Big {
                neg: self.neg,
                mag: Big::add_mag(&self.mag, &other.mag),
            }
        } else {
            match Big::cmp_mag(&self.mag, &other.mag) {
                std::cmp::Ordering::Equal => Big::zero(),
                std::cmp::Ordering::Greater => Big {
                    neg: self.neg,
                    mag: Big::sub_mag(&self.mag, &other.mag),
                },
                std::cmp::Ordering::Less => Big {
                    neg: other.neg,
                    mag: Big::sub_mag(&other.mag, &self.mag),
                },
            }
        }
    }

    fn negate(&self) -> Big {
        if self.is_zero() {
            Big::zero()
        } else {
            Big {
                neg: !self.neg,
                mag: self.mag.clone(),
            }
        }
    }

    fn sub(&self, other: &Big) -> Big {
        self.add(&other.negate())
    }

    fn mul(&self, other: &Big) -> Big {
        if self.is_zero() || other.is_zero() {
            return Big::zero();
        }
        let mut out = vec![0u32; self.mag.len() + other.mag.len()];
        for (i, &x) in self.mag.iter().enumerate() {
            let mut carry: u64 = 0;
            for (j, &y) in other.mag.iter().enumerate() {
                let cur = out[i + j] as u64 + x as u64 * y as u64 + carry;
                out[i + j] = (cur & 0xFFFF_FFFF) as u32;
                carry = cur >> 32;
            }
            let mut k = i + other.mag.len();
            while carry > 0 {
                let cur = out[k] as u64 + carry;
                out[k] = (cur & 0xFFFF_FFFF) as u32;
                carry = cur >> 32;
                k += 1;
            }
        }
        Big {
            neg: self.neg != other.neg,
            mag: Big::trim(out),
        }
    }

    /// Independent base-2^32 long division by a u64 divisor.
    fn divmod_small_mag(mag: &[u32], d: u64) -> (Vec<u32>, u64) {
        let mut out = vec![0u32; mag.len()];
        let mut rem: u128 = 0;
        for i in (0..mag.len()).rev() {
            let cur = (rem << 32) | mag[i] as u128;
            out[i] = (cur / d as u128) as u32;
            rem = cur % d as u128;
        }
        (Big::trim(out), rem as u64)
    }

    /// Euclidean remainder `self mod m` in `[0, m)` for a u64 modulus.
    fn rem_u64(&self, m: u64) -> u64 {
        let (_, r) = Big::divmod_small_mag(&self.mag, m);
        if self.neg && r != 0 {
            m - r
        } else {
            r
        }
    }

    /// Exact `floor(self / d)` for a positive small `d`, on the magnitude only.
    fn div_small_mag_exact(&self, d: u64) -> Big {
        let (q, _) = Big::divmod_small_mag(&self.mag, d);
        Big {
            neg: self.neg,
            mag: q,
        }
    }

    /// `floor(self / D)` where `D = prod(divisors)`, all positive.
    ///
    /// Successive division by each factor equals division by the product for
    /// non-negative values. For negative values it is done on the magnitude and
    /// corrected to a true floor.
    fn floor_div_product(&self, divisors: &[u64]) -> Big {
        if !self.neg {
            let mut acc = self.clone();
            for &d in divisors {
                acc = acc.div_small_mag_exact(d);
            }
            return acc;
        }
        // floor(-a/D) = -ceil(a/D) = -(floor((a + D - 1)/D)).
        let d_big = divisors
            .iter()
            .fold(Big::from_u64(1), |acc, &d| acc.mul(&Big::from_u64(d)));
        let a = Big {
            neg: false,
            mag: self.mag.clone(),
        };
        let numerator = a.add(&d_big).sub(&Big::from_u64(1));
        let mut acc = numerator;
        for &d in divisors {
            acc = acc.div_small_mag_exact(d);
        }
        acc.negate()
    }

    fn bit_length(&self) -> usize {
        match self.mag.last() {
            None => 0,
            Some(&top) => (self.mag.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }
}

// ===========================================================================
// Independent BFV oracle
// ===========================================================================

/// Exact BFV reference over `Z[X]/(X^N+1)`, integer-only, sign-aware.
struct BigOracle {
    n: usize,
    t: u64,
    primes: Vec<u64>,
    q: Big,
}

impl BigOracle {
    fn new(primes: &[u64], n: usize, t: u64) -> Self {
        let q = primes
            .iter()
            .fold(Big::from_u64(1), |acc, &p| acc.mul(&Big::from_u64(p)));
        BigOracle {
            n,
            t,
            primes: primes.to_vec(),
            q,
        }
    }

    /// `x mod Q` in `[0, Q)`, for an `x` of ANY magnitude and either sign.
    ///
    /// Computed as `x - Q * floor(x/Q)` with the floor taken by exact
    /// successive division by `Q`'s prime factors. Repeated add/subtract would
    /// not do: tensor coefficients here reach `~N*(Q/2)^2`, about `2^248`
    /// against a `2^119` modulus, so a subtract loop would run `~2^129` times.
    fn reduce(&self, x: &Big) -> Big {
        let quotient = x.floor_div_product(&self.primes);
        let r = x.sub(&quotient.mul(&self.q));
        debug_assert!(!r.neg && Big::cmp_mag(&r.mag, &self.q.mag) == std::cmp::Ordering::Less);
        r
    }

    /// Centered lift of a canonical value in `[0, Q)`.
    fn center(&self, x: &Big) -> Big {
        // upper half iff 2x >= Q  (Q odd, so equality is impossible)
        let two_x = x.add(x);
        if Big::cmp_mag(&two_x.mag, &self.q.mag) != std::cmp::Ordering::Less {
            x.sub(&self.q)
        } else {
            x.clone()
        }
    }

    /// Read one polynomial's coefficients out of standard-domain canonical main
    /// residues, as centered integers. CRT reconstruction lives ONLY here.
    fn centered_from_residues(&self, limbs: &[Vec<u64>]) -> Vec<Big> {
        (0..self.n)
            .map(|k| {
                let residues: Vec<u64> = limbs.iter().map(|l| l[k]).collect();
                self.center(&self.crt(&residues))
            })
            .collect()
    }

    /// Textbook CRT with an independent modular inverse. Not used anywhere in
    /// the production route — the whole point of WR-1 is that the route does
    /// not need it.
    fn crt(&self, residues: &[u64]) -> Big {
        let mut acc = Big::zero();
        for (i, (&r, &p)) in residues.iter().zip(self.primes.iter()).enumerate() {
            // M_i = prod_{j != i} p_j, built by INDEX (a duplicated prime value
            // would otherwise drop the wrong factor).
            let mi = self
                .primes
                .iter()
                .enumerate()
                .filter(|&(j, _)| j != i)
                .fold(Big::from_u64(1), |a, (_, &pj)| a.mul(&Big::from_u64(pj)));
            let mi_mod_p = mi.rem_u64(p);
            let inv = mod_inv_u64(mi_mod_p, p);
            let coeff = (r as u128 * inv as u128 % p as u128) as u64;
            acc = acc.add(&mi.mul(&Big::from_u64(coeff)));
        }
        // `acc < k*Q` here (k = lane count), so a bounded subtract loop is
        // exact and cheap; `reduce` is not used to keep `crt` free of any
        // dependency on the divisor machinery it is cross-checking.
        let mut steps = 0usize;
        while Big::cmp_mag(&acc.mag, &self.q.mag) != std::cmp::Ordering::Less {
            acc = acc.sub(&self.q);
            steps += 1;
            assert!(steps <= self.primes.len(), "CRT sum exceeded k*Q");
        }
        acc
    }

    /// Negacyclic convolution over the integers, `O(N^2)`.
    fn negacyclic(&self, a: &[Big], b: &[Big]) -> Vec<Big> {
        let mut out = vec![Big::zero(); self.n];
        for (i, x) in a.iter().enumerate() {
            for (j, y) in b.iter().enumerate() {
                let term = x.mul(y);
                let idx = i + j;
                if idx < self.n {
                    out[idx] = out[idx].add(&term);
                } else {
                    out[idx - self.n] = out[idx - self.n].sub(&term);
                }
            }
        }
        out
    }

    /// `round(x * t / Q)` with the half-up rule BFV specifies, exactly.
    fn scale_round(&self, x: &Big) -> Big {
        let half_q = self.q.div_small_mag_exact(2); // Q odd -> floor(Q/2)
        let z = x.mul(&Big::from_u64(self.t)).add(&half_q);
        z.floor_div_product(&self.primes)
    }

    fn residues(&self, x: &Big) -> Vec<u64> {
        self.primes.iter().map(|&p| x.rem_u64(p)).collect()
    }
}

fn mod_inv_u64(a: u64, m: u64) -> u64 {
    let (mut t, mut newt): (i128, i128) = (0, 1);
    let (mut r, mut newr): (i128, i128) = (m as i128, (a % m) as i128);
    while newr != 0 {
        let q = r / newr;
        (t, newt) = (newt, t - q * newt);
        (r, newr) = (newr, r - q * newr);
    }
    ((t % m as i128 + m as i128) % m as i128) as u64
}

// ===========================================================================
// Test scaffolding
// ===========================================================================

/// Deterministic LCG, so every failure is reproducible.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
}

/// Production main primes at a reduced ring degree, so the `O(N^2)` bigint
/// oracle stays runnable while the arithmetic stays production-shaped.
fn small_ring_config(primes: Vec<u64>, n: usize) -> FHEConfig {
    let q = primes[0];
    FHEConfig {
        n,
        primes,
        q,
        t: 65537,
        eta: 3,
        security_bits: 80,
        name: "wr1_exact_mul_oracle_ring",
    }
}

/// Build an `RNSCiphertext` directly from chosen centered integer
/// coefficients, bypassing encryption. Used by the tensor gates so the operand
/// corners (zero, one, +-1, half-Q neighbours, extremes) are reachable exactly.
fn ciphertext_from_centered(
    ctx: &RNSFHEContext,
    c0: &[Big],
    c1: &[Big],
    oracle: &BigOracle,
) -> RNSCiphertext {
    let build = |coeffs: &[Big]| {
        let limbs: Vec<Vec<u64>> = ctx
            .config
            .primes
            .iter()
            .map(|&p| coeffs.iter().map(|c| c.rem_u64(p)).collect())
            .collect();
        ctx.to_montgomery_form(&RNSPolynomial { limbs, n: ctx.n })
    };
    let _ = oracle;
    RNSCiphertext {
        c0: build(c0),
        c1: build(c1),
        num_primes: ctx.config.primes.len(),
    }
}

/// The four named production chains (`secure_128` and `secure_128_deep` are the
/// same tuple since the 2026-08-26 re-cut, and both are listed on purpose so a
/// future divergence is caught).
fn named_configs() -> Vec<(&'static str, FHEConfig)> {
    vec![
        ("secure_128", SecureConfig::secure_128().into_config()),
        (
            "secure_128_deep",
            SecureConfig::secure_128_deep().into_config(),
        ),
        ("secure_192", SecureConfig::secure_192().into_config()),
        ("secure_256", SecureConfig::secure_256().into_config()),
    ]
}

// ===========================================================================
// G2/§B — plan and certificates
// ===========================================================================

/// The plan's auxiliary-lane selection must reproduce the integer oracle's
/// certified minimums (`scripts/verify_wr1_transient_exact.py`), and must do so
/// by recomputing the certificate from the live config, not by consulting a
/// table.
///
/// This is also where the `N/4` -> `N/2` operand-bound deviation is pinned: the
/// stricter bound costs one required bit and **zero** extra lanes.
#[test]
fn aux_lane_counts_match_the_integer_oracle() {
    // (config, aux lanes the oracle certifies for the tuple actually shipped)
    // The oracle's own `secure_128` row uses the retired 3-prime chain; the
    // shipped `secure_128` is the 4-prime tuple, i.e. the oracle's
    // `secure_128_deep` row.
    let expected: Vec<(&str, usize, u32)> = vec![
        ("secure_128", 5, 157),
        ("secure_128_deep", 5, 157),
        ("secure_192", 6, 188),
        ("secure_256", 7, 220),
    ];
    for ((name, cfg), (ename, lanes, aux_bits)) in named_configs().into_iter().zip(expected) {
        assert_eq!(name, ename);
        let plan = ExactMulPlan::new(&cfg.primes, cfg.n, cfg.t).expect("plan");
        let cert = plan.certificate();
        assert_eq!(cert.aux_lanes, lanes, "{name}: auxiliary lane count");
        assert_eq!(cert.aux_bits, aux_bits, "{name}: A bit length");
        assert!(
            cert.aux_bits > cert.required_bits,
            "{name}: A ({}) must exceed 2*s_mult*Q ({})",
            cert.aux_bits,
            cert.required_bits
        );
        assert_eq!(cert.x_bound_over_q_sq, cfg.n as u64 / 2);

        // The N/4 bound the doc states selects the same lanes, one bit lower.
        let n4 = ExactMulPlan::with_operand_bound(&cfg.primes, cfg.n, cfg.t, cfg.n as u64 / 4)
            .expect("N/4 plan");
        assert_eq!(
            n4.certificate().aux_lanes,
            cert.aux_lanes,
            "{name}: the N/2 bound must not cost an auxiliary lane"
        );
        assert_eq!(
            n4.certificate().required_bits + 1,
            cert.required_bits,
            "{name}: N/2 must be exactly one bit above N/4"
        );

        println!(
            "{name}: N={} mainlanes={} log2(Q)={} auxlanes={} log2(A)={} required={} \
             s_mult={} base_bits={} digits={:?}",
            cert.ring_degree,
            cfg.primes.len(),
            cert.q_bits,
            cert.aux_lanes,
            cert.aux_bits,
            cert.required_bits,
            cert.shift_multiplier,
            cert.base_bits,
            cert.digits_per_lane
        );
    }
}

/// Every selected auxiliary lane must be coprime to every main lane and
/// negacyclic-NTT compatible at the config's `N`, and none of them may divide
/// `Q`.
#[test]
fn auxiliary_basis_certificates_hold_for_named_configs() {
    for (name, cfg) in named_configs() {
        let plan = ExactMulPlan::new(&cfg.primes, cfg.n, cfg.t).expect("plan");
        let two_n = 2 * cfg.n as u64;
        for &a in plan.auxiliary_basis() {
            assert_eq!((a - 1) % two_n, 0, "{name}: aux {a} not NTT-compatible");
            for &q in &cfg.primes {
                let mut x = a;
                let mut y = q;
                while y != 0 {
                    let r = x % y;
                    x = y;
                    y = r;
                }
                assert_eq!(x, 1, "{name}: aux {a} shares a factor with main {q}");
            }
        }
    }
}

/// A capacity shortfall must be a typed refusal, never a silently-wrong
/// kernel.
///
/// Existing named tuples keep their narrow auxiliary bases, wider tuples
/// use the new pool, and a genuine excess still fails before allocation.
#[test]
fn insufficient_auxiliary_capacity_is_a_typed_refusal() {
    let cfg = SecureConfig::secure_256().into_config();

    // The shipped chain is satisfiable by the 10-prime pool.
    let ok = ExactMulPlan::new(&cfg.primes, cfg.n, cfg.t).expect("real chain is satisfiable");
    assert_eq!(ok.certificate().aux_lanes, 7);

    // Four more distinct primes, coprime to the pool, push log2(Q) from 175 to
    // ~294; with s_mult ~ 2^29 the requirement passes the pool's ~315 bits.
    let mut wider = cfg.primes.clone();
    wider.extend_from_slice(&[1004535809, 1224736769, 377487361, 645922817]);
    let wide = ExactMulPlan::new(&wider, cfg.n, cfg.t).expect("wide fallback extends old pool");
    assert!(wide.certificate().aux_bits > 315);
    assert!(wide.auxiliary_basis().iter().all(|&a| a > (1u64 << 60)));

    // Sixteen distinct 61-bit primes still fit the bounded main accumulator,
    // but the genuine required capacity exceeds the 976-bit auxiliary pool.
    let mut over_capacity = Vec::new();
    let mut candidate = (1u64 << 60) + 1;
    while over_capacity.len() < 16 {
        if crate::params::primes::is_prime(candidate) {
            over_capacity.push(candidate);
        }
        candidate += 65536;
    }
    match ExactMulPlan::new(&over_capacity, 32768, 4295098369) {
        Err(ExactMulError::AuxiliaryBasisUnavailable {
            required_bits,
            pool_bits,
            pool_lanes,
        }) => {
            assert!(pool_bits < required_bits);
            assert_eq!(pool_bits, 976);
            assert_eq!(pool_lanes, 16);
        }
        other => panic!("expected true AuxiliaryBasisUnavailable, got {other:?}"),
    }
    assert!(matches!(
        ExactMulPlan::new(&vec![u64::MAX; 17], 32768, 4295098369),
        Err(ExactMulError::AccumulatorOverCapacity {
            stage: "main product"
        })
    ));

    // The full-bound CRAM high tray needs a shift multiplier wider than u64.
    // Its certified product still fits the native-degree transient pool.
    let high_t = 4_613_656_451_714_285_580;
    let high_primes = [
        9_223_372_036_853_661_697,
        9_223_372_036_853_235_713,
        9_223_372_036_852_744_193,
    ];
    let high_t_plan = ExactMulPlan::new(&high_primes, 16_384, high_t)
        .expect("native full-bound tray exact-multiply plan");
    let high_t_certificate = high_t_plan.certificate();
    assert!(high_t_certificate.shift_multiplier > u64::MAX as u128);
    assert!(high_t_certificate.aux_bits > high_t_certificate.required_bits);
    assert_eq!(high_t_certificate.ring_degree, 16_384);
    println!(
        "full-bound native plan: N={}, high_t={}, shift_bits={}, aux_lanes={}, aux_bits={}, required_bits={}",
        high_t_certificate.ring_degree,
        high_t_certificate.t,
        128 - high_t_certificate.shift_multiplier.leading_zeros(),
        high_t_certificate.aux_lanes,
        high_t_certificate.aux_bits,
        high_t_certificate.required_bits,
    );
}

/// NTT-compatible 650-bit candidate with Q = 1 mod 65537^2. Arithmetic
/// admission here is separate from the public-refresh security/noise gates.
const WIDE_TEST_MAIN: [u64; 13] = [
    998244353,
    985661441,
    754974721,
    469762049,
    576460752301785089,
    576460752301391873,
    576460752300015617,
    576460752298835969,
    576460752298180609,
    576460752293134337,
    576460752291954689,
    576460752290775041,
    575870995836829697,
];

#[test]
fn wide_auxiliary_catalog_ntt_matches_schoolbook_in_every_lane() {
    let n = 16;
    let mut rng = Lcg(0x61_1024);
    for q in WIDE_AUXILIARY_PRIMES {
        assert!(crate::params::primes::is_prime(q));
        assert_eq!((q - 1) % 65536, 0);
        let engine = NTTEngine::new(q, n);
        let a: Vec<u64> = (0..n)
            .map(|i| if i % 3 == 0 { q - 1 } else { rng.next() % q })
            .collect();
        let b: Vec<u64> = (0..n)
            .map(|i| if i % 2 == 0 { q - 1 } else { rng.next() % q })
            .collect();
        let mut want = vec![0u64; n];
        for (i, &x) in a.iter().enumerate() {
            for (j, &y) in b.iter().enumerate() {
                let term = x as u128 * y as u128 % q as u128;
                let index = (i + j) % n;
                let signed = if i + j < n {
                    term
                } else {
                    (q as u128 - term) % q as u128
                };
                want[index] = ((want[index] as u128 + signed) % q as u128) as u64;
            }
        }
        assert_eq!(engine.multiply(&a, &b), want, "auxiliary prime {q}");
    }
}

#[test]
fn wide_native_plans_prove_exact_capacity_for_both_plaintext_trays() {
    for t in [65537, 4295098369] {
        let plan = ExactMulPlan::new_with_gadget_base_bits(&WIDE_TEST_MAIN, 32768, t, 30)
            .expect("checked native wide plan");
        let oracle = BigOracle::new(&WIDE_TEST_MAIN, 32768, t);
        let required = oracle.q.mul(&Big::from_u64(32768 * t + 2));
        let aux = plan
            .auxiliary_basis()
            .iter()
            .fold(Big::from_u64(1), |p, &a| {
                assert!(crate::params::primes::is_prime(a));
                assert_eq!((a - 1) % 65536, 0);
                p.mul(&Big::from_u64(a))
            });
        assert_eq!(oracle.q.bit_length(), 650);
        assert_eq!(oracle.q.rem_u64(4295098369), 1);
        assert_eq!(plan.certificate().q_bits as usize, oracle.q.bit_length());
        assert_eq!(
            plan.certificate().required_bits as usize,
            required.bit_length()
        );
        assert_eq!(plan.certificate().aux_bits as usize, aux.bit_length());
        assert_eq!(
            Big::cmp_mag(&aux.mag, &required.mag),
            std::cmp::Ordering::Greater
        );
        let last = *plan.auxiliary_basis().last().unwrap();
        let previous = aux.div_small_mag_exact(last);
        assert_ne!(
            Big::cmp_mag(&previous.mag, &required.mag),
            std::cmp::Ordering::Greater
        );
        assert_eq!(plan.certificate().base_bits, 30);
        println!("wide native exact plan: {:?}", plan.certificate());
    }
}

#[test]
fn explicit_gadget_radices_bind_keys_and_keep_exact_multiplication() {
    let cfg = small_ring_config(vec![998244353, 985661441, 754974721, 469762049], 8);
    let ctx = RNSFHEContext::new(&cfg);
    let mut rng = ShadowHarvester::with_seed(0xB453_0030);
    let keys = ctx.generate_keys(&mut rng);
    let a = ctx.encrypt(7, &keys.public_key, &mut rng);
    let b = ctx.encrypt(3, &keys.public_key, &mut rng);
    let default = ctx.try_exact_evaluator().unwrap();
    let default_key = default.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);
    assert_eq!(default_key.base_bits, 10);
    for bits in [2, 30] {
        let ev = ExactMulEvaluator::new_with_gadget_base_bits(&ctx, bits).unwrap();
        let key = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);
        assert_eq!(key.base_bits, bits);
        let tensor = ev.try_mul_no_relin_exact(&a, &b).unwrap();
        assert!(matches!(
            ev.relinearize_tensor(&tensor, &default_key),
            Err(ExactMulError::GadgetKeyShape {
                what: "base_bits",
                ..
            })
        ));
        let product = ev.relinearize_tensor(&tensor, &key).unwrap();
        let clear = ev.try_decrypt_exact(&product, &keys.secret_key).unwrap();
        assert_eq!(clear, 21);
    }
    for bits in [0, 31, 64, u32::MAX] {
        assert!(
            matches!(ExactMulPlan::new_with_gadget_base_bits(&cfg.primes, 8, cfg.t, bits),
            Err(ExactMulError::InvalidGadgetBaseBits { base_bits }) if base_bits == bits)
        );
    }
    for n in [0, 1, 3, usize::MAX] {
        assert!(matches!(
            ExactMulPlan::new(&cfg.primes, n, cfg.t),
            Err(ExactMulError::InvalidRingDegree { .. })
        ));
    }
}

#[test]
fn prepared_hybrid_worker_policy_preserves_sequential_feature() {
    // Cross the native scheduling threshold: small-ring tests always select
    // one worker and cannot detect a missing `sequential` feature check.
    let cfg = small_ring_config(vec![998244353, 985661441, 754974721, 469762049], 1024);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().unwrap();
    let mut rng = ShadowHarvester::with_seed(0x5E01_1024);
    let keys = ctx.generate_keys(&mut rng);
    let raw = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);
    let prepared = ev.prepare_hybrid_gadget_key(&raw).unwrap();
    if cfg!(feature = "sequential") {
        assert_eq!(
            prepared.workers, 1,
            "sequential must not spawn lane workers"
        );
    } else {
        assert_eq!(
            prepared.workers,
            std::thread::available_parallelism()
                .map_or(1, usize::from)
                .min(4)
        );
    }
    let a = ctx.encrypt(7, &keys.public_key, &mut rng);
    let b = ctx.encrypt(11, &keys.public_key, &mut rng);
    let expected = ev.try_mul_exact(&a, &b, &raw).unwrap();
    let actual = ev.try_mul_exact_prepared(&a, &b, &prepared).unwrap();
    assert_eq!(actual.c0.limbs, expected.c0.limbs);
    assert_eq!(actual.c1.limbs, expected.c1.limbs);
    assert_eq!(ev.try_decrypt_exact(&actual, &keys.secret_key).unwrap(), 77);
}

#[test]
fn prepared_hybrid_switch_is_bit_identical_across_radices_and_plaintext_trays() {
    let cfg = small_ring_config(WIDE_TEST_MAIN.to_vec(), 8);
    let ctx = RNSFHEContext::new(&cfg);
    let mut high_cfg = cfg.clone();
    high_cfg.t = 4295098369;
    let high = RNSFHEContext::new(&high_cfg);
    let mut rng = ShadowHarvester::with_seed(0xCAC4_E650);
    let keys = ctx.generate_keys(&mut rng);
    let mut lcg = Lcg(0xB453_2130);
    for bits in [2, 10, 30] {
        let ev = ExactMulEvaluator::new_with_gadget_base_bits(&ctx, bits).unwrap();
        let raw = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);
        let prepared = ev.prepare_hybrid_gadget_key(&raw).unwrap();
        let terms: usize = raw.digits_per_lane.iter().sum();
        assert_eq!(
            prepared.coefficient_storage_bytes(),
            (2 * terms + 2) * cfg.primes.len() * cfg.n * 8
        );
        for corner in 0..4 {
            let mut poly = || RNSPolynomial {
                limbs: cfg
                    .primes
                    .iter()
                    .map(|&q| {
                        (0..cfg.n)
                            .map(|_| match corner {
                                0 => 0,
                                1 => q - 1,
                                2 => q / 2,
                                _ => lcg.next() % q,
                            })
                            .collect()
                    })
                    .collect(),
                n: cfg.n,
            };
            let tensor = ExactTensor3 {
                e0: poly(),
                e1: poly(),
                e2: poly(),
                num_primes: cfg.primes.len(),
            };
            let expected = ev.relinearize_tensor(&tensor, &raw).unwrap();
            let actual = ev.relinearize_tensor_prepared(&tensor, &prepared).unwrap();
            // Request both schedules even on the reduced ring, where the
            // public path defaults to one worker. The sequential feature
            // takes precedence over an explicit multi-worker request.
            let serial = ev.hybrid_relinearize_prepared_with_workers(&tensor.e2, &prepared, 1);
            let parallel = ev.hybrid_relinearize_prepared_with_workers(&tensor.e2, &prepared, 4);
            assert_eq!(serial.0.limbs, parallel.0.limbs);
            assert_eq!(serial.1.limbs, parallel.1.limbs);
            assert_eq!(
                actual.c0.limbs, expected.c0.limbs,
                "radix={bits}, corner={corner}"
            );
            assert_eq!(
                actual.c1.limbs, expected.c1.limbs,
                "radix={bits}, corner={corner}"
            );
        }
        for view in [&ctx, &high] {
            let ev = ExactMulEvaluator::new_with_gadget_base_bits(view, bits).unwrap();
            let a = view.encrypt(7, &keys.public_key, &mut rng);
            let b = view.encrypt(11, &keys.public_key, &mut rng);
            let expected = ev.try_mul_exact(&a, &b, &raw).unwrap();
            let actual = ev.try_mul_exact_prepared(&a, &b, &prepared).unwrap();
            assert_eq!(actual.c0.limbs, expected.c0.limbs);
            assert_eq!(actual.c1.limbs, expected.c1.limbs);
            assert_eq!(ev.try_decrypt_exact(&actual, &keys.secret_key).unwrap(), 77);
        }
    }
}

#[test]
fn prepared_hybrid_key_refuses_malformed_input_and_foreign_plans() {
    let cfg = small_ring_config(vec![998244353, 985661441, 754974721, 469762049], 8);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().unwrap();
    let mut rng = ShadowHarvester::with_seed(0xCAC4_E000);
    let keys = ctx.generate_keys(&mut rng);
    let good = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);
    let mut malformed = good.clone();
    malformed.rlk[0][0].0.limbs[0].pop();
    assert!(matches!(
        ev.prepare_hybrid_gadget_key(&malformed),
        Err(ExactMulError::GadgetKeyShape {
            what: "key limb length",
            ..
        })
    ));
    let mut malformed = good.clone();
    malformed.rlk[0][0].1.limbs[0][0] = cfg.primes[0];
    assert!(matches!(
        ev.prepare_hybrid_gadget_key(&malformed),
        Err(ExactMulError::NonCanonicalMainResidue { .. })
    ));
    let prepared = ev.prepare_hybrid_gadget_key(&good).unwrap();
    let tensor = ExactTensor3 {
        e0: RNSPolynomial::zero(&ctx.rns),
        e1: RNSPolynomial::zero(&ctx.rns),
        e2: RNSPolynomial::zero(&ctx.rns),
        num_primes: cfg.primes.len(),
    };
    let radix = ExactMulEvaluator::new_with_gadget_base_bits(&ctx, 2).unwrap();
    assert!(matches!(
        radix.relinearize_tensor_prepared(&tensor, &prepared),
        Err(ExactMulError::PreparedGadgetPlanMismatch { what: "base_bits" })
    ));
    for (mut foreign, expected) in [(cfg.clone(), "main basis"), (cfg.clone(), "ring degree")] {
        if expected == "main basis" {
            foreign.primes.swap(0, 1);
            foreign.q = foreign.primes[0];
        } else {
            foreign.n *= 2;
        }
        let other = RNSFHEContext::new(&foreign);
        assert!(
            matches!(other.try_exact_evaluator().unwrap().relinearize_tensor_prepared(&tensor, &prepared),
            Err(ExactMulError::PreparedGadgetPlanMismatch { what }) if what == expected)
        );
    }
    let mut malformed = tensor;
    malformed.e2.limbs[0][0] = cfg.primes[0];
    assert!(matches!(
        ev.relinearize_tensor_prepared(&malformed, &prepared),
        Err(ExactMulError::NonCanonicalMainResidue { .. })
    ));
}

#[test]
#[ignore = "native N32768 Q650 transform-cache measurement; run explicitly"]
fn prepared_hybrid_native_timing_and_exact_equality() {
    let cfg = small_ring_config(WIDE_TEST_MAIN.to_vec(), 32768);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().unwrap();
    let mut rng = ShadowHarvester::with_seed(0x00CA_C4E3_2768);
    let keys = ctx.generate_keys(&mut rng);
    let start = std::time::Instant::now();
    let raw = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);
    println!(
        "native hybrid raw key generated: {} ns",
        start.elapsed().as_nanos()
    );
    let start = std::time::Instant::now();
    let prepared = ev.prepare_hybrid_gadget_key(&raw).unwrap();
    let prepare_ns = start.elapsed().as_nanos();
    println!("native hybrid prepared: {prepare_ns} ns");
    let mut lcg = Lcg(0x000C_AC4E);
    let tensor = ExactTensor3 {
        e0: RNSPolynomial::zero(&ctx.rns),
        e1: RNSPolynomial::zero(&ctx.rns),
        e2: RNSPolynomial {
            limbs: cfg
                .primes
                .iter()
                .map(|&q| (0..cfg.n).map(|_| lcg.next() % q).collect())
                .collect(),
            n: cfg.n,
        },
        num_primes: cfg.primes.len(),
    };
    let start = std::time::Instant::now();
    let expected = ev.relinearize_tensor(&tensor, &raw).unwrap();
    let raw_ns = start.elapsed().as_nanos();
    let start = std::time::Instant::now();
    let serial = ev.hybrid_relinearize_prepared_with_workers(&tensor.e2, &prepared, 1);
    let serial_ns = start.elapsed().as_nanos();
    let start = std::time::Instant::now();
    let actual = ev.relinearize_tensor_prepared(&tensor, &prepared).unwrap();
    let prepared_ns = start.elapsed().as_nanos();
    assert_eq!(actual.c0.limbs, expected.c0.limbs);
    assert_eq!(actual.c1.limbs, expected.c1.limbs);
    assert_eq!(actual.c0.limbs, serial.0.limbs);
    assert_eq!(actual.c1.limbs, serial.1.limbs);
    println!("prepared hybrid N32768/Q650/base10: workers={} key_bytes={} prepare_ns={prepare_ns} raw_ns={raw_ns} serial_ns={serial_ns} prepared_ns={prepared_ns}", prepared.workers, prepared.coefficient_storage_bytes());
}

#[test]
fn wide_exact_tensor_matches_independent_unbounded_integer_oracle() {
    let n = 8;
    for t in [65537, 4295098369] {
        let mut cfg = small_ring_config(WIDE_TEST_MAIN.to_vec(), n);
        cfg.t = t;
        let ctx = RNSFHEContext::new(&cfg);
        let ev = ctx.try_exact_evaluator().unwrap();
        let oracle = BigOracle::new(&cfg.primes, n, t);
        let corners = corner_coefficients(&oracle, n);
        let mut cases = vec![
            (
                corners[3].clone(),
                corners[4].clone(),
                corners[4].clone(),
                corners[3].clone(),
            ),
            (
                corners[7].clone(),
                corners[8].clone(),
                corners[8].clone(),
                corners[7].clone(),
            ),
        ];
        let mut rng = Lcg(0x1024_0650 ^ t);
        let draw = |rng: &mut Lcg| -> Vec<Big> {
            (0..n)
                .map(|_| {
                    let residues: Vec<u64> = cfg.primes.iter().map(|&p| rng.next() % p).collect();
                    oracle.center(&oracle.crt(&residues))
                })
                .collect()
        };
        for _ in 0..4 {
            cases.push((
                draw(&mut rng),
                draw(&mut rng),
                draw(&mut rng),
                draw(&mut rng),
            ));
        }
        let mut checks = 0;
        let mut above_1024 = 0;
        for (a0, a1, b0, b1) in cases {
            let a = ciphertext_from_centered(&ctx, &a0, &a1, &oracle);
            let b = ciphertext_from_centered(&ctx, &b0, &b1, &oracle);
            let got = ev.try_mul_no_relin_exact(&a, &b).unwrap();
            let d0 = oracle.negacyclic(&a0, &b0);
            let d1: Vec<Big> = oracle
                .negacyclic(&a0, &b1)
                .iter()
                .zip(oracle.negacyclic(&a1, &b0).iter())
                .map(|(x, y)| x.add(y))
                .collect();
            let d2 = oracle.negacyclic(&a1, &b1);
            for (expected, actual) in [(d0, &got.e0), (d1, &got.e1), (d2, &got.e2)] {
                for (index, x) in expected.iter().enumerate() {
                    above_1024 += usize::from(x.bit_length() > 1024);
                    let residues: Vec<u64> = actual.limbs.iter().map(|lane| lane[index]).collect();
                    assert_eq!(
                        residues,
                        oracle.residues(&oracle.scale_round(x)),
                        "t={t}, coefficient={index}"
                    );
                    checks += 1;
                }
            }
        }
        assert_eq!(checks, 144);
        assert!(
            above_1024 > 100,
            "must exercise tensors beyond the setup integer width"
        );
        println!("Q650 exact tensor: t={t}, checks={checks}, tensor coefficients above 1024 bits={above_1024}");
    }
}

// ===========================================================================
// G3 — exact `mul_no_relin` against the bigint oracle
// ===========================================================================

/// Structural operand corners for the tensor gate: zero, one, minus one,
/// half-`Q` neighbours, and both extremes of the centered range.
fn corner_coefficients(oracle: &BigOracle, n: usize) -> Vec<Vec<Big>> {
    let q = &oracle.q;
    let half = q.div_small_mag_exact(2); // (Q-1)/2, Q odd
    let one = Big::from_u64(1);
    let singles = vec![
        Big::zero(),
        one.clone(),
        one.negate(),
        half.clone(),
        half.negate(),
        half.sub(&one),
        half.sub(&one).negate(),
    ];
    let mut out = Vec::new();
    // Each corner as a constant polynomial.
    for s in &singles {
        out.push(vec![s.clone(); n]);
    }
    // A polynomial that mixes every corner, so cross terms are exercised.
    let mixed: Vec<Big> = (0..n).map(|k| singles[k % singles.len()].clone()).collect();
    out.push(mixed);
    // All-zero except the top coefficient, to exercise the negacyclic fold.
    let mut top = vec![Big::zero(); n];
    top[n - 1] = half.clone();
    out.push(top);
    out
}

/// **G3.** The degree-2 exact route must be bit-identical to the independent
/// bigint oracle on every one of `e0`, `e1`, `e2`, for every main lane and
/// every coefficient.
///
/// Covers `Delta^2 > Q` (every chain here has it), negative centered tensor
/// coefficients, rounding neighbourhoods and the largest declared operands.
#[test]
fn exact_tensor_is_bit_identical_to_the_bigint_oracle() {
    let ring_n = 16;
    let chains: Vec<Vec<u64>> = vec![
        vec![998244353, 985661441, 754974721, 469762049],
        vec![998244353, 985661441, 754974721, 469762049, 167772161],
        vec![
            998244353, 985661441, 754974721, 469762049, 167772161, 595591169,
        ],
    ];

    let mut total_checks = 0usize;
    let mut tally = RankPathTally::default();

    for primes in chains {
        let cfg = small_ring_config(primes.clone(), ring_n);
        let ctx = RNSFHEContext::new(&cfg);
        // Delta^2 > Q is the regime the legacy limb-local rescale cannot serve.
        assert_eq!(ctx.mul_route(), MulRoute::KElimDual);
        let ev = ctx.try_exact_evaluator().expect("evaluator");
        let oracle = BigOracle::new(&primes, ring_n, cfg.t);

        let corners = corner_coefficients(&oracle, ring_n);
        type ProductCase = (Vec<Big>, Vec<Big>, Vec<Big>, Vec<Big>);
        let mut cases: Vec<ProductCase> = Vec::new();
        // Structural corner pairs.
        for a0 in &corners {
            for b0 in corners.iter().take(4) {
                cases.push((a0.clone(), b0.clone(), b0.clone(), a0.clone()));
            }
        }
        // Seeded random full-range centered draws.
        let mut rng = Lcg(0x5EED_0F00 ^ primes.len() as u64);
        let draw = |rng: &mut Lcg| -> Vec<Big> {
            (0..ring_n)
                .map(|_| {
                    // Uniform in [0, Q) built limb by limb, then centered.
                    let residues: Vec<u64> = primes.iter().map(|&p| rng.next() % p).collect();
                    oracle.center(&oracle.crt(&residues))
                })
                .collect()
        };
        for _ in 0..24 {
            let a0 = draw(&mut rng);
            let a1 = draw(&mut rng);
            let b0 = draw(&mut rng);
            let b1 = draw(&mut rng);
            cases.push((a0, a1, b0, b1));
        }

        for (a0, a1, b0, b1) in cases {
            let ct_a = ciphertext_from_centered(&ctx, &a0, &a1, &oracle);
            let ct_b = ciphertext_from_centered(&ctx, &b0, &b1, &oracle);
            let (got, t) = ev
                .try_mul_no_relin_exact_observed(&ct_a, &ct_b)
                .expect("exact tensor");
            tally.certified += t.certified;
            tally.fallback += t.fallback;

            // Oracle: integer tensor of the centered lifts, then exact rescale.
            let d0 = oracle.negacyclic(&a0, &b0);
            let d1: Vec<Big> = oracle
                .negacyclic(&a0, &b1)
                .iter()
                .zip(oracle.negacyclic(&a1, &b0).iter())
                .map(|(x, y)| x.add(y))
                .collect();
            let d2 = oracle.negacyclic(&a1, &b1);

            for (component, (want_d, got_poly)) in [(d0, &got.e0), (d1, &got.e1), (d2, &got.e2)]
                .into_iter()
                .enumerate()
            {
                for (k, x) in want_d.iter().enumerate() {
                    // The declared operand bound must actually hold, checked
                    // exactly in integers: |Xc| <= (N/2) * Q^2.
                    let declared = Big::from_u64(ring_n as u64 / 2)
                        .mul(&oracle.q)
                        .mul(&oracle.q);
                    assert!(
                        Big::cmp_mag(&x.mag, &declared.mag) != std::cmp::Ordering::Greater,
                        "component {component} coeff {k}: |Xc| is {} bits, beyond \
                         the declared (N/2)*Q^2 = {} bits",
                        x.bit_length(),
                        declared.bit_length()
                    );
                    let want = oracle.residues(&oracle.scale_round(x));
                    let have: Vec<u64> = got_poly.limbs.iter().map(|l| l[k]).collect();
                    assert_eq!(
                        have, want,
                        "component {component}, coefficient {k}, chain {primes:?}"
                    );
                    total_checks += 1;
                }
            }
        }
    }

    assert!(total_checks > 5000, "gate ran only {total_checks} checks");
    assert!(
        tally.certified > 0,
        "certified fixed-point rank path never executed in the evaluator"
    );
    assert!(
        tally.fallback > 0,
        "exact fallback rank path never executed in the evaluator"
    );
    println!(
        "G3: {total_checks} exact coefficient/lane checks; rank paths \
         certified={} fallback={}",
        tally.certified, tally.fallback
    );
}

/// **G3, rounding ties.** `round(Xc * t / Q)` must use the half-up rule BFV
/// specifies, exactly, at the points where the choice is visible.
///
/// The tie points are reachable through the real evaluator, not just through
/// the kernel: with `ct_a = (x, 0)` and `ct_b = (1, 0)` the degree-2 tensor has
/// `d0[0] = x` exactly, so `x` can be placed on `Q*(2j+1)/(2t)` — where
/// `Xc*t/Q` is exactly `j + 1/2` — and on both of its neighbours.
#[test]
fn exact_rounding_ties_follow_the_bfv_half_up_rule() {
    let ring_n = 16;
    for primes in [
        vec![998244353u64, 985661441, 754974721, 469762049],
        vec![
            998244353u64,
            985661441,
            754974721,
            469762049,
            167772161,
            595591169,
        ],
    ] {
        let cfg = small_ring_config(primes.clone(), ring_n);
        let ctx = RNSFHEContext::new(&cfg);
        let ev = ctx.try_exact_evaluator().expect("evaluator");
        let oracle = BigOracle::new(&primes, ring_n, cfg.t);

        let t_big = Big::from_u64(cfg.t);
        let two_t = t_big.add(&t_big);
        let mut targets: Vec<Big> = Vec::new();
        for j in -6i128..=6 {
            // x = floor(Q*(2j+1) / (2t)) -- the exact half-way point.
            let numerator = oracle.q.mul(&Big::from_i128(2 * j + 1));
            // floor division by 2t, sign-aware.
            let base = {
                let a = Big {
                    neg: false,
                    mag: numerator.mag.clone(),
                };
                let (q_mag, _) = Big::divmod_small_mag(&a.mag, 2);
                let mut acc = Big {
                    neg: false,
                    mag: q_mag,
                };
                let (q2, _) = Big::divmod_small_mag(&acc.mag, cfg.t);
                acc = Big {
                    neg: false,
                    mag: q2,
                };
                if numerator.neg {
                    acc.negate()
                } else {
                    acc
                }
            };
            let _ = &two_t;
            for delta in [-1i128, 0, 1] {
                targets.push(base.add(&Big::from_i128(delta)));
            }
        }

        let one = vec![
            Big::from_u64(1),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
            Big::zero(),
        ];
        let zeros = vec![Big::zero(); ring_n];

        let mut checked = 0usize;
        for x in &targets {
            let mut a0 = vec![Big::zero(); ring_n];
            a0[0] = x.clone();
            let ct_a = ciphertext_from_centered(&ctx, &a0, &zeros, &oracle);
            let ct_b = ciphertext_from_centered(&ctx, &one, &zeros, &oracle);
            let got = ev.try_mul_no_relin_exact(&ct_a, &ct_b).expect("tensor");

            // d0[0] == x exactly, so e0[0] == round(x*t/Q).
            let want = oracle.residues(&oracle.scale_round(x));
            let have: Vec<u64> = got.e0.limbs.iter().map(|l| l[0]).collect();
            assert_eq!(have, want, "tie neighbourhood at x with chain {primes:?}");
            checked += 1;
        }
        assert_eq!(checked, targets.len());
        println!(
            "G3 ties: {} tie/neighbour points exact on a {}-lane chain",
            checked,
            primes.len()
        );
    }
}

/// Invariant 5, made non-vacuous. If the auxiliary residues were derived from
/// the *wrapped* mod-`Q` tensor instead of the centered inputs — the shortcut
/// this route deliberately does not take — the answers would differ. This test
/// computes both in the oracle and shows they disagree, so the centered lift is
/// load-bearing and not ceremony.
#[test]
fn oracle_rejects_the_wrapped_tensor_shortcut() {
    let ring_n = 8;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let cfg = small_ring_config(primes.clone(), ring_n);
    let oracle = BigOracle::new(&primes, ring_n, cfg.t);

    let mut rng = Lcg(0xC0FFEE);
    let draw = |rng: &mut Lcg| -> Vec<Big> {
        (0..ring_n)
            .map(|_| {
                let residues: Vec<u64> = primes.iter().map(|&p| rng.next() % p).collect();
                oracle.center(&oracle.crt(&residues))
            })
            .collect()
    };
    let a = draw(&mut rng);
    let b = draw(&mut rng);
    let exact = oracle.negacyclic(&a, &b);

    let mut disagreements = 0usize;
    for x in &exact {
        // What the shortcut would feed the kernel: the tensor coefficient
        // already reduced into [0, Q), i.e. with its true magnitude discarded.
        let wrapped = oracle.reduce(x);
        if oracle.residues(&oracle.scale_round(x)) != oracle.residues(&oracle.scale_round(&wrapped))
        {
            disagreements += 1;
        }
    }
    assert!(
        disagreements * 2 > ring_n,
        "the wrapped-tensor shortcut must disagree with the exact rescale on \
         most coefficients, got {disagreements}/{ring_n}"
    );
}

// ===========================================================================
// G4 — hybrid relinearization
// ===========================================================================

/// **G4.** The gadget key's message must be exactly `g_i * B^j * s^2` in RNS
/// form: `B^j * s^2` in lane `i`, zero everywhere else — verified against an
/// independently reconstructed CRT idempotent.
#[test]
fn hybrid_gadget_key_messages_are_the_crt_idempotent_images() {
    let ring_n = 16;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let cfg = small_ring_config(primes.clone(), ring_n);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x9E1_0001);
    let keys = ctx.generate_keys(&mut rng);
    let key = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

    // Recover the message as `rlk0 + rlk1 * s`, which equals
    // `g_i * B^j * s^2 - e`; the error is tiny, so lanes where the message must
    // be zero stay tiny and the target lane must match up to that error.
    let s2 = ctx.rns_poly_mul(&keys.secret_key.s, &keys.secret_key.s);
    let s2_std = ctx.convert_from_montgomery_form(&s2);
    let base = 1u64 << key.base_bits;

    for (i, &q_i) in primes.iter().enumerate() {
        let mut power = 1u64 % q_i;
        for j in 0..key.digits_per_lane[i] {
            let (rlk0, rlk1) = &key.rlk[i][j];
            let recovered = ctx.convert_from_montgomery_form(
                &rlk0.add(&ctx.rns_poly_mul(rlk1, &keys.secret_key.s), &ctx.rns),
            );
            for (h, &q_h) in primes.iter().enumerate() {
                for k in 0..ring_n {
                    let want = if h == i {
                        ((s2_std.limbs[i][k] as u128 * power as u128) % q_i as u128) as u64
                    } else {
                        0
                    };
                    // recovered = want - e, with |e| <= eta.
                    let diff = (recovered.limbs[h][k] + q_h - want % q_h) % q_h;
                    let centered = if diff > q_h / 2 { q_h - diff } else { diff };
                    assert!(
                        centered <= cfg.eta as u64,
                        "lane {i} digit {j} target lane {h} coeff {k}: message \
                         off by {centered}, more than the CBD error bound {}",
                        cfg.eta
                    );
                }
            }
            power = ((power as u128 * base as u128) % q_i as u128) as u64;
        }
    }
}

/// **G4.** Relinearization must reproduce `e2 * s^2` up to a small error, and
/// the folded degree-1 ciphertext must decrypt to the same inner value as the
/// degree-2 one. Checked against the bigint oracle, not against another
/// implementation of the same gadget.
#[test]
fn hybrid_relinearization_matches_the_bigint_oracle() {
    let ring_n = 16;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let cfg = small_ring_config(primes.clone(), ring_n);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let oracle = BigOracle::new(&primes, ring_n, cfg.t);
    let mut rng = ShadowHarvester::with_seed(0x9E1_0002);
    let keys = ctx.generate_keys(&mut rng);
    let key = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

    // A random degree-2 component in the main base.
    let mut lcg = Lcg(0xABCD_1234);
    let e2_limbs: Vec<Vec<u64>> = primes
        .iter()
        .map(|&p| (0..ring_n).map(|_| lcg.next() % p).collect())
        .collect();
    let e2 = RNSPolynomial {
        limbs: e2_limbs,
        n: ring_n,
    };
    let tensor = ExactTensor3 {
        e0: RNSPolynomial::zero(&ctx.rns),
        e1: RNSPolynomial::zero(&ctx.rns),
        e2: e2.clone(),
        num_primes: primes.len(),
    };
    let folded = ev.relinearize_tensor(&tensor, &key).expect("relin");

    // Oracle: r0 + r1*s must equal e2*s^2 mod Q, up to the gadget error.
    let inner = ctx.convert_from_montgomery_form(
        &folded
            .c0
            .add(&ctx.rns_poly_mul(&folded.c1, &keys.secret_key.s), &ctx.rns),
    );
    let s_std = ctx.convert_from_montgomery_form(&keys.secret_key.s);
    let s_coeffs = oracle.centered_from_residues(&s_std.limbs);
    let e2_coeffs = oracle.centered_from_residues(&e2.limbs);
    let s2 = oracle.negacyclic(&s_coeffs, &s_coeffs);
    let want = oracle.negacyclic(&e2_coeffs, &s2);
    let got = oracle.centered_from_residues(&inner.limbs);

    // Gadget error bound: sum over (lane, digit) of N * (B-1) * eta.
    let terms: usize = key.digits_per_lane.iter().sum();
    let bound = Big::from_i128(
        terms as i128 * ring_n as i128 * ((1i128 << key.base_bits) - 1) * cfg.eta as i128,
    );
    for (k, (g, w)) in got.iter().zip(want.iter()).enumerate() {
        // (g - w) mod Q, centered. `w` is a double convolution and reaches
        // ~N^2 * Q^3, so this must be a real reduction, not a subtract loop.
        let diff = oracle.reduce(&g.sub(w));
        let centered = oracle.center(&diff);
        let mag = Big {
            neg: false,
            mag: centered.mag.clone(),
        };
        assert!(
            Big::cmp_mag(&mag.mag, &bound.mag) != std::cmp::Ordering::Greater,
            "coefficient {k}: relinearization error {} bits exceeds the gadget \
             bound {} bits",
            mag.bit_length(),
            bound.bit_length()
        );
    }
}

/// Malformed gadget-key shapes are typed refusals, never silent truncation.
#[test]
fn malformed_gadget_key_shapes_are_refused() {
    let ring_n = 16;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let cfg = small_ring_config(primes.clone(), ring_n);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x9E1_0003);
    let keys = ctx.generate_keys(&mut rng);
    let good = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

    let tensor = ExactTensor3 {
        e0: RNSPolynomial::zero(&ctx.rns),
        e1: RNSPolynomial::zero(&ctx.rns),
        e2: RNSPolynomial::zero(&ctx.rns),
        num_primes: primes.len(),
    };
    ev.relinearize_tensor(&tensor, &good).expect("good key");

    let mut wrong_base = good.clone();
    wrong_base.base_bits = 16;
    assert!(matches!(
        ev.relinearize_tensor(&tensor, &wrong_base),
        Err(ExactMulError::GadgetKeyShape {
            what: "base_bits",
            ..
        })
    ));

    let mut dropped_lane = good.clone();
    dropped_lane.rlk.pop();
    assert!(matches!(
        ev.relinearize_tensor(&tensor, &dropped_lane),
        Err(ExactMulError::GadgetKeyShape {
            what: "lane count",
            ..
        })
    ));

    let mut dropped_digit = good.clone();
    dropped_digit.rlk[0].pop();
    assert!(matches!(
        ev.relinearize_tensor(&tensor, &dropped_digit),
        Err(ExactMulError::GadgetKeyShape {
            what: "digits in lane",
            ..
        })
    ));
}

/// F1: `relinearize_tensor` is a public entry point and can be called with a
/// hand-built `ExactTensor3` that never passed through
/// `try_mul_no_relin_exact`. Malformed shape or a non-canonical residue must
/// be a typed refusal, exactly like the ciphertext-input checks in
/// `malformed_ciphertext_shapes_are_refused`, never an index-out-of-bounds
/// panic or a silently truncated high digit.
/// Issue #85 item 4: `try_decrypt_exact` validated the ciphertext but not the
/// secret key, so a key limb shorter than `N` indexed out of bounds inside
/// the lane transform -- a panic through a fallible API. The key's shape
/// (public lengths only) is now a typed refusal.
#[test]
fn try_decrypt_exact_refuses_malformed_secret_key_shapes() {
    let ring_n = 16;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let cfg = small_ring_config(primes.clone(), ring_n);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x8504_0004);
    let keys = ctx.generate_keys(&mut rng);
    let ct = ctx.encrypt(7, &keys.public_key, &mut rng);
    assert_eq!(ev.try_decrypt_exact(&ct, &keys.secret_key), Ok(7));

    let mut short_limb = keys.secret_key.clone();
    short_limb.s.limbs[2].truncate(ring_n / 2);
    assert_eq!(
        ev.try_decrypt_exact(&ct, &short_limb),
        Err(ExactMulError::CiphertextShape {
            what: "secret key limb length",
            got: ring_n / 2,
            expected: ring_n,
        })
    );

    let mut empty_limb = keys.secret_key.clone();
    empty_limb.s.limbs[0].clear();
    assert!(ev.try_decrypt_exact(&ct, &empty_limb).is_err());

    let mut missing_lane = keys.secret_key.clone();
    missing_lane.s.limbs.pop();
    assert_eq!(
        ev.try_decrypt_exact(&ct, &missing_lane),
        Err(ExactMulError::CiphertextShape {
            what: "secret key limb count",
            got: primes.len() - 1,
            expected: primes.len(),
        })
    );

    let mut other_degree = keys.secret_key.clone();
    other_degree.s.n = ring_n * 2;
    assert_eq!(
        ev.try_decrypt_exact(&ct, &other_degree),
        Err(ExactMulError::CiphertextShape {
            what: "secret key ring degree",
            got: ring_n * 2,
            expected: ring_n,
        })
    );
}

#[test]
fn malformed_tensor_shapes_are_refused() {
    let ring_n = 16;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let cfg = small_ring_config(primes.clone(), ring_n);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x717E_0004);
    let keys = ctx.generate_keys(&mut rng);
    let key = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

    let good_tensor = ExactTensor3 {
        e0: RNSPolynomial::zero(&ctx.rns),
        e1: RNSPolynomial::zero(&ctx.rns),
        e2: RNSPolynomial::zero(&ctx.rns),
        num_primes: primes.len(),
    };
    ev.relinearize_tensor(&good_tensor, &key)
        .expect("well-formed tensor");

    // Counterexample 1: `e2` one lane short of the plan. Before the fix this
    // indexed `e2.limbs[3]` out of bounds inside `hybrid_relinearize`'s lane
    // loop and panicked instead of returning `Err`.
    let mut short_e2 = good_tensor.clone();
    short_e2.e2.limbs.pop();
    assert!(matches!(
        ev.relinearize_tensor(&short_e2, &key),
        Err(ExactMulError::CiphertextShape {
            what: "e2 limb count",
            got: 3,
            expected: 4,
        })
    ));

    // Counterexample 2: a non-canonical residue (`>= q_0`) in `e2`. Before
    // the fix this was silently decomposed into only its low
    // `digits_per_lane[0] * base_bits` bits by the shift/mask digit
    // extraction, contributing a wrong value to the folded `s^2` term
    // instead of being refused.
    let mut non_canonical_e2 = good_tensor.clone();
    non_canonical_e2.e2.limbs[0][0] = primes[0];
    assert!(matches!(
        ev.relinearize_tensor(&non_canonical_e2, &key),
        Err(ExactMulError::NonCanonicalMainResidue { lane: 0, .. })
    ));

    // A mismatched `num_primes` and a short `e0` are refused the same way.
    let mut bad_num_primes = good_tensor.clone();
    bad_num_primes.num_primes = primes.len() - 1;
    assert!(matches!(
        ev.relinearize_tensor(&bad_num_primes, &key),
        Err(ExactMulError::CiphertextShape {
            what: "tensor num_primes",
            ..
        })
    ));

    let mut short_e0 = good_tensor.clone();
    short_e0.e0.limbs.pop();
    assert!(matches!(
        ev.relinearize_tensor(&short_e0, &key),
        Err(ExactMulError::CiphertextShape {
            what: "e0 limb count",
            ..
        })
    ));
}

// ===========================================================================
// G5 — end-to-end public multiply on the named production configurations
// ===========================================================================

fn end_to_end_case(cfg: &FHEConfig, label: &str, pairs: &[(u64, u64)]) {
    let ctx = RNSFHEContext::new(cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x11_0000 ^ cfg.primes.len() as u64);
    let keys = ctx.generate_keys(&mut rng);
    let key = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

    for &(a, b) in pairs {
        let ct_a = ctx.encrypt(a, &keys.public_key, &mut rng);
        let ct_b = ctx.encrypt(b, &keys.public_key, &mut rng);

        // Round-trip first, so a decrypt failure is attributed correctly.
        assert_eq!(
            ev.try_decrypt_exact(&ct_a, &keys.secret_key)
                .expect("dec a"),
            a,
            "{label}: fresh ciphertext round-trip failed for {a}"
        );

        let prod = ev.try_mul_exact(&ct_a, &ct_b, &key).expect("exact mul");
        assert_eq!(prod.num_primes, cfg.primes.len());
        let got = ev.try_decrypt_exact(&prod, &keys.secret_key).expect("dec");
        let want = (a as u128 * b as u128 % cfg.t as u128) as u64;
        assert_eq!(got, want, "{label}: {a} * {b} mod t");
    }
}

/// **G5.** `keygen -> encrypt -> try_mul_exact -> decrypt` against exact
/// plaintext multiplication mod `t`, on the real named configurations at their
/// real `N`. No bootstrap or refresh anywhere (invariant 10).
#[test]
fn production_configs_end_to_end_secure_128() {
    let cfg = SecureConfig::secure_128().into_config();
    end_to_end_case(
        &cfg,
        "secure_128",
        &[(0, 0), (0, 5), (1, 1), (7, 7), (3, 5), (12345, 6789)],
    );
}

#[test]
fn production_configs_end_to_end_secure_128_deep() {
    let cfg = SecureConfig::secure_128_deep().into_config();
    end_to_end_case(&cfg, "secure_128_deep", &[(1, 1), (7, 7), (65536, 2)]);
}

#[test]
fn production_configs_end_to_end_secure_192() {
    let cfg = SecureConfig::secure_192().into_config();
    end_to_end_case(&cfg, "secure_192", &[(1, 1), (7, 7), (4321, 8765)]);
}

#[test]
fn production_configs_end_to_end_secure_256() {
    let cfg = SecureConfig::secure_256().into_config();
    end_to_end_case(&cfg, "secure_256", &[(1, 1), (7, 7), (4321, 8765)]);
}

/// Negative/centered plaintexts: `m > t/2` decodes to `m - t`, and the product
/// must still be exact mod `t`. This is the half of the BFV rule that a naive
/// implementation gets wrong.
#[test]
fn end_to_end_centered_plaintexts_secure_128() {
    let cfg = SecureConfig::secure_128().into_config();
    let t = cfg.t;
    end_to_end_case(
        &cfg,
        "secure_128 centered",
        &[
            (t - 1, t - 1),
            (t - 1, 2),
            (t - 2, t - 3),
            (t / 2 + 1, 2),
            (t / 2, 2),
        ],
    );
}

/// Seeded random plaintext pairs on the shipped `secure_128` chain.
#[test]
fn end_to_end_seeded_random_pairs_secure_128() {
    let cfg = SecureConfig::secure_128().into_config();
    let mut lcg = Lcg(0xD00D_5EED);
    let pairs: Vec<(u64, u64)> = (0..8)
        .map(|_| (lcg.next() % cfg.t, lcg.next() % cfg.t))
        .collect();
    end_to_end_case(&cfg, "secure_128 random", &pairs);
}

/// The exact decrypt must agree with the production single-RNS `decrypt` on a
/// chain where the latter is defined (`Q < 2^128`). This cross-checks the
/// small-value recovery against the existing reconstruction-based decoder.
#[test]
fn exact_decrypt_agrees_with_production_decrypt() {
    let cfg = FHEConfig::light_rns_insecure();
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x7115_9001);
    let keys = ctx.generate_keys(&mut rng);
    for m in [0u64, 1, 2, 7, 100, 1000, 65535, cfg.t - 1] {
        if m >= cfg.t {
            continue;
        }
        let ct = ctx.encrypt(m, &keys.public_key, &mut rng);
        let legacy = ctx.decrypt(&ct, &keys.secret_key);
        let exact = ev.try_decrypt_exact(&ct, &keys.secret_key).expect("exact");
        assert_eq!(legacy, m, "legacy decrypt round-trip");
        assert_eq!(exact, m, "exact decrypt round-trip");
        assert_eq!(legacy, exact, "the two decoders must agree");
    }
}

// ===========================================================================
// G6 — repeated multiplication to the noise limit
// ===========================================================================

/// **G6.** Measure the exact repeated-square depth with no refresh. A wrong
/// plaintext *before* the reported boundary would be a WR-1 failure; this test
/// asserts depth 1 unconditionally and reports where correctness actually ends.
#[test]
fn repeated_squaring_depth_is_measured_not_assumed() {
    for (name, cfg) in named_configs() {
        if name == "secure_128_deep" {
            continue; // same tuple as secure_128
        }
        let ctx = RNSFHEContext::new(&cfg);
        let ev = ctx.try_exact_evaluator().expect("evaluator");
        let mut rng = ShadowHarvester::with_seed(0x5EED_D3B7);
        let keys = ctx.generate_keys(&mut rng);
        let key = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

        const MAX_ROUNDS: usize = 12;
        let start = 3u64;
        let mut ct = ctx.encrypt(start, &keys.public_key, &mut rng);
        let mut want = start;
        let mut depth = 0usize;
        let mut stop = "reached the round cap";
        for _ in 0..MAX_ROUNDS {
            let next = match ev.try_mul_exact(&ct, &ct, &key) {
                Ok(c) => c,
                Err(_) => {
                    stop = "route refused (typed error)";
                    break;
                }
            };
            want = (want as u128 * want as u128 % cfg.t as u128) as u64;
            match ev.try_decrypt_exact(&next, &keys.secret_key) {
                Ok(got) if got == want => {
                    depth += 1;
                    ct = next;
                }
                Ok(_) => {
                    stop = "wrong plaintext (noise limit)";
                    break;
                }
                Err(_) => {
                    stop = "decrypt refused (typed error)";
                    break;
                }
            }
        }
        println!("G6 {name}: exact repeated-square depth without refresh = {depth} ({stop})");
        assert!(
            depth >= 1,
            "{name}: the exact route must reach at least depth 1, got {depth}"
        );
    }
}

/// Raw integer stage timings for the WR-1 §H evidence section.
///
/// Medians of five rounds, reported in **nanoseconds as integers** — §H forbids
/// percentages derived through floating-point math, so nothing here divides.
/// `mul_dual_public` is timed alongside for scale only; no assertion is made
/// about it.
///
/// ```text
/// cargo test -p nine65 --lib --release -- \
///     exact_route_stage_timings_integer_nanoseconds --ignored --nocapture
/// ```
#[test]
#[ignore = "DIAGNOSTIC: prints raw integer stage timings for the WR-1 evidence section"]
fn exact_route_stage_timings_integer_nanoseconds() {
    use std::time::Instant;

    fn median(mut v: Vec<u128>) -> u128 {
        v.sort_unstable();
        v[v.len() / 2]
    }

    const ROUNDS: usize = 5;
    for (name, cfg) in named_configs() {
        if name == "secure_128_deep" {
            continue;
        }
        let ctx = RNSFHEContext::new(&cfg);
        let ev = ctx.try_exact_evaluator().expect("evaluator");
        let mut rng = ShadowHarvester::with_seed(0x0071_4111);
        let keys = ctx.generate_keys(&mut rng);
        let gkey = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);
        let a = ctx.encrypt(7, &keys.public_key, &mut rng);
        let b = ctx.encrypt(6, &keys.public_key, &mut rng);

        let mut tensor_ns = Vec::new();
        let mut relin_ns = Vec::new();
        let mut full_ns = Vec::new();
        let mut decrypt_ns = Vec::new();
        for _ in 0..ROUNDS {
            let t0 = Instant::now();
            let tensor = ev.try_mul_no_relin_exact(&a, &b).expect("tensor");
            tensor_ns.push(t0.elapsed().as_nanos());

            let t1 = Instant::now();
            let folded = ev.relinearize_tensor(&tensor, &gkey).expect("relin");
            relin_ns.push(t1.elapsed().as_nanos());

            let t2 = Instant::now();
            let prod = ev.try_mul_exact(&a, &b, &gkey).expect("mul");
            full_ns.push(t2.elapsed().as_nanos());

            let t3 = Instant::now();
            let m = ev.try_decrypt_exact(&prod, &keys.secret_key).expect("dec");
            decrypt_ns.push(t3.elapsed().as_nanos());
            assert_eq!(m, 42, "timing round must also be correct");
            let _ = folded;
        }

        // Same-shape dual-RNS reference, for scale only.
        let mut rng = ShadowHarvester::with_seed(0x0071_4111);
        let dual_keys = ctx.generate_keys_dual_full(&mut rng);
        let da = ctx.encrypt_dual(7, &dual_keys.public_key, &mut rng);
        let db = ctx.encrypt_dual(6, &dual_keys.public_key, &mut rng);
        let mut dual_ns = Vec::new();
        for _ in 0..ROUNDS {
            let t = Instant::now();
            let _ = ctx.mul_dual_public(&da, &db, &dual_keys.eval_key);
            dual_ns.push(t.elapsed().as_nanos());
        }

        println!(
            "TIMING {name} (median of {ROUNDS}, integer ns): \
             tensor+scale_round={} relin={} full_mul={} decrypt={} \
             | reference mul_dual_public={}",
            median(tensor_ns),
            median(relin_ns),
            median(full_ns),
            median(decrypt_ns),
            median(dual_ns)
        );
    }
}

/// Depth comparison between the WR-1 exact route and the existing production
/// `mul_dual_public`, on the same configurations and the same starting value.
///
/// `#[ignore]`d, and **assertion-free about the dual route**: it reads
/// `mul_dual_public` only to produce a comparable number for the PR evidence
/// section. WR-1 does not modify that path, and a regression there must not
/// fail a WR-1 gate. Run explicitly:
///
/// ```text
/// cargo test -p nine65 --lib --release -- \
///     exact_vs_dual_public_repeated_square_depth --ignored --nocapture
/// ```
#[test]
#[ignore = "DIAGNOSTIC: prints a depth comparison for the WR-1 evidence section; asserts nothing about the dual-RNS route"]
fn exact_vs_dual_public_repeated_square_depth() {
    const MAX_ROUNDS: usize = 12;
    for (name, cfg) in named_configs() {
        if name == "secure_128_deep" {
            continue; // same tuple as secure_128
        }
        let ctx = RNSFHEContext::new(&cfg);

        // WR-1 exact route, main-Q only.
        let ev = ctx.try_exact_evaluator().expect("evaluator");
        let mut rng = ShadowHarvester::with_seed(0x00C0_1234);
        let keys = ctx.generate_keys(&mut rng);
        let gkey = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);
        let mut ct = ctx.encrypt(3, &keys.public_key, &mut rng);
        let mut want = 3u64;
        let mut exact_depth = 0usize;
        for _ in 0..MAX_ROUNDS {
            let Ok(next) = ev.try_mul_exact(&ct, &ct, &gkey) else {
                break;
            };
            want = (want as u128 * want as u128 % cfg.t as u128) as u64;
            match ev.try_decrypt_exact(&next, &keys.secret_key) {
                Ok(got) if got == want => {
                    exact_depth += 1;
                    ct = next;
                }
                _ => break,
            }
        }

        // Existing dual-RNS public multiply, same start value and round cap.
        let mut rng = ShadowHarvester::with_seed(0x00C0_1234);
        let dual_keys = ctx.generate_keys_dual_full(&mut rng);
        let mut dct = ctx.encrypt_dual(3, &dual_keys.public_key, &mut rng);
        let mut dwant = 3u64;
        let mut dual_depth = 0usize;
        for _ in 0..MAX_ROUNDS {
            let Ok(next) = ctx.mul_dual_public(&dct, &dct, &dual_keys.eval_key) else {
                break;
            };
            dwant = (dwant as u128 * dwant as u128 % cfg.t as u128) as u64;
            match ctx.try_decrypt_dual(&next, &dual_keys.secret_key) {
                Ok(got) if got == dwant => {
                    dual_depth += 1;
                    dct = next;
                }
                _ => break,
            }
        }

        println!(
            "DEPTH {name}: WR-1 exact (main-Q only) = {exact_depth}; \
             existing mul_dual_public (main + serialized anchor) = {dual_depth}"
        );
    }
}

// ===========================================================================
// G7 — WIRE-Q
// ===========================================================================

/// **G7.** The exact route's output has exactly the shape `encrypt` produces:
/// same lane count, same ring degree, same limb lengths, canonical residues in
/// the published main lanes only. There is no auxiliary field to inspect
/// because there is no auxiliary field at all.
#[test]
fn wire_q_output_shape_is_identical_to_a_fresh_ciphertext() {
    let cfg = SecureConfig::secure_128().into_config();
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x717E_0001);
    let keys = ctx.generate_keys(&mut rng);
    let key = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

    let fresh = ctx.encrypt(7, &keys.public_key, &mut rng);
    let ct_b = ctx.encrypt(6, &keys.public_key, &mut rng);
    let prod = ev.try_mul_exact(&fresh, &ct_b, &key).expect("exact mul");

    assert_eq!(prod.num_primes, fresh.num_primes);
    assert_eq!(prod.c0.limbs.len(), fresh.c0.limbs.len());
    assert_eq!(prod.c1.limbs.len(), fresh.c1.limbs.len());
    assert_eq!(prod.c0.n, fresh.c0.n);
    assert_eq!(prod.c1.n, fresh.c1.n);
    for poly in [&prod.c0, &prod.c1] {
        assert_eq!(poly.limbs.len(), cfg.primes.len());
        for (limb, &q) in poly.limbs.iter().zip(cfg.primes.iter()) {
            assert_eq!(limb.len(), cfg.n);
            assert!(limb.iter().all(|&r| r < q), "residue outside its lane");
        }
    }

    // The output ciphertext validates against the ordinary contract.
    prod.validate(cfg.n, cfg.primes.len()).expect("valid ct");

    // Every published lane divides Q; none of the transient auxiliary lanes
    // appears anywhere in the emitted artifact.
    let aux = ev.plan().auxiliary_basis().to_vec();
    for &a in &aux {
        assert!(
            !cfg.primes.contains(&a),
            "auxiliary lane {a} must not be a published main lane"
        );
    }
    assert_eq!(prod.c0.limbs.len(), cfg.primes.len());
}

/// **G7.** The hybrid gadget key is main-`Q` only: one `RNSPolynomial` pair per
/// (lane, digit), each with exactly the published lane count, canonical
/// residues, and no auxiliary field.
#[test]
fn wire_q_gadget_key_carries_only_main_lanes() {
    let ring_n = 16;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let cfg = small_ring_config(primes.clone(), ring_n);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x717E_0002);
    let keys = ctx.generate_keys(&mut rng);
    let key = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

    assert_eq!(key.rlk.len(), primes.len());
    for per_lane in &key.rlk {
        for (rlk0, rlk1) in per_lane {
            for poly in [rlk0, rlk1] {
                assert_eq!(poly.limbs.len(), primes.len());
                assert_eq!(poly.n, ring_n);
                for (limb, &q) in poly.limbs.iter().zip(primes.iter()) {
                    assert_eq!(limb.len(), ring_n);
                    assert!(limb.iter().all(|&r| r < q));
                }
            }
        }
    }
    for &a in ev.plan().auxiliary_basis() {
        assert!(!primes.contains(&a));
    }
}

/// Structural shape refusals on the input side.
#[test]
fn malformed_ciphertext_shapes_are_refused() {
    let ring_n = 16;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let cfg = small_ring_config(primes.clone(), ring_n);
    let ctx = RNSFHEContext::new(&cfg);
    let ev = ctx.try_exact_evaluator().expect("evaluator");
    let mut rng = ShadowHarvester::with_seed(0x717E_0003);
    let keys = ctx.generate_keys(&mut rng);
    let good = ctx.encrypt(3, &keys.public_key, &mut rng);

    let mut bad = good.clone();
    bad.num_primes = primes.len() - 1;
    assert!(matches!(
        ev.try_mul_no_relin_exact(&bad, &good),
        Err(ExactMulError::CiphertextShape {
            what: "num_primes",
            ..
        })
    ));

    let mut bad = good.clone();
    bad.c0.limbs.pop();
    assert!(matches!(
        ev.try_mul_no_relin_exact(&bad, &good),
        Err(ExactMulError::CiphertextShape {
            what: "limb count",
            ..
        })
    ));

    let mut bad = good.clone();
    bad.c0.limbs[0][0] = primes[0]; // not canonical
    assert!(matches!(
        ev.try_mul_no_relin_exact(&bad, &good),
        Err(ExactMulError::NonCanonicalMainResidue { lane: 0, .. })
    ));
}

/// The legacy fail-closed guard on `RNSFHEContext::mul` is untouched
/// (invariant 9): the exact route did not make the approximate one reachable.
#[test]
#[should_panic(expected = "RNSFHEContext::mul is unavailable")]
fn legacy_mul_guard_is_still_fail_closed() {
    let cfg = FHEConfig::light_rns_insecure();
    let ctx = RNSFHEContext::new(&cfg);
    assert_eq!(ctx.mul_route(), MulRoute::KElimDual);
    let mut rng = ShadowHarvester::with_seed(0x7115_0002);
    let keys = ctx.generate_keys(&mut rng);
    let a = ctx.encrypt(1, &keys.public_key, &mut rng);
    let b = ctx.encrypt(1, &keys.public_key, &mut rng);
    let _ = ctx.mul(&a, &b, &keys.eval_key);
}

/// `mul_route()` must not start returning the exact route: WR-1 is explicitly
/// constructed, never auto-selected.
#[test]
fn exact_route_is_never_auto_selected() {
    for (_, cfg) in named_configs() {
        let ctx = RNSFHEContext::new(&cfg);
        assert_ne!(ctx.mul_route(), MulRoute::DerivedTransientExact);
        assert_eq!(
            ctx.try_exact_evaluator().expect("evaluator").route(),
            MulRoute::DerivedTransientExact
        );
    }
    let ctx = RNSFHEContext::new(&FHEConfig::light_rns_insecure());
    assert_ne!(ctx.mul_route(), MulRoute::DerivedTransientExact);
}

/// Named exact-multiply door on a reduced ring.
///
/// `mul_route` stays off this path. The witness is
/// `try_exact_evaluator`: main-lane output, exact `1×1` and `7×7`, no
/// refresh. The production-`N` cases are `production_configs_end_to_end_*`.
#[test]
fn named_exact_mul_door_small_ring() {
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let n_primes = primes.len();
    let cfg = small_ring_config(primes, 16);
    let ctx = RNSFHEContext::new(&cfg);
    assert_ne!(ctx.mul_route(), MulRoute::DerivedTransientExact);

    let ev = ctx.try_exact_evaluator().expect("exact evaluator");
    assert_eq!(ev.route(), MulRoute::DerivedTransientExact);

    let mut rng = ShadowHarvester::with_seed(0x0E0A_0001);
    let keys = ctx.generate_keys(&mut rng);
    let gadget = ev.generate_hybrid_gadget_key_with_rng(&keys.secret_key, &mut rng);

    for (a, b) in [(1u64, 1u64), (7, 7), (3, 5)] {
        let ct_a = ctx.encrypt(a, &keys.public_key, &mut rng);
        let ct_b = ctx.encrypt(b, &keys.public_key, &mut rng);
        let prod = ev.try_mul_exact(&ct_a, &ct_b, &gadget).expect("exact mul");
        assert_eq!(prod.num_primes, n_primes, "output stays on the main lanes");
        let got = ev
            .try_decrypt_exact(&prod, &keys.secret_key)
            .expect("decrypt");
        let want = (a as u128 * b as u128 % cfg.t as u128) as u64;
        assert_eq!(got, want, "{a} * {b}");
    }
}

// ===========================================================================
// Security prerequisite — full-width uniform key sampling
// ===========================================================================

/// The single-RNS `a` sampler must range over `[0, Q)`, not over `[0, 2^64)`
/// reduced into every lane.
///
/// Non-vacuous by construction: with a one-`u64`-per-coefficient draw, every
/// lane's residue is a function of the SAME 64-bit value, so across `n`
/// coefficients the pairs `(r_0, r_1)` would lie on at most `2^64` points and,
/// far more visibly, `r_i = v mod q_i` with `v < 2^64` would make the top lane
/// residues collide with a detectable pattern. The direct check below is
/// stronger and simpler: reconstruct the sampled integer from two lanes and
/// confirm it exceeds `2^64`, which a `u64` draw can never do.
#[test]
fn single_rns_uniform_sampler_covers_the_whole_main_modulus() {
    let cfg = SecureConfig::secure_128().into_config();
    let ctx = RNSFHEContext::new(&cfg);
    let mut rng = ShadowHarvester::with_seed(0x5A11_0001);
    let poly = ctx.sample_uniform_main_poly(&mut rng);
    let oracle = BigOracle::new(&cfg.primes, cfg.n, cfg.t);

    let mut wide = 0usize;
    for k in 0..cfg.n {
        let residues: Vec<u64> = poly.limbs.iter().map(|l| l[k]).collect();
        for (&r, &q) in residues.iter().zip(cfg.primes.iter()) {
            assert!(r < q, "sampler produced a non-canonical residue");
        }
        if oracle.crt(&residues).bit_length() > 64 {
            wide += 1;
        }
    }
    // A u64-reduced draw gives ZERO coefficients above 64 bits. Uniform over
    // [0, Q) with log2(Q) = 119 gives essentially all of them.
    assert!(
        wide * 100 > cfg.n * 99,
        "only {wide}/{} coefficients exceeded 2^64; the sampler is not \
         uniform over [0, Q)",
        cfg.n
    );
}

// ===========================================================================
// Adversarial boundary — the N/4-vs-N/2 operand-bound deviation, under a
// coefficient that actually needs the extra bit.
// ===========================================================================

/// The operand bound is `N/2`, not `N/4` (`exact_mul.rs` module header):
/// `d1 = a0*b1 + a1*b0` sums TWO negacyclic products, each individually
/// bounded by `N*Q^2/4`, so their sum can reach `N*Q^2/2` -- one bit beyond
/// what `N/4` (WR-1 §B1's written bound) declares. This test builds the
/// under-declared `N/4` plan directly via [`ExactMulPlan::with_operand_bound`]
/// and drives a real coefficient of `d1` past `N*Q^2/4`, to observe what the
/// route actually does on the input the owner's accepted `N/2` fix exists to
/// cover -- rather than trusting the module header's arithmetic on paper.
#[test]
fn n_over_4_operand_bound_is_load_bearing_for_d1() {
    let ring_n = 8usize;
    let primes = vec![998244353u64, 985661441, 754974721, 469762049];
    let t = 65537u64;
    let cfg = small_ring_config(primes.clone(), ring_n);
    let ctx = RNSFHEContext::new(&cfg);
    let oracle = BigOracle::new(&primes, ring_n, t);

    let plan_quarter = ExactMulPlan::with_operand_bound(&primes, ring_n, t, ring_n as u64 / 4)
        .expect(
            "N/4 is a SMALLER declared bound than N/2, so it is cheaper to satisfy \
                     and must still construct",
        );
    let plan_half = ExactMulPlan::new(&primes, ring_n, t).expect("N/2 plan");
    let ev_quarter = ExactMulEvaluator::with_plan(&ctx, plan_quarter);
    let ev_half = ExactMulEvaluator::with_plan(&ctx, plan_half);

    // Coherent extreme operands, sign pattern chosen deliberately: every
    // coefficient of a0, a1, b0 AND b1 is the SAME extreme value +(Q-1)/2.
    // With a0 == a1 and b0 == b1, the negacyclic products a0*b1 and a1*b0 are
    // literally the same polynomial, so d1 = 2*(a0*b1): the two terms add
    // constructively instead of partially cancelling, which is what drives
    // |d1| up toward its N*Q^2/2 ceiling rather than staying under N*Q^2/4.
    let half = oracle.q.div_small_mag_exact(2); // (Q-1)/2, Q is odd
    let a0: Vec<Big> = vec![half.clone(); ring_n];
    let a1: Vec<Big> = vec![half.clone(); ring_n];
    let b0: Vec<Big> = vec![half.clone(); ring_n];
    let b1: Vec<Big> = vec![half.clone(); ring_n];

    let d0 = oracle.negacyclic(&a0, &b0);
    let d1: Vec<Big> = oracle
        .negacyclic(&a0, &b1)
        .iter()
        .zip(oracle.negacyclic(&a1, &b0).iter())
        .map(|(x, y)| x.add(y))
        .collect();
    let d2 = oracle.negacyclic(&a1, &b1);

    // The oracle proves the bound violation FIRST, independent of anything
    // the evaluators compute.
    let declared_quarter = Big::from_u64(ring_n as u64 / 4)
        .mul(&oracle.q)
        .mul(&oracle.q);
    let declared_half = Big::from_u64(ring_n as u64 / 2)
        .mul(&oracle.q)
        .mul(&oracle.q);
    let mut max_abs = Big::zero();
    for x in &d1 {
        let mag = Big {
            neg: false,
            mag: x.mag.clone(),
        };
        if Big::cmp_mag(&mag.mag, &max_abs.mag) == std::cmp::Ordering::Greater {
            max_abs = mag;
        }
    }
    assert!(
        Big::cmp_mag(&max_abs.mag, &declared_quarter.mag) == std::cmp::Ordering::Greater,
        "test construction failed: max |d1| ({} bits) does not exceed the N/4 bound \
         N*Q^2/4 ({} bits)",
        max_abs.bit_length(),
        declared_quarter.bit_length()
    );
    assert!(
        Big::cmp_mag(&max_abs.mag, &declared_half.mag) != std::cmp::Ordering::Greater,
        "max |d1| ({} bits) must still respect the owner-accepted N/2 bound \
         N*Q^2/2 ({} bits), or this test is not isolating the N/4-vs-N/2 gap",
        max_abs.bit_length(),
        declared_half.bit_length()
    );
    println!(
        "n_over_4_operand_bound_is_load_bearing_for_d1: max|d1|={} bits, N*Q^2/4={} bits, \
         N*Q^2/2={} bits",
        max_abs.bit_length(),
        declared_quarter.bit_length(),
        declared_half.bit_length()
    );

    let ct_a = ciphertext_from_centered(&ctx, &a0, &a1, &oracle);
    let ct_b = ciphertext_from_centered(&ctx, &b0, &b1, &oracle);

    let tensor_half = ev_half
        .try_mul_no_relin_exact(&ct_a, &ct_b)
        .expect("N/2 plan must accept these operands: they are within its declared bound");
    let tensor_quarter_result = ev_quarter.try_mul_no_relin_exact(&ct_a, &ct_b);

    let want_e0: Vec<Vec<u64>> = d0
        .iter()
        .map(|x| oracle.residues(&oracle.scale_round(x)))
        .collect();
    let want_e1: Vec<Vec<u64>> = d1
        .iter()
        .map(|x| oracle.residues(&oracle.scale_round(x)))
        .collect();
    let want_e2: Vec<Vec<u64>> = d2
        .iter()
        .map(|x| oracle.residues(&oracle.scale_round(x)))
        .collect();

    // The N/2 plan (what the route actually ships) is bit-identical to the
    // oracle on every component, every lane, every coefficient.
    for (component, (want, got)) in [
        (&want_e0, &tensor_half.e0),
        (&want_e1, &tensor_half.e1),
        (&want_e2, &tensor_half.e2),
    ]
    .into_iter()
    .enumerate()
    {
        for k in 0..ring_n {
            let have: Vec<u64> = got.limbs.iter().map(|l| l[k]).collect();
            assert_eq!(
                have, want[k],
                "N/2 plan: component {component} coefficient {k} diverges from the oracle"
            );
        }
    }

    // The N/4 plan's e1: what actually happens when the declared bound is one
    // bit short of what this d1 needs. NOT a typed refusal: `ExactScaleRound::
    // scale_round` never re-checks the caller's declared bound against the
    // coefficient it is handed -- there is no assertion tying `x_main`/
    // `x_aux` back to `x_bound_over_q_sq`
    // (`arithmetic/exact_scale_round.rs::scale_round`). Construction of
    // `plan_quarter` above already proved that; this is the runtime half.
    //
    // The module doc's non-negativity argument
    // (`arithmetic/exact_scale_round.rs` lines 39-51) is: "`S` is ... at
    // least `|Y|`, so `Y+ = Y+S` lies in `[0, 2S]` -- non-negative without
    // any comparison". That argument's premise is exactly the declared bound
    // (`|Y| <= S = s_mult*Q`), and the whole point of this test is a `Y` for
    // which the N/4 plan's premise is FALSE: at k=0, `Y` is negative with
    // `|Y|` (136 bits) already exceeding `S_quarter` (136 bits) in this
    // chain's arithmetic, so `Y + S_quarter` is itself negative. The shift
    // is realized per aux lane as plain modular arithmetic
    // (`yplus_aux[j] = (y + shift_mod_aux[j]) % a`), so `yplus_aux` is always
    // the exact residues of `(Y+S) mod A` regardless of sign; the base
    // extension back into the main lanes then reconstructs THAT canonical-
    // mod-`A` integer, which for a negative `Y+S` is `Y+S+A` -- a value with
    // no relationship to the true `Y` -- not `Y+S` itself. That is coefficient
    // 0's failure, confirmed below: a silently wrong value, not a refusal.
    //
    // Every OTHER coefficient of this same d1 -- including k=7, the one with
    // the single largest `|Xc|` and the one this test used to prove the
    // `N*Q^2/4` violation above -- decodes correctly on the N/4 plan anyway.
    // Those `Y`s also exceed `S_quarter` in magnitude, but being positive,
    // exceeding `S_quarter` only pushes `Y+S_quarter` up, not below zero, and
    // the N/4 plan's aux basis has real headroom on that side: its own
    // certificate needs `A > 2*s_mult_quarter*Q` (~137 bits for this chain at
    // N=8), and the deterministic aux-prime pool
    // (`DualRNSContext::canonical_anchor_primes_for_n`) only grows in ~31-bit
    // steps, so the shortest prefix clearing 137 bits is 5 primes at ~157
    // bits -- the SAME 5-prime prefix the N/2 plan needs for its own ~138-bit
    // requirement (both plans select identical `aux_lanes`/`aux_bits` here,
    // exactly as `aux_lane_counts_match_the_integer_oracle` pins for the named
    // production configs). That ~19-20 bit gap between what N/4 certifies and
    // what the pool actually supplies is what absorbs k=7's positive-side
    // excess -- a coincidence of this N and this prime pool's granularity,
    // not a property WR-1 designed for correctness, and it has NOTHING to
    // offer the negative side: no amount of positive headroom in `A` moves
    // `Y+S_quarter` back above zero once `S_quarter` itself was too small.
    // A chain whose required capacity sits just under a pool-prefix boundary
    // would lose that margin on the positive side too and corrupt more than
    // one coefficient, exactly as `ops::rns_fhe::track1_exact_multiply_lock`
    // measured for the analogous limb-local kernel. So this result is
    // reported as observed -- one silently wrong coefficient, from the
    // negative-`Y` side the design's own shift argument requires the
    // declared bound to cover -- not generalized past what was measured.
    let tensor_quarter = tensor_quarter_result
        .expect("plan construction succeeded; scale_round has no runtime bound check to refuse on");
    let mut mismatched: Vec<usize> = Vec::new();
    for k in 0..ring_n {
        let have: Vec<u64> = tensor_quarter.e1.limbs.iter().map(|l| l[k]).collect();
        if have != want_e1[k] {
            mismatched.push(k);
        }
    }
    assert_eq!(
        mismatched,
        vec![0],
        "expected the N/4 plan's e1 to diverge from the oracle at EXACTLY coefficient 0 \
         (the negative-Y output-shift underflow derived above); got mismatches at {mismatched:?}"
    );
}
