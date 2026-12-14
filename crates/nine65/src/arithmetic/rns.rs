//! RNS - Residue Number System with Adaptive Multi-Prime Support
//!
//! CRTBigInt parallel coefficient operations enable
//! exact arithmetic on integers larger than any single prime modulus.

// Allow explicit indexing in RNS computations - loop indices are used
// in CRT reconstruction and multi-limb arithmetic, not just array access.
#![allow(clippy::needless_range_loop)]

use super::montgomery::MontgomeryContext;
#[cfg(feature = "reference_ntt")]
use super::ntt::NTTEngine;
#[cfg(not(feature = "reference_ntt"))]
use super::ntt_fft::NTTEngineFFT as NTTEngine;
use crate::errors::{Nine65Error, Nine65Result};
use zeroize::{Zeroize, ZeroizeOnDrop};

use core::cmp::Ordering;

/// T2/M3-style regression-guardrail counter: every admitted reconstruction by
/// [`RNSContext::to_u256_level`] increments this. Used by
/// `ops::rns_fhe::tests::m3_guardrail_gadget_relin_never_calls_to_u256_level`
/// to prove the M3 RNS-limb relinearization path performs zero CRT
/// materialization — `to_u256_level` is the exact site that reconstructs an
/// exact integer from residues, which M3 exists to avoid on the relin hot
/// path.
///
/// THREAD-LOCAL, not a process-global static: `cargo test` runs each test
/// function on its own thread by default, and a global counter would be
/// incremented by whatever OTHER tests happen to call `to_u256_level`
/// concurrently, making a before/after delta check flaky (measured: this
/// guardrail false-failed under `cargo test ... m3_` — three tests running
/// in parallel — and passed every time run alone, which is the signature of
/// exactly this bug). A thread-local counter only sees calls made by the
/// thread running THIS test.
#[cfg(test)]
pub(crate) mod to_u256_level_calls {
    use core::cell::Cell;
    thread_local! {
        static COUNT: Cell<usize> = const { Cell::new(0) };
    }
    pub(crate) fn increment() {
        COUNT.with(|c| c.set(c.get() + 1));
    }
    pub(crate) fn get() -> usize {
        COUNT.with(|c| c.get())
    }
}

/// Operation-count regression guardrail for [`U256::mod_u64_ct`] and
/// [`U256::div_mod_u64_ct`]: every pass through either function's loop body
/// increments this, so a test can assert the iteration count is identical
/// across secret-shaped input classes (all-zero, uniform, near-modulus,
/// near-`U256::MAX`) — the source-level proxy for "this function's work does
/// not depend on its operand's magnitude" that is actually checkable in this
/// environment, as distinct from a hardware timing measurement. See
/// `tests::mod_u64_ct_iteration_count_is_input_independent` and
/// `tests::div_mod_u64_ct_iteration_count_is_input_independent`. THREAD-LOCAL
/// for the same reason as [`to_u256_level_calls`] above: a process-global
/// counter would be incremented by concurrently-running tests too.
#[cfg(test)]
pub(crate) mod ct_division_probe {
    use core::cell::Cell;
    thread_local! {
        static COUNT: Cell<usize> = const { Cell::new(0) };
    }
    pub(crate) fn increment() {
        COUNT.with(|c| c.set(c.get() + 1));
    }
    pub(crate) fn get() -> usize {
        COUNT.with(|c| c.get())
    }
    pub(crate) fn reset() {
        COUNT.with(|c| c.set(0));
    }
}

/// Minimal 512-bit unsigned integer for intermediate reconstruction.
///
/// Representation: 4 x u128 (little-endian).
/// Supports up to 8-prime RNS bases (approx 480 bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U512 {
    pub d0: u128,
    pub d1: u128,
    pub d2: u128,
    pub d3: u128,
}

impl U512 {
    pub const fn zero() -> Self {
        Self {
            d0: 0,
            d1: 0,
            d2: 0,
            d3: 0,
        }
    }

    pub const fn from_u64(x: u64) -> Self {
        Self {
            d0: x as u128,
            d1: 0,
            d2: 0,
            d3: 0,
        }
    }

    pub const fn from_u128(x: u128) -> Self {
        Self {
            d0: x,
            d1: 0,
            d2: 0,
            d3: 0,
        }
    }

    pub fn from_u256(x: U256) -> Self {
        Self {
            d0: x.lo,
            d1: x.hi,
            d2: 0,
            d3: 0,
        }
    }

    pub fn to_u256_truncated(self) -> U256 {
        U256 {
            lo: self.d0,
            hi: self.d1,
        }
    }

    #[expect(
        clippy::should_implement_trait,
        reason = "this operation truncates to the fixed 256-bit limb width"
    )]
    pub fn add(self, other: Self) -> Self {
        let (d0, c0) = self.d0.overflowing_add(other.d0);
        let (d1, c1) = self.d1.overflowing_add(other.d1);
        let (d1, c1_2) = d1.overflowing_add(if c0 { 1 } else { 0 });
        let (d2, c2) = self.d2.overflowing_add(other.d2);
        let (d2, c2_2) = d2.overflowing_add(if c1 || c1_2 { 1 } else { 0 });
        let (d3, _) = self.d3.overflowing_add(other.d3);
        let (d3, _) = d3.overflowing_add(if c2 || c2_2 { 1 } else { 0 });
        Self { d0, d1, d2, d3 }
    }

    #[expect(
        clippy::should_implement_trait,
        reason = "this operation wraps at the fixed 256-bit limb width"
    )]
    pub fn sub(self, other: Self) -> Self {
        let (d0, b0) = self.d0.overflowing_sub(other.d0);
        let (d1, b1) = self.d1.overflowing_sub(other.d1);
        let (d1, b1_2) = d1.overflowing_sub(if b0 { 1 } else { 0 });
        let (d2, b2) = self.d2.overflowing_sub(other.d2);
        let (d2, b2_2) = d2.overflowing_sub(if b1 || b1_2 { 1 } else { 0 });
        let (d3, _) = self.d3.overflowing_sub(other.d3);
        let (d3, _) = d3.overflowing_sub(if b2 || b2_2 { 1 } else { 0 });
        Self { d0, d1, d2, d3 }
    }

    pub fn mul_u128(self, x: u128) -> Self {
        let (lo0, hi0) = U256::wide_mul_256(self.d0, x);
        let (lo1, hi1) = U256::wide_mul_256(self.d1, x);
        let (lo2, hi2) = U256::wide_mul_256(self.d2, x);
        let (lo3, _) = U256::wide_mul_256(self.d3, x);

        let mut res = Self {
            d0: lo0,
            d1: hi0,
            d2: 0,
            d3: 0,
        };
        res = res.add(Self {
            d0: 0,
            d1: lo1,
            d2: hi1,
            d3: 0,
        });
        res = res.add(Self {
            d0: 0,
            d1: 0,
            d2: lo2,
            d3: hi2,
        });
        res = res.add(Self {
            d0: 0,
            d1: 0,
            d2: 0,
            d3: lo3,
        });
        res
    }

    pub fn div_u64(self, d: u64) -> Self {
        let d128 = d as u128;
        let mut rem: u128 = 0;

        let limbs = [
            (self.d3 >> 64) as u64,
            (self.d3 & 0xFFFFFFFFFFFFFFFF) as u64,
            (self.d2 >> 64) as u64,
            (self.d2 & 0xFFFFFFFFFFFFFFFF) as u64,
            (self.d1 >> 64) as u64,
            (self.d1 & 0xFFFFFFFFFFFFFFFF) as u64,
            (self.d0 >> 64) as u64,
            (self.d0 & 0xFFFFFFFFFFFFFFFF) as u64,
        ];

        let mut q_limbs = [0u64; 8];
        for i in 0..8 {
            let acc = (rem << 64) | (limbs[i] as u128);
            q_limbs[i] = (acc / d128) as u64;
            rem = acc % d128;
        }

        Self {
            d0: (q_limbs[6] as u128) << 64 | (q_limbs[7] as u128),
            d1: (q_limbs[4] as u128) << 64 | (q_limbs[5] as u128),
            d2: (q_limbs[2] as u128) << 64 | (q_limbs[3] as u128),
            d3: (q_limbs[0] as u128) << 64 | (q_limbs[1] as u128),
        }
    }

    pub fn product_u64s(primes: &[u64]) -> Self {
        let mut res = Self::from_u64(1);
        for &p in primes {
            res = res.mul_u128(p as u128);
        }
        res
    }

    pub fn mod_u256(self, m: U256) -> U256 {
        // Fixed 512-step binary reduction. The dividend can contain
        // ciphertext-derived CRT residues, so do not branch on its bits or on
        // the running remainder.
        let mut rem = Self::zero();
        let m_512 = Self::from_u256(m);
        for i in (0..512).rev() {
            rem = rem.shl1();
            rem.d0 |= self.get_bit(i) as u128;
            let (difference, borrow) = rem.sub_borrow_mask_ct(m_512);
            rem = Self::select_mask_ct(rem, difference, borrow ^ 1);
        }
        U256 {
            lo: rem.d0,
            hi: rem.d1,
        }
    }

    pub fn mod_u64(self, m: u64) -> u64 {
        let mut rem = 0u128;
        let m128 = m as u128;
        for i in (0..512).rev() {
            rem = (rem << 1) | (if self.get_bit(i) { 1 } else { 0 });
            if rem >= m128 {
                rem -= m128;
            }
        }
        rem as u64
    }

    fn get_bit(self, i: u32) -> bool {
        if i < 128 {
            (self.d0 >> i) & 1 == 1
        } else if i < 256 {
            (self.d1 >> (i - 128)) & 1 == 1
        } else if i < 384 {
            (self.d2 >> (i - 256)) & 1 == 1
        } else {
            (self.d3 >> (i - 384)) & 1 == 1
        }
    }

    /// Subtract with a fixed eight-word borrow chain. Returns the wrapped
    /// difference and a final borrow bit without branching on either operand.
    #[inline(always)]
    fn sub_borrow_mask_ct(self, other: Self) -> (Self, u64) {
        let left = [
            self.d0 as u64,
            (self.d0 >> 64) as u64,
            self.d1 as u64,
            (self.d1 >> 64) as u64,
            self.d2 as u64,
            (self.d2 >> 64) as u64,
            self.d3 as u64,
            (self.d3 >> 64) as u64,
        ];
        let right = [
            other.d0 as u64,
            (other.d0 >> 64) as u64,
            other.d1 as u64,
            (other.d1 >> 64) as u64,
            other.d2 as u64,
            (other.d2 >> 64) as u64,
            other.d3 as u64,
            (other.d3 >> 64) as u64,
        ];
        let mut difference = [0u64; 8];
        let mut borrow = 0u64;
        for i in 0..8 {
            let wide = (left[i] as u128).wrapping_sub(right[i] as u128 + borrow as u128);
            difference[i] = wide as u64;
            // Keep borrow propagation in arithmetic form under optimization,
            // matching the established U256 constant-time comparison idiom.
            borrow = core::hint::black_box((wide >> 127) as u64);
        }
        (
            Self {
                d0: difference[0] as u128 | ((difference[1] as u128) << 64),
                d1: difference[2] as u128 | ((difference[3] as u128) << 64),
                d2: difference[4] as u128 | ((difference[5] as u128) << 64),
                d3: difference[6] as u128 | ((difference[7] as u128) << 64),
            },
            borrow,
        )
    }

    /// Select `if_true` only when `condition_bit` is one. The selector is
    /// derived from the final borrow of `sub_borrow_mask_ct`.
    #[inline(always)]
    fn select_mask_ct(if_false: Self, if_true: Self, condition_bit: u64) -> Self {
        // Expand the one-bit condition after converting to the destination
        // width. Negating a widened u64::MAX would produce a partial u128 mask.
        let mask = 0u128.wrapping_sub((condition_bit & 1) as u128);
        Self {
            d0: (if_false.d0 & !mask) | (if_true.d0 & mask),
            d1: (if_false.d1 & !mask) | (if_true.d1 & mask),
            d2: (if_false.d2 & !mask) | (if_true.d2 & mask),
            d3: (if_false.d3 & !mask) | (if_true.d3 & mask),
        }
    }

    fn shl1(self) -> Self {
        let d3 = (self.d3 << 1) | (self.d2 >> 127);
        let d2 = (self.d2 << 1) | (self.d1 >> 127);
        let d1 = (self.d1 << 1) | (self.d0 >> 127);
        let d0 = self.d0 << 1;
        Self { d0, d1, d2, d3 }
    }

    #[cfg(test)]
    fn ge(self, other: Self) -> bool {
        if self.d3 != other.d3 {
            return self.d3 > other.d3;
        }
        if self.d2 != other.d2 {
            return self.d2 > other.d2;
        }
        if self.d1 != other.d1 {
            return self.d1 > other.d1;
        }
        self.d0 >= other.d0
    }
}

/// Minimal 256-bit unsigned integer for intermediate reconstruction.
///
/// Representation: value = lo + hi * 2^128.
/// Only the operations needed by NINE65's K-Elimination / rescale path are implemented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256 {
    pub lo: u128,
    pub hi: u128,
}

impl U256 {
    #[inline]
    pub const fn zero() -> Self {
        Self { lo: 0, hi: 0 }
    }
    #[inline]
    pub(crate) const fn one() -> Self {
        Self { lo: 1, hi: 0 }
    }
    #[inline]
    pub const fn from_u64(x: u64) -> Self {
        Self {
            lo: x as u128,
            hi: 0,
        }
    }
    #[inline]
    #[allow(dead_code)] // Available for bootstrap U256 paths
    pub const fn from_u128(x: u128) -> Self {
        Self { lo: x, hi: 0 }
    }

    #[inline]
    pub(crate) fn is_zero(self) -> bool {
        self.lo == 0 && self.hi == 0
    }

    #[inline]
    pub(crate) fn cmp(self, other: Self) -> Ordering {
        match self.hi.cmp(&other.hi) {
            Ordering::Equal => self.lo.cmp(&other.lo),
            o => o,
        }
    }

    #[inline]
    pub(crate) fn ge(self, other: Self) -> bool {
        self.cmp(other) != Ordering::Less
    }

    /// Constant-time greater-than-or-equal comparison
    #[inline]
    pub(crate) fn ge_ct(self, other: Self) -> bool {
        self.ge_mask_ct(other) != 0
    }

    /// All-ones mask exactly when `self >= other`, derived from the final
    /// borrow of a fixed four-word subtraction.
    ///
    /// The previous implementation inferred unsigned ordering from the top
    /// bit of a wrapping `u128` subtraction. That identity is false when the
    /// unsigned difference crosses `2^127` (for example, `1` versus
    /// `2^127 + 1`). Borrow propagation is the exact unsigned comparison and
    /// gives one fixed instruction/data-flow shape for every operand.
    #[inline(always)]
    pub(crate) fn ge_mask_ct(self, other: Self) -> u128 {
        #[inline(always)]
        fn subborrow_word(a: u64, b: u64, borrow: u64) -> u64 {
            let widened = (a as u128).wrapping_sub((b as u128) + (borrow as u128));
            // Preserve the arithmetic borrow form through optimization. The
            // same barrier is measured and documented for Barrett reduction.
            core::hint::black_box((widened >> 127) as u64)
        }

        let a = [
            self.lo as u64,
            (self.lo >> 64) as u64,
            self.hi as u64,
            (self.hi >> 64) as u64,
        ];
        let b = [
            other.lo as u64,
            (other.lo >> 64) as u64,
            other.hi as u64,
            (other.hi >> 64) as u64,
        ];
        let borrow0 = subborrow_word(a[0], b[0], 0);
        let borrow1 = subborrow_word(a[1], b[1], borrow0);
        let borrow2 = subborrow_word(a[2], b[2], borrow1);
        let borrow3 = subborrow_word(a[3], b[3], borrow2);
        0u128.wrapping_sub((borrow3 ^ 1) as u128)
    }

    /// Select `if_true` when `true_mask` is all ones and `if_false` when it is
    /// zero. Callers obtain the mask from [`Self::ge_mask_ct`].
    #[inline(always)]
    pub(crate) fn select_mask_ct(if_false: Self, if_true: Self, true_mask: u128) -> Self {
        Self {
            lo: (if_false.lo & !true_mask) | (if_true.lo & true_mask),
            hi: (if_false.hi & !true_mask) | (if_true.hi & true_mask),
        }
    }
    #[inline]
    pub(crate) fn gt(self, other: Self) -> bool {
        self.cmp(other) == Ordering::Greater
    }
    #[inline]
    pub(crate) fn le(self, other: Self) -> bool {
        self.cmp(other) != Ordering::Greater
    }

    #[inline]
    pub(crate) fn overflowing_add(self, other: Self) -> (Self, bool) {
        let (lo, c0) = self.lo.overflowing_add(other.lo);
        let (hi1, c1) = self.hi.overflowing_add(other.hi);
        let (hi, c2) = hi1.overflowing_add(if c0 { 1 } else { 0 });
        (Self { lo, hi }, c1 || c2)
    }

    #[inline]
    #[expect(
        clippy::should_implement_trait,
        reason = "this operation truncates to the fixed 256-bit width"
    )]
    pub fn add(self, other: Self) -> Self {
        self.overflowing_add(other).0
    }

    /// Constant-time addition
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn add_ct(self, other: Self) -> Self {
        let (lo, c0) = self.lo.overflowing_add(other.lo);
        let (hi, _) = self.hi.overflowing_add(other.hi);
        let hi = hi.wrapping_add(c0 as u128);
        Self { lo, hi }
    }

    #[inline]
    #[expect(
        clippy::should_implement_trait,
        reason = "this operation asserts on underflow rather than using Add/Sub semantics"
    )]
    pub fn sub(self, other: Self) -> Self {
        debug_assert!(self.ge(other), "U256 underflow");
        let (lo, b0) = self.lo.overflowing_sub(other.lo);
        let hi = self.hi - other.hi - if b0 { 1 } else { 0 };
        Self { lo, hi }
    }

    /// Constant-time subtraction (assumes self >= other)
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn sub_ct(self, other: Self) -> Self {
        let (lo, b0) = self.lo.overflowing_sub(other.lo);
        let hi = self.hi.wrapping_sub(other.hi).wrapping_sub(b0 as u128);
        Self { lo, hi }
    }

    #[inline]
    pub(crate) fn shr1(self) -> Self {
        let lo = (self.lo >> 1) | ((self.hi & 1) << 127);
        let hi = self.hi >> 1;
        Self { lo, hi }
    }

    #[inline]
    pub(crate) fn shl1(self) -> Self {
        let hi = (self.hi << 1) | (self.lo >> 127);
        let lo = self.lo << 1;
        Self { lo, hi }
    }

    #[inline]
    pub(crate) fn bitlen(self) -> u32 {
        if self.hi != 0 {
            256 - self.hi.leading_zeros()
        } else if self.lo != 0 {
            128 - self.lo.leading_zeros()
        } else {
            0
        }
    }

    #[inline]
    pub(crate) fn get_bit(self, i: u32) -> u32 {
        if i < 128 {
            ((self.lo >> i) & 1) as u32
        } else {
            ((self.hi >> (i - 128)) & 1) as u32
        }
    }

    /// Constant-time value mod m where m fits in u64.
    ///
    /// Fixed 256 iterations of shift-in-a-bit / conditional-subtract, one per
    /// bit of `self`, regardless of the magnitude of `self` or `m`. The
    /// conditional subtract is a mask-select rather than a comparison
    /// operator: `docs/CT_VERIFICATION_PLAN.md` §4.8 measured that the
    /// textbook `((cond) as T).wrapping_neg()` idiom is not reliably
    /// branchless on its own (LLVM recognised it as `a < b` and recompiled it
    /// back to a conditional branch whose cost tracked the secret operand),
    /// so the derived borrow bit is passed through [`core::hint::black_box`]
    /// before the mask is built, mirroring `ge_mask_ct` above and
    /// `barrett::borrow_mask_u64`. `black_box` is a hint with no
    /// language-level guarantee; it is used here because the result is
    /// measured (`security::ct_verification`), not in place of measuring.
    ///
    /// Production caller: `DualRNSContext::extract_k_rns_level_cached`'s
    /// per-anchor-prime reduction of the secret-correlated `v_main` /
    /// `magnitude` values (`arithmetic/rns.rs`, hot rescale path reached from
    /// `k_elim_rescale_dual` / `extract_digit_dual` in `ops/rns_fhe.rs`) --
    /// added by 3e1e078 ("Close F-2 (mod_switch_down_dual timing leak);
    /// harden K-Elimination hot path") after this function was written as
    /// test-only, so it must stay available unconditionally rather than
    /// `#[cfg(test)]`-gated.
    #[inline(always)]
    pub(crate) fn mod_u64_ct(self, m: u64) -> u64 {
        if m == 0 {
            return 0;
        }
        let mut rem = 0u128;
        let m128 = m as u128;
        for i in (0..256).rev() {
            let bit = self.get_bit(i as u32) as u128;
            rem = (rem << 1) | bit;
            let borrow = core::hint::black_box((m128.wrapping_sub(rem.wrapping_add(1)) >> 127) & 1);
            let mask = borrow.wrapping_neg();
            rem = rem.wrapping_sub(m128 & mask);
            #[cfg(test)]
            ct_division_probe::increment();
        }
        rem as u64
    }

    /// Constant-time division/remainder by a divisor that fits in u64.
    ///
    /// Same fixed-256-iteration binary long division as [`Self::mod_u64_ct`],
    /// extended to also accumulate the quotient — this is the CT counterpart
    /// to [`Self::div_mod_u64`], which does the identical division with
    /// hardware `/`/`%` on runtime-width limb accumulators and whose cost was
    /// measured to scale with the dividend's magnitude (F-2,
    /// `docs/CT_VERIFICATION_PLAN.md` §4.2/§4.7,
    /// `docs/F2_SCOPE_2026-08-25.md` §1: 2.96x, all-zero vs uniform
    /// coefficients). Every iteration performs exactly one shift, one
    /// masked-borrow comparison behind a `black_box` barrier, one masked
    /// subtract, and one quotient-bit insertion, independent of the operand
    /// values — see `tests::div_mod_u64_ct_iteration_count_is_input_independent`.
    #[inline(always)]
    pub(crate) fn div_mod_u64_ct(self, d: u64) -> (Self, u64) {
        assert!(d != 0, "division by zero");
        let d128 = d as u128;
        let mut rem = 0u128;
        let mut q = Self::zero();
        for i in (0..256).rev() {
            let bit = self.get_bit(i as u32) as u128;
            rem = (rem << 1) | bit;
            let borrow = core::hint::black_box((d128.wrapping_sub(rem.wrapping_add(1)) >> 127) & 1);
            let mask = borrow.wrapping_neg(); // all-ones iff rem >= d128
            rem = rem.wrapping_sub(d128 & mask);
            q = q.shl1();
            q.lo |= mask & 1;
            #[cfg(test)]
            ct_division_probe::increment();
        }
        (q, rem as u64)
    }

    #[inline]
    fn wide_mul_256(a: u128, b: u128) -> (u128, u128) {
        let a_lo = a as u64 as u128;
        let a_hi = (a >> 64) as u64 as u128;
        let b_lo = b as u64 as u128;
        let b_hi = (b >> 64) as u64 as u128;

        let lo_lo = a_lo * b_lo;
        let hi_lo = a_hi * b_lo;
        let lo_hi = a_lo * b_hi;
        let hi_hi = a_hi * b_hi;

        let (mid, mid_carry) = hi_lo.overflowing_add(lo_hi);
        let (result_lo, carry1) = lo_lo.overflowing_add(mid << 64);
        let carry2 = mid >> 64;
        // mid_carry means the true mid sum had bit 128 set (value 2^128).
        // In the full product, mid contributes at bit offset 64, so bit 128 of
        // mid lands at bit 192 of the product = bit 64 of result_hi.
        let mid_carry_hi = (mid_carry as u128) << 64;
        let result_hi = hi_hi + carry2 + mid_carry_hi + (carry1 as u128);

        (result_lo, result_hi)
    }

    /// Exact product of public basis moduli, or `None` above 256 bits.
    /// This is metadata arithmetic, not a coefficient reconstruction.
    pub fn checked_product_u64s(values: &[u64]) -> Option<Self> {
        let mut product = Self::one();
        for &value in values {
            let (lo, carry) = Self::wide_mul_256(product.lo, value as u128);
            let (upper, overflow) = Self::wide_mul_256(product.hi, value as u128);
            let hi = upper.checked_add(carry)?;
            if overflow != 0 {
                return None;
            }
            product = Self { lo, hi };
        }
        Some(product)
    }

    /// Multiply by a u64, returning the low 256 bits.
    ///
    /// Exact when the true product fits in 256 bits (which is the case for all
    /// K-Elimination and CRT reconstruction paths in NINE65).  A debug_assert
    /// fires if the product overflows 256 bits.
    #[inline]
    pub(crate) fn mul_u64(self, m: u64) -> Self {
        let b = m as u128;
        let (p0_lo, p0_hi) = Self::wide_mul_256(self.lo, b);
        let (p1_lo, p1_hi) = Self::wide_mul_256(self.hi, b);
        let (hi, carry) = p0_hi.overflowing_add(p1_lo);
        assert!(
            p1_hi == 0 && !carry,
            "U256::mul_u64 overflow: product exceeds 256 bits"
        );
        Self { lo: p0_lo, hi }
    }

    /// Fixed-work multiplication by a `u64`, returning the low 256 bits.
    ///
    /// The caller must prove the true product fits in 256 bits. This variant
    /// omits the value-dependent overflow assertion used by the general
    /// helper; `CompareBit` proves the stronger bound `c_i * (M/m_i) < M` at
    /// construction and therefore cannot overflow here.
    #[inline(always)]
    pub(crate) fn mul_u64_ct(self, m: u64) -> Self {
        let b = m as u128;
        let (p0_lo, p0_hi) = Self::wide_mul_256(self.lo, b);
        let (p1_lo, _) = Self::wide_mul_256(self.hi, b);
        let (hi, _) = p0_hi.overflowing_add(p1_lo);
        Self { lo: p0_lo, hi }
    }

    /// Multiply two U256 values and return the low 256 bits.
    #[inline]
    pub(crate) fn mul_low(self, other: Self) -> Self {
        let (p00_lo, p00_hi) = Self::wide_mul_256(self.lo, other.lo);
        let (p01_lo, _) = Self::wide_mul_256(self.lo, other.hi);
        let (p10_lo, _) = Self::wide_mul_256(self.hi, other.lo);
        let (cross, _) = p01_lo.overflowing_add(p10_lo);
        let (hi, _) = p00_hi.overflowing_add(cross);
        Self { lo: p00_lo, hi }
    }

    /// value mod m where m fits in u64 (as used for primes).
    #[inline]
    pub fn mod_u64(self, m: u64) -> u64 {
        let m128 = m as u128;
        if m128 == 0 {
            return 0;
        }
        // 2^128 mod m = (2^64 mod m)^2 mod m
        let two64 = (1u128 << 64) % m128;
        let two128 = (two64 * two64) % m128;
        let hi_mod = self.hi % m128;
        let lo_mod = self.lo % m128;
        let rem = (hi_mod * two128 + lo_mod) % m128;
        rem as u64
    }

    /// Divide by u64, returning (quotient, remainder).
    pub(crate) fn div_mod_u64(self, d: u64) -> (Self, u64) {
        assert!(d != 0, "division by zero");
        let d128 = d as u128;

        // Work in base 2^64 limbs: [w0, w1, w2, w3] least->most significant.
        let w0 = self.lo as u64;
        let w1 = (self.lo >> 64) as u64;
        let w2 = self.hi as u64;
        let w3 = (self.hi >> 64) as u64;

        let mut rem: u128 = 0;
        // limb 3
        let acc3 = (rem << 64) | (w3 as u128);
        let q3 = (acc3 / d128) as u64;
        rem = acc3 % d128;

        // limb 2
        let acc2 = (rem << 64) | (w2 as u128);
        let q2 = (acc2 / d128) as u64;
        rem = acc2 % d128;

        // limb 1
        let acc1 = (rem << 64) | (w1 as u128);
        let q1 = (acc1 / d128) as u64;
        rem = acc1 % d128;

        // limb 0
        let acc0 = (rem << 64) | (w0 as u128);
        let q0 = (acc0 / d128) as u64;
        rem = acc0 % d128;

        let q_lo = (q0 as u128) | ((q1 as u128) << 64);
        let q_hi = (q2 as u128) | ((q3 as u128) << 64);

        (Self { lo: q_lo, hi: q_hi }, rem as u64)
    }

    /// Remainder of self divided by modulus (modulus != 0).
    /// Uses bitwise long division; 256 steps worst case.
    pub(crate) fn rem_u256(self, modulus: Self) -> Self {
        assert!(!modulus.is_zero(), "mod by zero");
        if self.lt(modulus) {
            return self;
        }
        let mut rem = Self::zero();
        let bl = self.bitlen();
        for i in (0..bl).rev() {
            rem = rem.shl1();
            if self.get_bit(i) == 1 {
                rem.lo |= 1;
            }
            if rem.ge(modulus) {
                rem = rem.sub(modulus);
            }
        }
        rem
    }

    #[inline]
    pub(crate) fn lt(self, other: Self) -> bool {
        self.cmp(other) == Ordering::Less
    }

    /// (a + b) mod m, with a,b < m
    #[inline]
    pub(crate) fn add_mod(self, other: Self, m: Self) -> Self {
        let (sum, _) = self.overflowing_add(other);
        if sum.ge(m) {
            sum.sub(m)
        } else {
            sum
        }
    }

    /// (a - b) mod m, with a,b < m
    #[inline]
    pub(crate) fn sub_mod(self, other: Self, m: Self) -> Self {
        if self.ge(other) {
            self.sub(other)
        } else {
            m.sub(other.sub(self))
        }
    }

    /// Divide self by modulus, returning (quotient, remainder).
    /// Uses bitwise long division; 256 steps worst case.
    pub(crate) fn div_mod_u256(self, modulus: Self) -> (Self, Self) {
        assert!(!modulus.is_zero(), "division by zero");
        if self.lt(modulus) {
            return (Self::zero(), self);
        }
        let mut quotient = Self::zero();
        let mut rem = Self::zero();
        let bl = self.bitlen();
        for i in (0..bl).rev() {
            rem = rem.shl1();
            if self.get_bit(i) == 1 {
                rem.lo |= 1;
            }
            if rem.ge(modulus) {
                rem = rem.sub(modulus);
                // Set bit i in quotient
                if i < 128 {
                    quotient.lo |= 1u128 << i;
                } else {
                    quotient.hi |= 1u128 << (i - 128);
                }
            }
        }
        (quotient, rem)
    }

    /// Product of a slice of u64s (exact as long as the true product fits in 256 bits).
    pub(crate) fn product_u64s(values: &[u64]) -> Self {
        let mut acc = Self::one();
        for &v in values {
            acc = acc.mul_u64(v);
        }
        acc
    }
}

/// Compute Δ = floor(Q/t) in RNS form without relying on u128-sized Q.
pub(crate) fn compute_delta_rns_overflow_safe(primes: &[u64], t: u64) -> Vec<u64> {
    assert!(t != 0, "Plaintext modulus t must be > 0");
    // Public setup arithmetic, shared with exact parameter accounting. The
    // dynamic limbs avoid silently narrowing a wide refresh modulus and also
    // support manufactured chains where t shares a factor with Q.
    let q = crate::params::exact_product_limbs(primes);
    let delta = crate::params::divide_limbs_by_u64(&q, t);
    primes
        .iter()
        .map(|&p| {
            delta.iter().rev().fold(0u128, |remainder, &limb| {
                ((remainder << 64) | limb as u128) % p as u128
            }) as u64
        })
        .collect()
}

/// RNS Context for managing multiple prime moduli
pub struct RNSContext {
    #[cfg(feature = "architecture-meter")]
    pub(crate) architecture_meter: std::sync::Arc<cram_core::ArchitectureCounters>,
    /// List of coprime moduli
    pub primes: Vec<u64>,
    /// Product of all primes (as u128, may overflow for many primes)
    pub product: u128,
    /// Montgomery contexts for each prime
    pub mont_contexts: Vec<MontgomeryContext>,
    /// NTT engines for each prime
    pub ntt_engines: Vec<NTTEngine>,
    /// Polynomial degree
    pub n: usize,
    /// Precomputed CRT reconstruction values
    /// For each prime q_i: M_i = (product / q_i), M_i_inv = M_i^(-1) mod q_i
    pub crt_values: Vec<(u128, u64)>,
    /// Lazily built [`CrtU256Plan`] per level (index = number of leading
    /// primes). `None` inside means that level has no `U256` CRT value
    /// (empty, or product wider than 256 bits).
    pub(crate) level_crt: Vec<std::sync::OnceLock<Option<CrtU256Plan>>>,
}

impl RNSContext {
    /// Create a new RNS context from a list of primes
    pub fn new(primes: Vec<u64>, n: usize) -> Self {
        assert!(!primes.is_empty(), "Need at least one prime");
        assert!(n.is_power_of_two(), "N must be power of 2");

        // Verify primes are coprime (all distinct primes are coprime)
        for i in 0..primes.len() {
            for j in (i + 1)..primes.len() {
                assert_ne!(primes[i], primes[j], "Primes must be distinct");
            }
        }

        // Compute product (may overflow for many primes - use checked mul)
        let product = primes
            .iter()
            .try_fold(1u128, |acc, &p| acc.checked_mul(p as u128))
            .unwrap_or(0); // 0 indicates overflow

        // Create Montgomery and NTT contexts
        let mont_contexts: Vec<_> = primes.iter().map(|&p| MontgomeryContext::new(p)).collect();

        let ntt_engines: Vec<_> = primes.iter().map(|&p| NTTEngine::new(p, n)).collect();

        // Precompute CRT values (only if product fits in u128)
        let crt_values: Vec<_> = if product > 0 {
            primes
                .iter()
                .map(|&qi| {
                    let mi = product / qi as u128;
                    let mi_mod_qi = (mi % qi as u128) as u64;
                    let mi_inv = mod_inverse(mi_mod_qi, qi);
                    (mi, mi_inv)
                })
                .collect()
        } else {
            // Product overflow - CRT not usable, set dummy values
            // (to_int will panic if called, but RNS-domain ops still work)
            primes.iter().map(|_| (0u128, 0u64)).collect()
        };

        let level_crt = (0..=primes.len())
            .map(|_| std::sync::OnceLock::new())
            .collect();

        Self {
            #[cfg(feature = "architecture-meter")]
            architecture_meter: std::sync::Arc::default(),
            primes,
            product,
            mont_contexts,
            ntt_engines,
            n,
            crt_values,
            level_crt,
        }
    }

    /// Get the number of primes
    pub fn num_primes(&self) -> usize {
        self.primes.len()
    }

    /// Convert a small integer to RNS representation
    pub fn from_int(&self, x: u64) -> Vec<u64> {
        self.primes.iter().map(|&q| x % q).collect()
    }

    /// Convert RNS representation back to integer using CRT
    /// Only valid if result < product of primes
    pub fn to_int(&self, rns: &[u64]) -> u128 {
        assert_eq!(rns.len(), self.primes.len());
        assert!(
            self.product > 0,
            "Cannot call to_int when product overflows u128. Use RNS-domain operations instead."
        );

        #[cfg(feature = "architecture-meter")]
        self.architecture_meter
            .crt_reconstructions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut result = 0u128;
        for i in 0..self.primes.len() {
            let (mi, mi_inv) = self.crt_values[i];
            let term = (rns[i] as u128 * mi_inv as u128) % self.primes[i] as u128;
            let contribution = (term * mi) % self.product;
            result = (result + contribution) % self.product;
        }

        result
    }

    /// Convert RNS representation back to integer using only the first `level` primes
    ///
    /// This is used for level-aware decryption after modulus switching.
    /// The `rns` slice should have exactly `level` elements.
    ///
    /// # Panics
    /// This is the explicit-panic wrapper around [`Self::try_to_int_level`]:
    /// it panics if `level` exceeds the number of primes, if `rns` does not
    /// hold exactly `level` residues, or if the level product cannot be
    /// reconstructed in `u128` (it overflows `u128`, or exceeds `2^127` so
    /// the `u128` CRT accumulator could wrap). Callers that may exceed that
    /// range should use `to_u256_level` or `try_to_int_level` instead.
    pub fn to_int_level(&self, rns: &[u64], level: usize) -> u128 {
        assert!(
            level <= self.primes.len(),
            "Level cannot exceed number of primes"
        );
        assert_eq!(
            rns.len(),
            level,
            "RNS representation must have exactly `level` elements"
        );
        self.try_to_int_level(rns, level)
            .expect("Partial product overflow: use to_u256_level for large-Q configs")
    }

    /// Fallible variant of [`Self::to_int_level`]: never panics on a
    /// caller-supplied `level` or slice (issue #85 item 4).
    ///
    /// Returns `None` when
    /// - `level` exceeds the number of primes in this context,
    /// - `rns` does not hold exactly `level` residues, or
    /// - the level product `Q_level` overflows `u128` or exceeds `2^127`.
    ///
    /// The last bound is the exactness condition of the `u128` accumulator
    /// used here and in [`Self::to_int`]: both operands of
    /// `(result + contribution) % Q_level` are below `Q_level`, so the sum is
    /// below `2 * Q_level` and cannot wrap exactly when `Q_level <= 2^127`.
    /// A wider level is refused here instead of returning a wrapped value;
    /// use `to_u256_level` for it.
    pub fn try_to_int_level(&self, rns: &[u64], level: usize) -> Option<u128> {
        /// Largest level product whose `u128` CRT accumulation cannot wrap.
        const U128_CRT_ACCUMULATOR_LIMIT: u128 = 1u128 << 127;

        if level > self.primes.len() || rns.len() != level {
            return None;
        }

        if level == self.primes.len() {
            // The full product overflowing u128 is stored as the sentinel 0.
            if self.product == 0 || self.product > U128_CRT_ACCUMULATOR_LIMIT {
                return None;
            }
            return Some(self.to_int(rns));
        }

        // Compute partial product Q_level = q_0 * q_1 * ... * q_{level-1}
        let partial_primes = &self.primes[..level];
        let partial_product: u128 = partial_primes
            .iter()
            .try_fold(1u128, |acc, &p| acc.checked_mul(p as u128))?;
        if partial_product > U128_CRT_ACCUMULATOR_LIMIT {
            return None;
        }

        #[cfg(feature = "architecture-meter")]
        self.architecture_meter
            .crt_reconstructions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Compute CRT reconstruction for partial primes
        // For each prime q_i: M_i = partial_product / q_i, M_i_inv = M_i^(-1) mod q_i
        let mut result = 0u128;
        for i in 0..level {
            let mi = partial_product / partial_primes[i] as u128;
            let mi_inv = Self::mod_inv(mi % partial_primes[i] as u128, partial_primes[i] as u128);
            let term = (rns[i] as u128 * mi_inv) % partial_primes[i] as u128;
            let contribution = (term * mi) % partial_product;
            result = (result + contribution) % partial_product;
        }

        Some(result)
    }

    /// Reconstruct at a given level into a 256-bit integer.
    ///
    /// This is used for secure_192 / secure_256 paths where the level product exceeds u128.
    /// Panics for an empty level or a prime product wider than 256 bits; wider
    /// contexts remain valid for RNS operations and arbitrary-width evaluators.
    pub(crate) fn to_u256_level(&self, rns: &[u64], level: usize) -> U256 {
        assert!(level <= self.primes.len(), "Level exceeds prime count");
        assert!(rns.len() >= level, "RNS length mismatch");
        // Cache both admitted plans and unsupported levels. Never substitute
        // a truncated CRT value for a basis that cannot fit in U256.
        let plan = self.level_crt[level]
            .get_or_init(|| CrtU256Plan::try_new(&self.primes[..level]))
            .as_ref()
            .expect("to_u256_level: need a nonempty basis whose product fits in 256 bits");
        #[cfg(feature = "architecture-meter")]
        self.architecture_meter
            .crt_reconstructions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        to_u256_level_calls::increment();
        plan.reconstruct(&rns[..level])
    }

    /// Compute modular inverse using extended Euclidean algorithm
    fn mod_inv(a: u128, m: u128) -> u128 {
        let (mut old_r, mut r) = (m as i128, a as i128);
        let (mut old_t, mut t) = (0i128, 1i128);

        while r != 0 {
            let q = old_r / r;
            (old_r, r) = (r, old_r - q * r);
            (old_t, t) = (t, old_t - q * t);
        }

        if old_t < 0 {
            (old_t + m as i128) as u128
        } else {
            old_t as u128
        }
    }

    /// Add two RNS numbers
    pub fn add(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        assert_eq!(a.len(), self.primes.len());
        assert_eq!(b.len(), self.primes.len());

        a.iter()
            .zip(b.iter())
            .zip(self.primes.iter())
            .map(|((&ai, &bi), &qi)| {
                let sum = ai as u128 + bi as u128;
                if sum >= qi as u128 {
                    (sum - qi as u128) as u64
                } else {
                    sum as u64
                }
            })
            .collect()
    }

    /// Subtract two RNS numbers
    pub fn sub(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        assert_eq!(a.len(), self.primes.len());
        assert_eq!(b.len(), self.primes.len());

        a.iter()
            .zip(b.iter())
            .zip(self.primes.iter())
            .map(
                |((&ai, &bi), &qi)| {
                    if ai >= bi {
                        ai - bi
                    } else {
                        qi - bi + ai
                    }
                },
            )
            .collect()
    }

    /// Multiply two RNS numbers
    pub fn mul(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        assert_eq!(a.len(), self.primes.len());
        assert_eq!(b.len(), self.primes.len());

        a.iter()
            .zip(b.iter())
            .zip(self.primes.iter())
            .map(|((&ai, &bi), &qi)| ((ai as u128 * bi as u128) % qi as u128) as u64)
            .collect()
    }

    /// Negate an RNS number
    pub fn neg(&self, a: &[u64]) -> Vec<u64> {
        a.iter()
            .zip(self.primes.iter())
            .map(|(&ai, &qi)| if ai == 0 { 0 } else { qi - ai })
            .collect()
    }
}

/// RNS Polynomial - coefficients stored as parallel limbs
///
/// `Debug` is intentionally redacted to prevent accidental leakage
/// of secret polynomial residues via logging or panic messages.
#[derive(Clone, Zeroize)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RNSPolynomial {
    /// Limbs: limbs[i] is the polynomial mod primes[i]
    pub limbs: Vec<Vec<u64>>,
    /// Polynomial degree
    pub n: usize,
}

impl std::fmt::Debug for RNSPolynomial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RNSPolynomial")
            .field("n", &self.n)
            .field("limbs", &self.limbs.len())
            .finish()
    }
}

impl Drop for RNSPolynomial {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RNSPolynomial {}

impl RNSPolynomial {
    /// Create from a single-modulus polynomial
    pub fn from_poly(poly: &[u64], ctx: &RNSContext) -> Self {
        let n = poly.len();
        let limbs = ctx
            .primes
            .iter()
            .map(|&q| poly.iter().map(|&c| c % q).collect())
            .collect();

        Self { limbs, n }
    }

    /// Create a zero polynomial
    pub fn zero(ctx: &RNSContext) -> Self {
        let limbs = vec![vec![0u64; ctx.n]; ctx.num_primes()];
        Self { limbs, n: ctx.n }
    }

    /// Add two RNS polynomials
    pub fn add(&self, other: &Self, ctx: &RNSContext) -> Self {
        assert_eq!(self.n, other.n);

        let limbs = self
            .limbs
            .iter()
            .zip(other.limbs.iter())
            .zip(ctx.primes.iter())
            .map(|((a, b), &q)| {
                a.iter()
                    .zip(b.iter())
                    .map(|(&ai, &bi)| {
                        let sum = ai as u128 + bi as u128;
                        if sum >= q as u128 {
                            (sum - q as u128) as u64
                        } else {
                            sum as u64
                        }
                    })
                    .collect()
            })
            .collect();

        Self { limbs, n: self.n }
    }

    /// Subtract two RNS polynomials
    pub fn sub(&self, other: &Self, ctx: &RNSContext) -> Self {
        assert_eq!(self.n, other.n);

        let limbs = self
            .limbs
            .iter()
            .zip(other.limbs.iter())
            .zip(ctx.primes.iter())
            .map(|((a, b), &q)| {
                a.iter()
                    .zip(b.iter())
                    .map(|(&ai, &bi)| if ai >= bi { ai - bi } else { q - bi + ai })
                    .collect()
            })
            .collect();

        Self { limbs, n: self.n }
    }

    /// Negate RNS polynomial
    pub fn neg(&self, ctx: &RNSContext) -> Self {
        let limbs = self
            .limbs
            .iter()
            .zip(ctx.primes.iter())
            .map(|(a, &q)| {
                a.iter()
                    .map(|&ai| if ai == 0 { 0 } else { q - ai })
                    .collect()
            })
            .collect();

        Self { limbs, n: self.n }
    }

    /// Multiply two RNS polynomials using parallel NTT
    pub fn mul(&self, other: &Self, ctx: &RNSContext) -> Self {
        assert_eq!(self.n, other.n);

        let limbs = self
            .limbs
            .iter()
            .zip(other.limbs.iter())
            .zip(ctx.ntt_engines.iter())
            .map(|((a, b), ntt)| ntt.multiply(a, b))
            .collect();

        Self { limbs, n: self.n }
    }

    /// Drop the last prime (for rescaling)
    pub fn drop_last_prime(&self, ctx: &RNSContext) -> Self {
        assert!(ctx.num_primes() > 1);

        let limbs = self.limbs[..self.limbs.len() - 1].to_vec();
        Self { limbs, n: self.n }
    }

    // =========================================================================
    // IN-PLACE OPERATIONS (zero-allocation hot path)
    // =========================================================================

    /// In-place addition: self += other (mod each prime)
    ///
    /// Modifies limbs in-place without allocating new Vecs.
    /// Use in relinearization loops and other hot paths.
    #[inline]
    pub fn add_assign_poly(&mut self, other: &Self, ctx: &RNSContext) {
        assert_eq!(self.n, other.n);
        for ((a_limb, b_limb), &q) in self
            .limbs
            .iter_mut()
            .zip(other.limbs.iter())
            .zip(ctx.primes.iter())
        {
            let q128 = q as u128;
            for (a, &b) in a_limb.iter_mut().zip(b_limb.iter()) {
                let sum = *a as u128 + b as u128;
                *a = if sum >= q128 {
                    (sum - q128) as u64
                } else {
                    sum as u64
                };
            }
        }
    }

    /// In-place subtraction: self -= other (mod each prime)
    ///
    /// Modifies limbs in-place without allocating new Vecs.
    #[inline]
    pub fn sub_assign_poly(&mut self, other: &Self, ctx: &RNSContext) {
        assert_eq!(self.n, other.n);
        for ((a_limb, b_limb), &q) in self
            .limbs
            .iter_mut()
            .zip(other.limbs.iter())
            .zip(ctx.primes.iter())
        {
            for (a, &b) in a_limb.iter_mut().zip(b_limb.iter()) {
                *a = if *a >= b { *a - b } else { q - b + *a };
            }
        }
    }

    /// In-place negation: self = -self (mod each prime)
    ///
    /// Modifies limbs in-place without allocating new Vecs.
    #[inline]
    pub fn neg_assign(&mut self, ctx: &RNSContext) {
        for (a_limb, &q) in self.limbs.iter_mut().zip(ctx.primes.iter()) {
            for a in a_limb.iter_mut() {
                *a = if *a == 0 { 0 } else { q - *a };
            }
        }
    }
}

/// Modular inverse using extended Euclidean algorithm

/// Reconstruct an integer from CRT residues into U256 using iterative CRT.
///
/// Assumes primes are pairwise coprime and the true value is in [0, Π p_i).
/// Exact product of u64 factors as little-endian u64 limbs (any size).
pub(crate) fn product_limbs_u64(factors: &[u64]) -> Vec<u64> {
    let mut limbs = vec![1u64];
    for &factor in factors {
        let mut carry = 0u128;
        for limb in &mut limbs {
            let product = *limb as u128 * factor as u128 + carry;
            *limb = product as u64;
            carry = product >> 64;
        }
        if carry != 0 {
            limbs.push(carry as u64);
        }
    }
    while limbs.len() > 1 && limbs.last() == Some(&0) {
        limbs.pop();
    }
    limbs
}

/// Bit length of a little-endian u64 limb value.
pub(crate) fn limbs_bit_length_u64(limbs: &[u64]) -> u32 {
    for index in (0..limbs.len()).rev() {
        if limbs[index] != 0 {
            return index as u32 * 64 + (64 - limbs[index].leading_zeros());
        }
    }
    0
}

/// Fixed-work reduction of a u64 value by a public u64 modulus.
///
/// The input may be a ciphertext-derived residue. Avoid hardware `%` in the
/// CRT hot path because its latency may depend on the dividend.
#[inline(always)]
pub(crate) fn mod_u64_word_ct(value: u64, modulus: u64) -> u64 {
    assert!(modulus != 0, "modulus must be nonzero");
    let modulus = modulus as u128;
    let mut remainder = 0u128;
    for bit_index in (0..64).rev() {
        remainder = (remainder << 1) | (((value >> bit_index) & 1) as u128);
        let borrow =
            core::hint::black_box((modulus.wrapping_sub(remainder.wrapping_add(1)) >> 127) & 1);
        let mask = borrow.wrapping_neg();
        remainder = remainder.wrapping_sub(modulus & mask);
    }
    remainder as u64
}

pub(crate) fn crt_reconstruct_u256(residues: &[u64], primes: &[u64]) -> U256 {
    assert!(!primes.is_empty(), "need primes");
    assert!(residues.len() >= primes.len(), "residue length mismatch");
    // Check before widening: a U512 product can itself wrap for a sufficiently
    // wide basis, so examining its upper limbs would not prove admission.
    let modulus = U256::checked_product_u64s(primes)
        .expect("crt_reconstruct_u256: prime product exceeds 256 bits");

    // A2 "No-Garner" Invariant: Use Parallel Summation CRT
    // x = (sum r_i * Mi * [Mi^-1 mod p_i]) mod M
    //
    // This is called from the K-Elimination production hot path
    // (`extract_k_rns_level_cached`, once per coefficient) with `residues`
    // that are secret-correlated winding-number residues. The loop used to
    // read `if ri == 0 { continue; }` -- skipping the `mod_inverse` call (an
    // extended-Euclid computation, "tens of iterations" per
    // `precompute_m_level_inverses`'s own doc comment) and both multiplies
    // whenever a secret residue happened to be exactly zero. That is a
    // textbook secret-dependent branch controlling a variable amount of
    // work, a strictly larger defect shape than a magnitude-dependent
    // division (F-2/F-3): the skip is unconditional and its trigger is a
    // single bit of the secret, not an average-case cost drift.
    //
    // The branch was a pure micro-optimisation, not a correctness
    // requirement: `mi`/`mi_mod_pi`/`inv` depend only on `primes` (public),
    // and when `ri == 0` the omitted `term` is exactly zero regardless, so
    // adding it back is a no-op. Removing the branch makes every iteration
    // do the identical fixed sequence of operations -- one `div_u64`, one
    // fixed 64-step residue reduction, one `mod_inverse`, two `mul_u128`,
    // and one `add` -- regardless of any residue's value.
    let mut sum = U512::zero();
    let m = U512::from_u256(modulus);

    for i in 0..primes.len() {
        let pi = primes[i];
        let ri = mod_u64_word_ct(residues[i], pi);

        let mi = m.div_u64(pi);
        let mi_mod_pi = mi.mod_u64(pi);
        let inv = mod_inverse(mi_mod_pi, pi);

        // term = ri * inv * Mi
        let weight = mi.mul_u128(inv as u128);
        let term = weight.mul_u128(ri as u128);
        sum = sum.add(term);
    }

    sum.mod_u256(modulus)
}

/// Precomputed, public-only constants for reconstructing a value from its
/// residues over a FIXED prime set, with fixed work per call.
///
/// [`crt_reconstruct_u256`] recomputes everything per call: the modulus
/// product, one extended-Euclid inverse and one wide division per prime, and
/// a 512-iteration bit-serial reduction. All of that depends only on the
/// (public) prime set, so it is built once here. Per call this does one
/// persistent-Montgomery REDC per prime, one wide multiply-accumulate per
/// prime, and exactly `k - 1` masked conditional subtracts of `M` -- no
/// division, no data-dependent branch, no secret-dependent iteration count.
///
/// Why `k - 1` subtracts suffice: each `y_i = r_i * (M_i^-1) mod p_i` is
/// canonical (`< p_i`), so `y_i * M_i < p_i * M_i = M` and the sum is `< k*M`.
/// Each masked subtract removes at most one `M`, so `k - 1` of them leave a
/// value in `[0, M)`, equal to the CRT value.
#[derive(Clone, Debug)]
pub(crate) struct CrtU256Plan {
    pm: Vec<super::persistent_montgomery::PersistentMontgomery>,
    /// `(M_i^-1 mod p_i)` in Montgomery form, so `REDC(r * inv_mont) = r * M_i^-1 mod p_i`.
    inv_mont: Vec<u64>,
    mi: Vec<U512>,
    m: U512,
}

impl CrtU256Plan {
    pub(crate) fn new(primes: &[u64]) -> Self {
        Self::try_new(primes)
            .expect("CrtU256Plan: need at least one prime and a product that fits in 256 bits")
    }

    /// `None` when there is nothing to reconstruct (no primes) or the prime
    /// product is wider than 256 bits, where a `U256` result is not the CRT
    /// value. Callers decide what that case means; there is no silent
    /// substitution in here.
    pub(crate) fn try_new(primes: &[u64]) -> Option<Self> {
        if primes.is_empty() {
            return None;
        }
        // Admission must happen before fixed-width widening: a product wider
        // than U512 can wrap back into apparently valid U256-sized limbs.
        let m = U512::from_u256(U256::checked_product_u64s(primes)?);
        let mut pm = Vec::with_capacity(primes.len());
        let mut inv_mont = Vec::with_capacity(primes.len());
        let mut mi_all = Vec::with_capacity(primes.len());
        for &p in primes {
            let ctx = super::persistent_montgomery::PersistentMontgomery::new(p);
            let mi = m.div_u64(p);
            let inv = mod_inverse(mi.mod_u64(p), p);
            inv_mont.push(ctx.enter(inv));
            pm.push(ctx);
            mi_all.push(mi);
        }
        Some(Self {
            pm,
            inv_mont,
            mi: mi_all,
            m,
        })
    }

    /// CRT value of `residues` over this plan's primes. `residues[i]` may be
    /// any `u64` (it need not be reduced mod `p_i`), matching
    /// [`crt_reconstruct_u256`].
    pub(crate) fn reconstruct(&self, residues: &[u64]) -> U256 {
        let k = self.pm.len();
        assert!(residues.len() >= k, "residue length mismatch");
        let mut sum = U512::zero();
        for i in 0..k {
            // t = r * inv_mont < 2^64 * p_i, the REDC input bound.
            let t = residues[i] as u128 * self.inv_mont[i] as u128;
            let y = self.pm[i].redc(t as u64, (t >> 64) as u64);
            sum = sum.add(self.mi[i].mul_u128(y as u128));
        }
        for _ in 1..k {
            let (difference, borrow) = sum.sub_borrow_mask_ct(self.m);
            sum = U512::select_mask_ct(sum, difference, borrow ^ 1);
        }
        sum.to_u256_truncated()
    }
}

/// Fixed-work division and remainder for a public nonzero 256-bit divisor.
///
/// Replaces the data-dependent bit-serial `U256::rem_u256` (one shift /
/// compare / subtract per bit of the dividend) on the rescale hot path. With
/// `L = bitlen(d)` and the public constant `mu = floor(2^256 / d)`:
/// `q = ((x >> (L-1)) * mu) >> (257-L)` underestimates `floor(x / d)` by at
/// most 3 for every `x < 2^256` (error terms: `x/2^256 < 1`, the two floors,
/// and `2^(L-1)/d <= 1`), so `r = x - q*d < 4d` and four masked conditional
/// subtracts finish for `2 <= d < 2^254`. For `d >= 2^254`, the exact quotient
/// is at most three, so three masked subtracts suffice without a reciprocal.
/// For `d = 1`, the quotient is `x` and the remainder is zero. Every dividend
/// takes the same instruction path for a given public divisor; shift counts,
/// path selection and setup depend only on `d`.
#[derive(Clone, Debug)]
pub(crate) struct FixedDivisor {
    d: U256,
    l: u32,
    mu: U256,
}

impl FixedDivisor {
    pub(crate) fn new(d: U256) -> Self {
        assert!(!d.is_zero(), "FixedDivisor: zero modulus");
        let l = d.bitlen();
        // d = 1 would require a 257-bit reciprocal. Large divisors use an
        // exact, bounded subtraction path and need no reciprocal either.
        if l == 1 || l >= 255 {
            return Self {
                d,
                l,
                mu: U256::zero(),
            };
        }
        // Public-modulus setup: mu = floor(2^256 / d) by bit-serial division.
        // Here d < 2^254, so doubling the running remainder cannot overflow.
        let mut rem = U256::zero();
        let mut mu = U256::zero();
        for i in (0..=256u32).rev() {
            rem = rem.shl1();
            if i == 256 {
                rem.lo |= 1;
            }
            mu = mu.shl1();
            if rem.ge(d) {
                rem = rem.sub(d);
                mu.lo |= 1;
            }
        }
        Self { d, l, mu }
    }

    /// `x >> n` for a public shift `n` in `0..256`.
    fn shr_public(x: U256, n: u32) -> U256 {
        if n == 0 {
            x
        } else if n < 128 {
            U256 {
                lo: (x.lo >> n) | (x.hi << (128 - n)),
                hi: x.hi >> n,
            }
        } else if n == 128 {
            U256 { lo: x.hi, hi: 0 }
        } else {
            U256 {
                lo: x.hi >> (n - 128),
                hi: 0,
            }
        }
    }

    /// Bits `[n, n + 256)` of the 512-bit product `limbs` (public `n < 512`).
    fn shr_wide_public(limbs: [u128; 4], n: u32) -> U256 {
        let word = (n / 128) as usize;
        let bit = n % 128;
        let at = |i: usize| -> u128 {
            if i < 4 {
                limbs[i]
            } else {
                0
            }
        };
        let part = |i: usize| -> u128 {
            if bit == 0 {
                at(i)
            } else {
                (at(i) >> bit) | (at(i + 1) << (128 - bit))
            }
        };
        U256 {
            lo: part(word),
            hi: part(word + 1),
        }
    }

    /// Full 256x256 -> 512-bit product as little-endian 128-bit limbs.
    fn mul_wide(a: U256, b: U256) -> [u128; 4] {
        let (p00_lo, p00_hi) = U256::wide_mul_256(a.lo, b.lo);
        let (p01_lo, p01_hi) = U256::wide_mul_256(a.lo, b.hi);
        let (p10_lo, p10_hi) = U256::wide_mul_256(a.hi, b.lo);
        let (p11_lo, p11_hi) = U256::wide_mul_256(a.hi, b.hi);
        let mut out = [p00_lo, p00_hi, p11_lo, p11_hi];
        let mut add_at = |idx: usize, v: u128| {
            let mut carry = v;
            // Full-length carry chain (no early exit): fixed work per call.
            let mut i = idx;
            while i < 4 {
                let (s, c) = out[i].overflowing_add(carry);
                out[i] = s;
                carry = c as u128;
                i += 1;
            }
        };
        add_at(1, p01_lo);
        add_at(2, p01_hi);
        add_at(1, p10_lo);
        add_at(2, p10_hi);
        out
    }

    /// Exact `(floor(x / d), x mod d)` across the full U256 dividend domain.
    fn div_rem(&self, x: U256) -> (U256, U256) {
        // These branches depend only on the public divisor, never on x.
        if self.l == 1 {
            return (x, U256::zero());
        }
        if self.l >= 255 {
            let mut q = U256::zero();
            let mut r = x;
            for _ in 0..3 {
                let ge = r.ge_mask_ct(self.d);
                r = U256::select_mask_ct(r, r.sub_ct(self.d), ge);
                q = U256::select_mask_ct(q, q.add_ct(U256::one()), ge);
            }
            return (q, r);
        }
        let x1 = Self::shr_public(x, self.l - 1);
        let prod = Self::mul_wide(x1, self.mu);
        let mut q = Self::shr_wide_public(prod, 257 - self.l);
        let mut r = x.sub_ct(q.mul_low(self.d));
        for _ in 0..4 {
            let ge = r.ge_mask_ct(self.d);
            r = U256::select_mask_ct(r, r.sub_ct(self.d), ge);
            q = U256::select_mask_ct(q, q.add_ct(U256::one()), ge);
        }
        (q, r)
    }

    /// `min(floor(x / d), upper)` rounded to nearest (`+1` when the remainder
    /// against the capped quotient is at least `ceil(d/2)`), with exactly the
    /// semantics of the former binary-search `round_div_u256_small` for every
    /// input, including quotients above `upper`. Fixed work for a given public
    /// divisor, followed by a masked cap and masked rounding.
    pub(crate) fn round_div_capped(&self, x: U256, upper: u64) -> u64 {
        let (q, _) = self.div_rem(x);
        let upper_u = U256::from_u64(upper);
        let q_in_range = upper_u.ge_mask_ct(q);
        let qc = U256::select_mask_ct(upper_u, q, q_in_range);
        // qc <= floor(x/d), so this product is exact and cannot overflow.
        let rem = x.sub_ct(qc.mul_low(self.d));
        let threshold = self.d.sub_ct(self.d.shr1());
        let bump = (rem.ge_mask_ct(threshold) & 1) as u64;
        (qc.lo as u64).saturating_add(bump)
    }

    /// `x mod d`.
    pub(crate) fn rem(&self, x: U256) -> U256 {
        self.div_rem(x).1
    }
}

/// Fixed-work reduction of a 256-bit value (and of a product of two reduced
/// words) modulo one public odd prime `p < 2^63`, on the persistent-Montgomery
/// engine. Replaces the 256-iteration bit-serial `U256::mod_u64_ct` and the
/// variable-time u128 `%` on the K-Elimination hot path.
///
/// `v mod p` is the sum of four terms `limb_k * 2^(64k)`. With the per-prime
/// constants `c_k = (2^(64k) mod p) * R mod p` precomputed here,
/// `REDC(limb_k * c_k) = limb_k * 2^(64k) mod p` (input `< 2^64 * p`, the REDC
/// bound), and four canonical values add with the branchless modular `add`.
/// No division, no data-dependent branch or iteration count; `p` is public,
/// only the dividend is secret-correlated.
#[derive(Clone, Debug)]
pub(crate) struct PrimeReducer {
    pm: super::persistent_montgomery::PersistentMontgomery,
    limb_const: [u64; 4],
}

impl PrimeReducer {
    pub(crate) fn new(p: u64) -> Self {
        let pm = super::persistent_montgomery::PersistentMontgomery::new(p);
        // Public-modulus setup only (runs once per prime).
        let two64 = ((1u128 << 64) % p as u128) as u64;
        let mut pow = 1u64 % p;
        let mut limb_const = [0u64; 4];
        for c in &mut limb_const {
            *c = pm.enter(pow);
            pow = ((pow as u128 * two64 as u128) % p as u128) as u64;
        }
        Self { pm, limb_const }
    }

    /// `v mod p`.
    #[inline]
    pub(crate) fn reduce_u256(&self, v: U256) -> u64 {
        let limbs = [
            v.lo as u64,
            (v.lo >> 64) as u64,
            v.hi as u64,
            (v.hi >> 64) as u64,
        ];
        let mut acc = 0u64;
        for (limb, c) in limbs.iter().zip(&self.limb_const) {
            let t = *limb as u128 * *c as u128;
            acc = self.pm.add(acc, self.pm.redc(t as u64, (t >> 64) as u64));
        }
        acc
    }

    /// `a * b mod p` for plain (non-Montgomery) `a, b < p`.
    #[inline]
    pub(crate) fn mul_plain(&self, a: u64, b: u64) -> u64 {
        self.pm.mul(a, self.pm.enter(b))
    }
}

pub(crate) fn mod_inverse(a: u64, m: u64) -> u64 {
    let mut mn = (m as i128, a as i128);
    let mut xy = (0i128, 1i128);

    while mn.1 != 0 {
        let q = mn.0 / mn.1;
        mn = (mn.1, mn.0 - q * mn.1);
        xy = (xy.1, xy.0 - q * xy.1);
    }

    while xy.0 < 0 {
        xy.0 += m as i128;
    }
    (xy.0 % m as i128) as u64
}

/// Variable-time inverse of public setup values over the full u128 range.
/// Euclidean coefficients stay reduced modulo `m`, avoiding signed narrowing.
fn mod_inverse_u128(a: u128, m: u128) -> Option<u128> {
    if m <= 1 {
        return None;
    }
    let (mut remainder, mut next_remainder) = (m, a % m);
    let (mut coefficient, mut next_coefficient) = (0, 1);
    while next_remainder != 0 {
        let quotient = remainder / next_remainder;
        let following_remainder = remainder - quotient * next_remainder;
        let scaled = mul_mod_u128(quotient, next_coefficient, m);
        let following_coefficient = if coefficient >= scaled {
            coefficient - scaled
        } else {
            m - (scaled - coefficient)
        };
        (remainder, next_remainder) = (next_remainder, following_remainder);
        (coefficient, next_coefficient) = (next_coefficient, following_coefficient);
    }
    (remainder == 1).then_some(coefficient)
}

// ============================================================================
// Dual-RNS Architecture for Finite-Depth BFV Evaluation
// ============================================================================
//
// The key insight from the QMNF papers:
// - Main RNS: 3 primes for computation (M = q0 × q1 × q2)
// - Anchor RNS: 2 additional coprime primes (A = a0 × a1)
// - K-Elimination: Exact division using both systems
//
// After tensor product, coefficient v exists in both systems:
//   v_m = v mod M (stored across main RNS limbs)
//   v_a = v mod A (stored across anchor RNS limbs)
//
// K-Elimination reconstructs v exactly:
//   k = ((v_a - v_m) × M⁻¹) mod A
//   v = v_m + k × M
//
// Then exact division by q_last (the prime being dropped):
//   result = v / q_last  (exact because q_last | v in valid FHE)

/// Dual-RNS Context for BFV Evaluation with K-Elimination
///
/// Maintains two independent RNS systems that together enable exact
/// reconstruction of values larger than either system's modulus product.
///
/// NOTE: With 5+ anchor primes, anchor_product may not fit in u128.
/// K-Elimination is done per-limb in RNS domain, then k is reconstructed
/// using a subset of 3 primes (sufficient since k < N×Q²/M ≈ 10²¹).
/// Per-anchor modular inverses of a fixed `M_level`, precomputed once and
/// reused across many `extract_k_rns_level_cached` calls against that same
/// level. See `DualRNSContext::precompute_m_level_inverses`.
#[derive(Clone, Debug)]
pub(crate) struct MLevelInverses {
    inv: Vec<u64>,
}

pub struct DualRNSContext {
    /// Main RNS system for FHE computation
    pub main: RNSContext,
    /// Anchor RNS system for K-Elimination
    pub anchor: RNSContext,
    /// Legacy u128 snapshot of M; zero when M exceeds u128.
    /// Arithmetic must use checked or residue metadata instead.
    pub main_product: u128,
    /// Exact anchor product when it fits in 256 bits; no overflow sentinel.
    /// Arbitrarily wide products remain available in `anchor_product_limbs`.
    pub anchor_product: Option<U256>,
    /// Exact M when it fits in u128, `None` otherwise — the non-sentinel
    /// counterpart of `main_product` (see dual_rns_context_metadata_regression.rs)
    pub main_product_checked: Option<u128>,
    /// Exact M as little-endian u64 limbs — valid for any M size
    pub main_product_limbs: Vec<u64>,
    /// Exact bit length of M
    pub main_product_bit_length: u32,
    /// Exact A when it fits in u128, `None` otherwise — the non-sentinel
    /// narrow view of `anchor_product`
    pub anchor_product_checked: Option<u128>,
    /// Exact A as little-endian u64 limbs — valid for any A size
    pub anchor_product_limbs: Vec<u64>,
    /// Exact bit length of A
    pub anchor_product_bit_length: u32,
    /// Exact M⁻¹ mod A when A fits u128 and the inverse exists, even for wide M.
    pub main_inv_anchor_checked: Option<u128>,
    /// Compatibility snapshot of `main_inv_anchor_checked`.
    /// Valid only when that field is `Some`; otherwise zero is unavailable
    /// metadata, never an arithmetic input or a capacity decision.
    pub main_inv_anchor: u128,
    /// M⁻¹ mod pi for each anchor prime (for RNS-domain K-Elim)
    pub main_inv_anchor_rns: Vec<u64>,
    /// Polynomial degree
    pub n: usize,
    /// Lazily built CRT reconstruction constants for the K-Elimination
    /// anchor set; see [`CrtU256Plan`].
    pub(crate) k_crt: std::sync::OnceLock<CrtU256Plan>,
    /// Lazily built per-anchor-prime reducers; see [`PrimeReducer`].
    pub(crate) anchor_reducers: std::sync::OnceLock<Vec<PrimeReducer>>,
}

#[cfg(test)]
pub(crate) mod k_probe {
    // Process-global, NOT thread-local: `extract_k_rns_level_cached` runs
    // inside `run_limb_lanes`, which under the (default-on) `accelerated`
    // feature dispatches coefficient chunks across UNHAL/MANA worker
    // threads. A thread-local recorder only sees whichever thread called
    // `start()` -- every sample from a worker thread is silently dropped.
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};
    static SAMPLES: OnceLock<Mutex<Vec<(bool, u32)>>> = OnceLock::new();
    static RECORDING: AtomicBool = AtomicBool::new(false);
    fn samples() -> &'static Mutex<Vec<(bool, u32)>> {
        SAMPLES.get_or_init(|| Mutex::new(Vec::new()))
    }
    pub fn start() {
        samples().lock().unwrap().clear();
        RECORDING.store(true, Ordering::SeqCst);
    }
    pub fn stop() -> Vec<(bool, u32)> {
        RECORDING.store(false, Ordering::SeqCst);
        samples().lock().unwrap().clone()
    }
    /// Whether a measurement is in progress. Callers gate the (data-dependent)
    /// sign/bit-length computation on this, so test builds that are NOT
    /// recording -- notably the dudect timing tests -- run the same
    /// branch-free body as production instead of timing the instrumentation.
    pub(crate) fn is_recording() -> bool {
        RECORDING.load(Ordering::Relaxed)
    }
    pub(crate) fn record(is_neg: bool, bits: u32) {
        if RECORDING.load(Ordering::SeqCst) {
            samples().lock().unwrap().push((is_neg, bits));
        }
    }
}

impl DualRNSContext {
    /// Create dual-RNS context from main and anchor prime sets
    ///
    /// Requirements:
    /// - All primes must be coprime (distinct NTT-friendly primes satisfy this)
    /// - anchor_product must be large enough to uniquely identify k
    ///
    /// Products above u128 require RNS-domain K-Elimination. The checked
    /// 256-bit view is `None` above 256 bits; limb metadata remains exact.
    pub fn new(main_primes: Vec<u64>, anchor_primes: Vec<u64>, n: usize) -> Self {
        // Verify no overlap between main and anchor
        for &mp in &main_primes {
            for &ap in &anchor_primes {
                assert_ne!(mp, ap, "Main and anchor primes must be disjoint");
            }
        }

        // Verify anchor primes are NTT-compatible with N
        // NTT requires: (p-1) % 2n == 0 (2n-th root of unity exists)
        let two_n = 2 * n as u64;
        for &ap in &anchor_primes {
            assert!(
                (ap - 1) % two_n == 0,
                "Anchor prime {} is not NTT-compatible with N={}: (p-1) % 2n = {} != 0",
                ap,
                n,
                (ap - 1) % two_n
            );
        }

        let main = RNSContext::new(main_primes.clone(), n);
        let anchor = RNSContext::new(anchor_primes.clone(), n);

        let main_product = main.product;

        let anchor_product = U256::checked_product_u64s(&anchor_primes);
        let anchor_product_checked = anchor_product.filter(|a| a.hi == 0).map(|a| a.lo);

        // Reduce the true prime-factor product, not the legacy u128 snapshot:
        // main.product is zero when M exceeds u128.
        let main_inv_anchor_rns: Vec<u64> = anchor_primes
            .iter()
            .map(|&pi| {
                let m_mod_pi = main_primes
                    .iter()
                    .fold(1u128, |product, &p| product * p as u128 % pi as u128);
                mod_inverse(m_mod_pi as u64, pi)
            })
            .collect();

        // A can fit u128 even when M does not. All modular products must also
        // support A above i128::MAX without overflowing their intermediates.
        let main_inv_anchor_checked = anchor_product_checked.and_then(|a| {
            let main_mod_anchor = main_primes
                .iter()
                .fold(1u128, |product, &p| mul_mod_u128(product, p as u128, a));
            mod_inverse_u128(main_mod_anchor, a)
        });
        let main_inv_anchor = main_inv_anchor_checked.unwrap_or_default();

        // Exact non-sentinel product metadata (valid for any product size;
        // the legacy u128 `main_product` still uses a zero sentinel).
        let main_product_limbs = product_limbs_u64(&main.primes);
        let main_product_bit_length = limbs_bit_length_u64(&main_product_limbs);
        let main_product_checked = main_primes
            .iter()
            .try_fold(1u128, |product, &p| product.checked_mul(p as u128));
        let anchor_product_limbs = product_limbs_u64(&anchor.primes);
        let anchor_product_bit_length = limbs_bit_length_u64(&anchor_product_limbs);

        Self {
            main,
            anchor,
            main_product,
            anchor_product,
            main_product_checked,
            main_product_limbs,
            main_product_bit_length,
            anchor_product_checked,
            anchor_product_limbs,
            anchor_product_bit_length,
            main_inv_anchor_checked,
            main_inv_anchor,
            main_inv_anchor_rns,
            n,
            k_crt: std::sync::OnceLock::new(),
            anchor_reducers: std::sync::OnceLock::new(),
        }
    }

    /// One [`PrimeReducer`] per anchor prime, built once on first use.
    pub(crate) fn anchor_reducers(&self) -> &[PrimeReducer] {
        self.anchor_reducers.get_or_init(|| {
            self.anchor
                .primes
                .iter()
                .map(|&p| PrimeReducer::new(p))
                .collect()
        })
    }

    /// CRT reconstruction plan over the K-Elimination anchor primes, built
    /// once on first use (public constants only).
    pub(crate) fn k_crt_plan(&self) -> &CrtU256Plan {
        self.k_crt.get_or_init(|| {
            CrtU256Plan::new(&self.anchor.primes[..self.k_reconstruction_anchor_count()])
        })
    }

    /// Canonical anchor primes for a given polynomial degree N.
    ///
    /// Returns the deterministic set of NTT-compatible anchor primes used by
    /// both work and boot contexts. This is the single source of truth —
    /// `for_fhe()` delegates here, and bootstrap invariant checks compare
    /// against this list to detect anchor drift.
    ///
    /// All primes satisfy (p-1) % (2*n) == 0 for supported n values and are
    /// > 2×10^9 (above max rescaled coefficient ~1.3×10^9).
    pub fn canonical_anchor_primes_for_n(n: usize) -> Vec<u64> {
        // NTT-compatible anchor primes for Q²×N capacity (ct×ct multiplication)
        // All satisfy: (p-1) % 2n == 0 for NTT compatibility. The base list
        // covers n <= 16384; the n = 32768 branch substitutes 2^16 lanes.
        // All > 2×10^9 (above max rescaled coefficient ~1.3×10^9)
        //
        // n <= 8192 (secure_128, secure_128_deep, hardware_opt): 7 primes,
        //   A ≈ 220 bits. Two revisions of this comment are worth keeping,
        //   because both were wrong in a way the next revision needs to
        //   avoid repeating.
        //
        //   (1) Was 5 -> 8 on 2026-08-28, WITHOUT measuring the real winding
        //   -- reasoned from "the tensor product overflows M*A" and added
        //   lanes until that crude formula fit.
        //
        //   (2) Reverted 8 -> 5 the same day. The revert's own reasoning was
        //   correct AS FAR AS IT WENT -- the basis is not a magnitude
        //   container, and growing it to make X fit inside M*A treats a
        //   winding question as a lane-count question. But it did not
        //   measure the real k either, and concluded from that same crude
        //   M*A formula (fixed differently) that 5 anchors already had
        //   margin: "depth-1 max |true signed k| = 152 bits, half-capacity
        //   A5/2 = 158 bits" -- a real measurement, but of ONE squaring at
        //   ONE seed, not the actual worst case.
        //
        //   Measured directly this time, 720,896 samples of `k` from
        //   `extract_k_rns_level_cached`'s own live capacity check (not
        //   estimated from any formula), across every message pair
        //   `mul_dual_public` was run on for `secure_128`: max |k| = 153
        //   bits against the 5-anchor A/2 = 158 bits -- 5 bits of margin.
        //   The SAME config's `mul_dual_symmetric` at a fixed seed reproduces
        //   `test_secure_128_mul_dual_symmetric`'s `2*3 -> 25915` failure
        //   with max |k| = 156 bits against A/2 = 158 bits -- 2 bits. Both
        //   failing tests and this measurement agree: the 5-anchor basis for
        //   THIS chain (4 main primes since the 2026-08-26 recut, not the 3
        //   either revision above was reasoning about) is genuinely, not
        //   apparently, too tight.
        //
        //   So (1)'s conclusion was right for the wrong reason, and (2)'s
        //   revert threw it out for a correct principle applied to an
        //   insufficient measurement. The anchor set's job really is to
        //   RESOLVE the winding by phase differential
        //   (k = (v_A - v_M) * M^-1 mod A, exact while k < A) rather than to
        //   contain the tensor product -- but resolving it still needs A
        //   large enough for the k this chain actually produces, and no
        //   amount of cleverness in HOW k is recovered changes k's own
        //   magnitude, which is a property of N and Q, not of the recovery
        //   algorithm. 7 primes (A ≈ 220 bits) gives 37 bits of real,
        //   measured margin -- generous without being arbitrary: it also
        //   clears `audit_capacity`'s separate, cruder M*A-vs-N*Q^2 pre-
        //   flight check under 80%, so that check did not need touching.
        //   `mul_dual_public_winding_margin_measured_directly`
        //   (ops/rns_fhe.rs) re-measures this on every run.
        //
        // n = 16384 (secure_192, secure_256): 10 primes, A ≈ 315 bits.
        //   secure_256 (Q ≈ 175 bits): M×A ≈ 490 bits > N×Q² ≈ 364 bits,
        //     74% utilization — below the 80% strict gate that public-mode
        //     multiplication enforces (`BoundaryDiagnostic::to_result(true)`
        //     errors on WarningApproaching >= 80%, not just Critical >= 90%).
        //   secure_192 (Q ≈ 146 bits): M×A ≈ 461 bits > N×Q² ≈ 306 bits,
        //     66% utilization. With the old 5-prime set secure_192 sat at
        //     100% utilization (306 required vs 303 capacity) and secure_256
        //     failed outright — both now have real margin.
        //   k reconstruction in U256 uses the first
        //   K_RECONSTRUCTION_MAX_ANCHORS = 8 primes (A_recon ≈ 251 bits,
        //   inside U256's Garner ceiling); the remaining lanes act as
        //   integrity witnesses — see `extract_k_rns_level`.
        //
        // k reconstruction lower bound uses first 3 primes: product ≈ 1.14×10^28 >> k_max ≈ 10^21
        let mut primes = vec![
            2013265921, // 15 × 2^27 + 1    (~31 bits)
            2281701377, // 17 × 2^27 + 1    (~31 bits)
            2483027969, // 37 × 2^26 + 1    (~32 bits)
            2885681153, // 43 × 2^26 + 1    (~32 bits)
            3221225473, // 3 × 2^30 + 1     (~32 bits)
            3221422081, // EXPERIMENT: 7th anchor test
            3222306817, // EXPERIMENT: 7th anchor test
        ];
        if n == 32768 {
            // The doubled native chart needs 2^16 | (p-1). Keep the six
            // compatible anchors above and replace the four 2^15-only lanes
            // with independently prime-tested 2^16 lanes. The first three
            // still exceed max(main q) * n for the 63-bit chart primes.
            primes.truncate(6);
            primes.extend_from_slice(&[
                3223453697, // 49186 × 2^16 + 1
                3224371201, // 49200 × 2^16 + 1
                3225026561, // 49210 × 2^16 + 1
                3225747457, // 49221 × 2^16 + 1
            ]);
        } else if n >= 16384 {
            primes.extend_from_slice(&[
                3222372353, // 98339 × 2^15 + 1 (~32 bits)
                3222568961, // 98345 × 2^15 + 1 (~32 bits)
                3222962177, // 98357 × 2^15 + 1 (~32 bits)
            ]);
        }
        primes
    }

    /// Number of leading anchor primes used for U256 k reconstruction.
    ///
    /// The full anchor basis may exceed U256's Garner ceiling (10 primes is
    /// A ≈ 315 bits > 256 for n = 16384); the first 8 (A_recon ≈ 251 bits)
    /// always fit. Any legitimate k is far smaller than A_recon (the 80%
    /// capacity gate caps k below ~217 bits for secure_256), and anchor
    /// lanes beyond this count are verified as integrity witnesses in
    /// `extract_k_rns_level` so an over-capacity k fails loudly instead of
    /// silently wrapping.
    ///
    /// Seven-anchor bases (n <= 8192) use every anchor for reconstruction;
    /// ten-anchor bases use the first eight and check the remaining witnesses.
    pub(crate) fn k_reconstruction_anchor_count(&self) -> usize {
        const K_RECONSTRUCTION_MAX_ANCHORS: usize = 8;
        self.anchor.primes.len().min(K_RECONSTRUCTION_MAX_ANCHORS)
    }

    /// Exact comparison of the first-3-anchor product against the
    /// K-Elimination winding bound `q_max * n`, with both limb vectors for
    /// diagnostics. Shared by the construction-time assertion in
    /// [`Self::for_fhe`] and the fallible [`Self::validate_fhe_basis`], so the
    /// two cannot drift apart.
    fn anchor3_capacity_order(
        anchor_primes: &[u64],
        q_max: u64,
        n: usize,
    ) -> (core::cmp::Ordering, Vec<u64>, Vec<u64>) {
        // Rust targets have at most 64-bit usize; retain this as a
        // compile-time requirement rather than a fallible setup cast.
        const { assert!(usize::BITS <= u64::BITS) };
        let k_max_bound = product_limbs_u64(&[q_max, n as u64]);
        let anchor3_product = product_limbs_u64(&anchor_primes[..anchor_primes.len().min(3)]);
        let capacity_order = anchor3_product
            .len()
            .cmp(&k_max_bound.len())
            .then_with(|| anchor3_product.iter().rev().cmp(k_max_bound.iter().rev()));
        (capacity_order, anchor3_product, k_max_bound)
    }

    /// Fallible mirror of every construction-time assertion that
    /// [`Self::for_fhe`], [`Self::new`], [`RNSContext::new`] and the NTT /
    /// Montgomery constructors beneath them apply to a caller-supplied main
    /// basis and ring degree (issue #85 item 4).
    ///
    /// A fallible constructor calls this once, first; the infallible
    /// constructors it then runs keep their assertions as internal
    /// invariants that this function has already established:
    ///
    /// | assertion (infallible path)                                   | refused here as |
    /// |----------------------------------------------------------------|-----------------|
    /// | `RNSContext::new`: `n.is_power_of_two()`; FFT engine `n >= 2`  | ring degree     |
    /// | `Self::new`: `(anchor - 1) % 2n == 0` (and `2n != 0`)          | ring degree unsupported by the canonical anchors |
    /// | `MontgomeryContext::new`: `q > 1`, odd, `q < 2^63`             | main modulus not an NTT prime |
    /// | `NTTEngine::new`: prime `q`, `2n` divides `q - 1`              | main modulus not an NTT prime |
    /// | `RNSContext::new`: primes pairwise distinct                    | repeated main prime |
    /// | `Self::new`: main and anchor primes disjoint                   | main prime collides with an anchor |
    /// | `Self::for_fhe`: first-3-anchor product exceeds `q_max * n`    | anchor capacity |
    ///
    /// An empty `main_primes` passes: the lane count is the caller's rule
    /// (`RNSFHEContext::try_new` requires at least two and says so itself).
    /// The work is a few integer operations and one deterministic
    /// Miller-Rabin test per main prime; no engine or table is built.
    pub(crate) fn validate_fhe_basis(main_primes: &[u64], n: usize) -> Nine65Result<()> {
        let invalid = |message: String| Nine65Error::ConfigError { message };

        if !n.is_power_of_two() || n < 2 {
            return Err(invalid(format!(
                "ring degree N must be a power of two and at least 2, got {n}"
            )));
        }
        let two_n = n
            .checked_mul(2)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| invalid(format!("2N does not fit in u64 for N={n}")))?;

        let anchor_primes = Self::canonical_anchor_primes_for_n(n);
        for &anchor in &anchor_primes {
            if (anchor - 1) % two_n != 0 {
                return Err(invalid(format!(
                    "ring degree N={n} is not supported: canonical anchor prime {anchor} \
                     is not NTT-compatible with 2N={two_n}"
                )));
            }
        }

        for (index, &prime) in main_primes.iter().enumerate() {
            if prime >= (1u64 << 63) || !crate::params::is_prime(prime) {
                return Err(invalid(format!(
                    "main modulus {prime} must be a prime below 2^63"
                )));
            }
            if (prime - 1) % two_n != 0 {
                return Err(invalid(format!(
                    "main prime {prime} is not NTT-compatible with N={n}: \
                     2N={two_n} does not divide {}",
                    prime - 1
                )));
            }
            if main_primes[..index].contains(&prime) {
                return Err(invalid(format!("main prime {prime} is repeated")));
            }
            if anchor_primes.contains(&prime) {
                return Err(invalid(format!(
                    "main prime {prime} collides with a canonical anchor prime for N={n}"
                )));
            }
        }

        if let Some(&q_max) = main_primes.iter().max() {
            let (capacity_order, _, _) = Self::anchor3_capacity_order(&anchor_primes, q_max, n);
            if capacity_order != core::cmp::Ordering::Greater {
                return Err(invalid(format!(
                    "anchor capacity insufficient for N={n}, max main prime {q_max}: the \
                     first-3-anchor product must exceed q_max * N"
                )));
            }
        }
        Ok(())
    }

    /// Create optimized dual-RNS for FHE with full ct×ct capacity
    ///
    /// Uses NTT-compatible anchor primes selected by ring dimension
    /// (see `canonical_anchor_primes_for_n`): 7 primes (A ≈ 220 bits) for
    /// n <= 8192, 10 primes (A ≈ 315 bits) for n = 16384 and 32768, sufficient for
    /// ct×ct tensor products at every secure tier including secure_256
    /// (N×Q² ≈ 364 bits < M×A ≈ 490 bits, 74% utilization).
    ///
    /// Anchor primes satisfy: (p-1) % 2n == 0 for NTT compatibility.
    /// All anchor primes > 2×10^9 (above max rescaled coefficient ~1.3×10^9).
    ///
    /// k reconstruction uses first 3 primes: product ≈ 1.14×10^28 >> k_max.
    /// Anchor product does NOT fit in u128 — K-Elimination uses RNS-domain path.
    pub fn for_fhe(main_primes: &[u64], n: usize) -> Self {
        let anchor_primes = Self::canonical_anchor_primes_for_n(n);

        // Invariant: ct×ct multiplication requires >= 5 anchor primes to cover
        // N×Q² intermediate values. This assertion fires at startup, not mid-operation.
        assert!(
            anchor_primes.len() >= 5,
            "DualRNSContext::for_fhe requires >= 5 anchor primes for ct×ct capacity, \
             but canonical_anchor_primes_for_n({}) returned {}. \
             This is a bug in canonical_anchor_primes_for_n().",
            n,
            anchor_primes.len()
        );

        // Invariant: The product of the first 3 anchor primes must exceed k_max.
        // k_max ≈ Q * N where Q is the largest main prime and N is the degree.
        // Product of first 3 canonical anchors ≈ 1.14×10^28, k_max ≈ 10^21 for
        // secure_128. We verify at startup so misconfigured anchor sets fail loudly.
        if let Some(&q_max) = main_primes.iter().max() {
            let (capacity_order, anchor3_product, k_max_bound) =
                Self::anchor3_capacity_order(&anchor_primes, q_max, n);
            assert!(
                capacity_order == core::cmp::Ordering::Greater,
                "Anchor capacity insufficient for config n={}, max_prime={}: \
                 first-3-anchor product limbs ({:?}) must exceed k_max bound limbs ({:?}). \
                 Increase anchor prime count or use larger anchors.",
                n,
                q_max,
                anchor3_product,
                k_max_bound
            );
        }

        Self::new(main_primes.to_vec(), anchor_primes, n)
    }

    /// Exact bit length of the full anchor product, including products beyond
    /// fixed-width scalar representations. Summing factor widths overestimates it.
    ///
    /// Values reconstructed via K-Elimination must fit within this capacity.
    /// Approaching 80-90% of this boundary indicates anchor drift risk for
    /// large N configurations (secure_256 with N=16384).
    pub fn anchor_capacity_bits(&self) -> u32 {
        self.anchor_product_bit_length
    }

    /// Bit-length of the first-3-anchor product (k-reconstruction bound).
    ///
    /// This prefix supplies the startup winding bound in `for_fhe`.
    /// Level-aware reconstruction may use more anchor primes.
    pub fn anchor3_capacity_bits(&self) -> u32 {
        limbs_bit_length_u64(&product_limbs_u64(
            &self.anchor.primes[..self.anchor.primes.len().min(3)],
        ))
    }

    /// Check proximity of a k-value to the anchor3 reconstruction bound.
    ///
    /// The k value in K-Elimination (`k = (vβ - vα) × αcap⁻¹ mod βcap`) must
    /// fit within the first-3-anchor product (≈93 bits for canonical anchors).
    /// Values approaching 80% (74 bits) or 90% (84 bits) of this bound indicate
    /// anchor capacity drift — especially relevant for large-N configurations.
    ///
    /// # Usage
    /// Called before or after ct×ct to verify k is not approaching boundary.
    ///
    /// ```ignore
    /// let report = ctx.check_k_proximity(k_bits);
    /// if report.region >= CapacityRegion::Warn80 {
    ///     eprintln!("[anchor] k at {}% of anchor3 capacity ({}/{} bits)",
    ///         report.utilization_pct, report.value_bits, report.capacity_bits);
    /// }
    /// ```
    pub fn check_k_proximity(&self, k_bits: u32) -> crate::arithmetic::boundary::CapacityReport {
        use crate::arithmetic::boundary::capacity_proximity_bits;
        capacity_proximity_bits(k_bits, self.anchor3_capacity_bits())
    }

    /// Check proximity of an intermediate value to the full anchor capacity.
    ///
    /// For intermediate values during RNS reconstruction (not just k),
    /// checks against the full anchor product bit-length (≈158 bits for
    /// canonical 5 anchors). Approaching 80%/90% of this bound means
    /// the anchor set may be too small for the current N and Q.
    ///
    /// This is the check relevant to the "anchor capacity drift at 158 bits
    /// for very large N at secure_256" concern.
    pub fn check_intermediate_proximity(
        &self,
        value_bits: u32,
    ) -> crate::arithmetic::boundary::CapacityReport {
        use crate::arithmetic::boundary::capacity_proximity_bits;
        capacity_proximity_bits(value_bits, self.anchor_capacity_bits())
    }

    /// Compute the maximum intermediate value bit-length for this config.
    ///
    /// During ct×ct tensor product, intermediate values can reach approximately
    /// N × Q² where Q is the largest main prime. Returns the exact bit length
    /// of that public bound rather than a sum of factor widths.
    ///
    /// If this value approaches `anchor_capacity_bits()`, the anchor set is
    /// insufficient for this (N, Q) configuration.
    pub fn max_intermediate_bits(&self) -> u32 {
        let Some(&q_max) = self.main.primes.iter().max() else {
            return 0;
        };
        const { assert!(usize::BITS <= u64::BITS) };
        let degree = self.n as u64;
        limbs_bit_length_u64(&product_limbs_u64(&[degree, q_max, q_max]))
    }

    /// Convert value to dual-RNS representation
    pub fn from_u128(&self, x: u128) -> DualRNSValue {
        // Main limbs: x mod each main prime
        let main_limbs: Vec<u64> = self
            .main
            .primes
            .iter()
            .map(|&p| (x % p as u128) as u64)
            .collect();

        // Anchor limbs: x mod each anchor prime
        let anchor_limbs: Vec<u64> = self
            .anchor
            .primes
            .iter()
            .map(|&p| (x % p as u128) as u64)
            .collect();

        DualRNSValue {
            main_limbs,
            anchor_limbs,
        }
    }

    /// K-Elimination: Extract k value for exact reconstruction
    ///
    /// Given v_main = v mod M and v_anchor = v mod A,
    /// computes k such that v = v_main + k × M
    ///
    /// NOTE: Only works if anchor_product fits in u128. For 5+ primes,
    /// use extract_k_rns instead.
    pub fn extract_k(&self, v_main: u128, v_anchor: u128) -> u128 {
        let (a, inverse) = self
            .anchor_product_checked
            .zip(self.main_inv_anchor_checked)
            .expect("Scalar K-Elimination requires a narrow anchor and an invertible main product; use extract_k_rns for wide anchors");

        // k = ((v_anchor - v_main mod A) × M⁻¹) mod A
        let v_main_mod_a = v_main % a;
        let v_anchor = v_anchor % a;

        let diff = if v_anchor >= v_main_mod_a {
            v_anchor - v_main_mod_a
        } else {
            a - (v_main_mod_a - v_anchor)
        };

        // Multiply diff × M⁻¹ mod A
        mul_mod_u128(diff, inverse, a)
    }

    /// K-Elimination in RNS domain: Extract k from anchor limbs
    ///
    /// This version works for any number of anchor primes, including 5+
    /// where the full anchor product doesn't fit in u128.
    ///
    /// The k value is computed per-limb in RNS form, then reconstructed
    /// using the first 3 anchor primes (product ≈ 6×10^25 >> k_max ≈ 10^21).
    ///
    /// Returns k such that v = v_main + k × M
    pub fn extract_k_rns(&self, v_main: u128, v_anchor_rns: &[u64]) -> u128 {
        assert_eq!(v_anchor_rns.len(), self.anchor.primes.len());
        assert!(
            self.anchor.primes.len() >= 3,
            "Need at least 3 anchor primes for k reconstruction"
        );

        // Compute k in RNS form: k_rns[i] = ((v_anchor[i] - (v_main mod pi)) × M⁻¹) mod pi
        let k_rns: Vec<u64> = self
            .anchor
            .primes
            .iter()
            .zip(v_anchor_rns.iter())
            .zip(self.main_inv_anchor_rns.iter())
            .map(|((&pi, &v_a_i), &m_inv_i)| {
                let v_m_mod_pi = (v_main % pi as u128) as u64;

                // diff = v_a_i - v_m_mod_pi mod pi
                let diff = if v_a_i >= v_m_mod_pi {
                    v_a_i - v_m_mod_pi
                } else {
                    pi - v_m_mod_pi + v_a_i
                };

                // k_i = diff × M⁻¹ mod pi
                ((diff as u128 * m_inv_i as u128) % pi as u128) as u64
            })
            .collect();

        // Reconstruct k from first 3 primes (product fits u128)
        // Product of first 3 primes: 469762049 × 415236097 × 754974721 ≈ 1.47×10^26
        let p0 = self.anchor.primes[0] as u128;
        let p1 = self.anchor.primes[1] as u128;
        let p2 = self.anchor.primes[2] as u128;

        let product_3 = p0 * p1 * p2;

        // CRT reconstruction for 3 primes
        // m0 = p1*p2, m1 = p0*p2, m2 = p0*p1
        let m0 = p1 * p2;
        let m1 = p0 * p2;
        let m2 = p0 * p1;

        // m0_inv mod p0, m1_inv mod p1, m2_inv mod p2
        let m0_inv = mod_inverse((m0 % p0) as u64, self.anchor.primes[0]) as u128;
        let m1_inv = mod_inverse((m1 % p1) as u64, self.anchor.primes[1]) as u128;
        let m2_inv = mod_inverse((m2 % p2) as u64, self.anchor.primes[2]) as u128;

        // k = sum of (k_i × m_i_inv × m_i) mod product_3
        let term0 = ((k_rns[0] as u128 * m0_inv) % p0) * m0;
        let term1 = ((k_rns[1] as u128 * m1_inv) % p1) * m1;
        let term2 = ((k_rns[2] as u128 * m2_inv) % p2) * m2;

        // Sum and reduce mod product_3
        (term0 % product_3 + term1 % product_3 + term2 % product_3) % product_3
    }

    /// Level-aware K-Elimination extraction for reduced ciphertext levels
    ///
    /// This is the critical fix for depth > 1: after mod_switch, the effective
    /// modulus M_level is smaller than the full M. We must compute M_level⁻¹
    /// dynamically based on which main primes are still active.
    ///
    /// This is the **canonical production K-Elimination** for the live
    /// DualRNS BFV engine — see `docs/K_ELIMINATION_IMPLEMENTATIONS_2026-09-03.md`
    /// for the full inventory of every K-Elimination-shaped implementation in
    /// this workspace (issue #70) and why each one is not this function.
    ///
    /// # Arguments
    /// * `v_main` - Value mod M_level (reconstructed from level main primes)
    /// * `v_anchor_rns` - Anchor residues [v mod a_0, v mod a_1, ...]
    /// * `level_main_primes` - The main primes still active at this level
    ///
    /// # Returns
    /// k such that v_exact = v_main + k × M_level

    /// Extract k using a LEVEL-SPECIFIC main modulus product, without materializing the full modulus in u128.
    ///
    /// Returns k as a 256-bit unsigned value in [0, A_k), where A_k is the product of the anchor primes
    /// used for reconstruction.
    /// # Errors
    ///
    /// Returns `Err(Nine65Error::InvalidParameter)` when the winding number
    /// `k` has reached the anchor-basis capacity boundary (deep-circuit
    /// overflow) or when a witness anchor lane disagrees with the
    /// reconstructed `k` (capacity exhaustion or data corruption). Both
    /// conditions used to `panic!`/`assert!` directly; on a network-facing
    /// path (`crates/fhe-service`) an unhandled panic here can take down the
    /// whole process instead of failing just the one request, so this is a
    /// `Result` at the point of origin. Callers that cannot cheaply thread
    /// `Result` through their own signature may still convert `Err` back
    /// into a panic at their boundary — see `k_elim_rescale_dual` in
    /// `ops/rns_fhe.rs` — but the check itself is now independently
    /// testable and the failure is explicit rather than an unwind.
    ///
    /// Test-only: production call sites use the cached
    /// `extract_k_rns_level_cached` directly instead (this wrapper just
    /// builds fresh inverses on every call). `#[cfg(test)]` keeps this
    /// exercised-only-by-tests reference path from warning as dead code in
    /// a release build.
    #[cfg(test)]
    pub(crate) fn extract_k_rns_level(
        &self,
        v_main: U256,
        v_anchor_rns: &[u64],
        level_main_primes: &[u64],
    ) -> Nine65Result<U256> {
        assert!(
            level_main_primes.len() <= self.main.primes.len(),
            "Level exceeds main prime count"
        );

        // Compute M_level = product(level_main_primes) as U256 (fits for current parameter sets).
        let m_level = U256::product_u64s(level_main_primes);
        let inverses = self.precompute_m_level_inverses(m_level);
        self.extract_k_rns_level_cached(v_main, v_anchor_rns, m_level, &inverses)
    }

    /// Precompute, once, the per-anchor modular inverses of `M_level` that
    /// `extract_k_rns_level_cached` needs.
    ///
    /// `mod_inverse` is an extended-Euclid computation (tens of iterations).
    /// `extract_k_rns_level` is called once per polynomial coefficient from
    /// its hot-path callers (`k_elim_rescale_dual`, `extract_digit_dual`),
    /// but `M_level` (hence every one of these inverses) is the SAME for
    /// every coefficient in a single rescale/digit-extraction call -- only
    /// `v_main`/`v_anchor_rns` vary. Recomputing the inverses from scratch
    /// on every coefficient redid identical work up to N times per rescale;
    /// computing them once here and passing the result to
    /// `extract_k_rns_level_cached` for every coefficient removes that.
    pub(crate) fn precompute_m_level_inverses(&self, m_level: U256) -> MLevelInverses {
        let inv = self
            .anchor
            .primes
            .iter()
            .map(|&a_i| {
                let m_level_mod_ai = m_level.mod_u64(a_i);
                mod_inverse(m_level_mod_ai, a_i)
            })
            .collect();
        MLevelInverses { inv }
    }

    /// Same contract as `extract_k_rns_level`, but takes an already-computed
    /// `M_level` and its `MLevelInverses` (see `precompute_m_level_inverses`)
    /// instead of recomputing both from `level_main_primes` on every call.
    pub(crate) fn extract_k_rns_level_cached(
        &self,
        v_main: U256,
        v_anchor_rns: &[u64],
        // Not read directly -- `inverses` already encodes everything this
        // function needs from it. Kept as a parameter so the call site
        // states the level it's operating against, and so a mismatched
        // `(m_level, inverses)` pair (from mixing up two different levels'
        // precomputed tables) is visible in the signature, not just latent
        // in `inverses`'s contents.
        _m_level: U256,
        inverses: &MLevelInverses,
    ) -> Nine65Result<U256> {
        assert_eq!(
            v_anchor_rns.len(),
            self.anchor.primes.len(),
            "Anchor RNS length mismatch"
        );
        assert_eq!(
            inverses.inv.len(),
            self.anchor.primes.len(),
            "MLevelInverses length mismatch"
        );

        // Choose how many anchor primes to reconstruct k from.
        //
        // NOTE (post-ladder-removal): this used to be tiered off
        // `level_main_primes.len()` (>=5 main primes -> 5 anchors, >=4 -> 4,
        // else -> 3), on the assumption that a shrinking main-prime count
        // meant shrinking remaining depth and hence a bounded k. That
        // assumption tracked the retired auto-mod-switch, which shrank the
        // main basis every multiply. With the ladder gone, `level_main_primes`
        // is now CONSTANT across an entire multiplicative chain for a given
        // config, so the tier selection never adapted to depth at all -- while
        // the true k grows with every multiply, nothing capped it. That let
        // k silently exceed the selected anchor subset's capacity and wrap
        // (see docs/LADDER_REMOVAL.md §3.4/§6.1: depth-2 k reaches ~153 bits,
        // exceeding the old 4-anchor ~125-bit selection for secure_128_deep's
        // 4-main-prime level).
        //
        // Fix: always reconstruct from the FULL canonical anchor set. It is
        // fixed-size and depth-independent (`for_fhe` asserts >= 5 anchor
        // primes and that their first-3 product exceeds the single-multiply
        // k bound), so using all of it is never wrong for a level that was
        // previously using a subset -- CRT reconstruction from a superset of
        // moduli that already contained enough capacity returns the same
        // value. It raises the ceiling from A4 (~125 bits) to the full A5
        // (~157 bits for the canonical 5 primes), which is not an unbounded
        // fix (a sufficiently deep chain can still exceed A5 -- see
        // `check_intermediate_proximity` / `max_intermediate_bits` for the
        // capacity-introspection API a future hardening pass should wire in
        // as a loud failure rather than a silent wrap), but it is correct
        // for every depth this anchor set has capacity for, which is what a
        // fixed-size, non-shrinking anchor basis can offer without
        // reintroducing per-multiply basis changes.
        let k_primes = self.k_reconstruction_anchor_count();
        assert!(
            k_primes >= 3,
            "Need at least 3 anchor primes for k reconstruction"
        );

        // Compute k residues in each anchor modulus: k_i = (v_a - v_m) * (M_level^{-1} mod a_i) mod a_i
        //
        // `v_main` is a per-coefficient CRT reconstruction correlated with
        // secret ciphertext/plaintext material, called from the hot rescale
        // path (`k_elim_rescale_dual`, `extract_digit_dual`) once per
        // coefficient. Reducing it with the plain `%`-based `mod_u64` --
        // hardware division whose latency scales with the dividend's
        // magnitude -- is the exact defect class measured as F-2
        // (`mod_switch_down_dual`, `docs/CT_VERIFICATION_PLAN.md` §4.2) and
        // F-3 (the reference `KElimination::extract_k`, §4.2/§4.6) on other
        // K-Elimination-shaped code, just not previously measured on THIS,
        // the production `extract_k_rns_level` path. `mod_u64_ct` below is
        // the fixed-256-iteration constant-time replacement.
        let reducers = self.anchor_reducers();
        let mut k_rns = vec![0u64; self.anchor.primes.len()];
        for (i, &a_i) in self.anchor.primes.iter().enumerate() {
            let inv = inverses.inv[i];
            // Fixed-work persistent-Montgomery reduction (see `PrimeReducer`);
            // same F-2 constant-time property as `mod_u64_ct`, without its
            // 256 bit-serial iterations per call.
            let v_m_mod_ai = reducers[i].reduce_u256(v_main);
            // diff = (v_anchor_rns[i] + a_i - v_m_mod_ai) mod a_i, as a single
            // masked conditional subtract rather than `%`: both operands are
            // already reduced mod a_i, so the raw sum lies in [1, 2*a_i - 1]
            // and one conditional subtract suffices -- no need to fall back
            // to the fixed-256-iteration form for an already-bounded value.
            // Same mask idiom as `barrett::geq_mask_u64` / `ge_mask_ct`
            // above, including the `black_box` barrier those measured as
            // load-bearing (§4.8: the idiom alone is not reliably
            // branchless).
            let raw = v_anchor_rns[i] + a_i - v_m_mod_ai;
            let borrow =
                core::hint::black_box(((raw as u128).wrapping_sub(a_i as u128) >> 127) as u64);
            let geq_mask = !borrow.wrapping_neg(); // all-ones iff raw >= a_i
            let diff = raw.wrapping_sub(a_i & geq_mask);
            // `diff * inv mod a_i` with both operands already reduced: a
            // persistent-Montgomery multiply, not the u128 `%` (`__umodti3`)
            // this used to be, which was variable-time (the F-2/F-3 defect
            // class) and was flagged here as an open gap.
            k_rns[i] = reducers[i].mul_plain(diff, inv);
        }

        // Reconstruct k from the first k_primes anchors via parallel summation CRT.
        let k_u = self.k_crt_plan().reconstruct(&k_rns[..k_primes]);

        // Capacity check: k should be far from A/2 to avoid wrap-around.
        let a_recon = U256::product_u64s(&self.anchor.primes[..k_primes]);
        let a_recon_half = a_recon.shr1();
        #[cfg(test)]
        {
            // Balanced magnitude, mirroring SignedK256::from_unsigned, for
            // the k_probe measurement -- not used by the live check below.
            // Only computed while recording: the sign branch is data-dependent.
            if k_probe::is_recording() {
                let (neg, mag) = if k_u.gt(a_recon_half) {
                    (true, a_recon.sub(k_u))
                } else {
                    (false, k_u)
                };
                k_probe::record(neg, mag.bitlen());
            }
        }
        let safety_margin = U256::from_u64(1_000_000);
        // `k_u` is the secret-correlated winding number. The window test uses
        // the borrow-based masks and a non-short-circuiting `&`, not the
        // early-exit `ge`/`le` and `&&`, whose branch pattern tracked
        // `k_u`'s high limbs (measured by
        // `test_ct_dudect_production_extract_k_cached_operand_magnitude`).
        // Only the error exit below branches on the result.
        let in_window = k_u.ge_mask_ct(a_recon_half.sub(safety_margin))
            & a_recon_half.add(safety_margin).ge_mask_ct(k_u);
        if in_window != 0 {
            return Err(Nine65Error::InvalidParameter {
                message: format!(
                    "CAPACITY ERROR: Winding number k reached the anchor boundary A/2. \
                     This indicates a deep circuit overflow or anchor basis exhaustion. \
                     Current k_u: {:?}, A/2: {:?}",
                    k_u, a_recon_half
                ),
            });
        }

        // Witness verification: any anchor lane beyond the U256 reconstruction
        // subset must agree with the reconstructed k under the SAME signed
        // interpretation the consumers apply (k > A_recon/2 means negative).
        if k_primes < self.anchor.primes.len() {
            // is_neg <=> k_u > A_recon/2 <=> k_u >= A_recon/2 + 1, as masks.
            let neg_mask = k_u.ge_mask_ct(a_recon_half.add(U256::from_u64(1)));
            let neg_word = neg_mask as u64; // all-ones iff negative
            let magnitude = U256::select_mask_ct(k_u, a_recon.sub(k_u), neg_mask);
            for (i, &a_w) in self.anchor.primes.iter().enumerate().skip(k_primes) {
                // `magnitude` is derived from the secret winding number `k_u`;
                // see the `mod_u64_ct` swap above for why the plain `%`-based
                // `mod_u64` this replaces is the F-2/F-3 defect class. This
                // loop is live only when the anchor basis exceeds the U256
                // reconstruction ceiling (`k_primes < anchor.primes.len()`),
                // which is the n=16384 configs (secure_192, secure_256; 10
                // anchor primes, ceiling 8) -- i.e. it is not the cold path
                // `mod_switch_down_dual` is.
                let mag_mod = reducers[i].reduce_u256(magnitude);
                // expected = (is_neg && mag_mod != 0) ? a_w - mag_mod : mag_mod,
                // selected by mask instead of branching on the sign of `k_u`.
                let nonzero = (mag_mod | mag_mod.wrapping_neg()) >> 63;
                let flip = neg_word & 0u64.wrapping_sub(nonzero);
                let expected = (a_w.wrapping_sub(mag_mod) & flip) | (mag_mod & !flip);
                if expected != k_rns[i] {
                    return Err(Nine65Error::InvalidParameter {
                        message: format!(
                            "K-Elimination witness dissent: anchor lane {i} (prime {a_w}) \
                             disagrees with k reconstructed from the first {k_primes} anchors \
                             (expected residue {expected}, lane holds {}). The winding k has \
                             exceeded the {}-bit reconstruction capacity.",
                            k_rns[i],
                            a_recon.bitlen(),
                        ),
                    });
                }
            }
        }

        Ok(k_u)
    }

    /// K-Elimination: Reconstruct full value from dual-RNS representation
    ///
    /// Returns the unique value v < M×A such that:
    ///   v ≡ v_main (mod M)
    ///   v ≡ v_anchor (mod A)
    ///
    /// # Panics
    ///
    /// This is the **u128** reconstruction path, and it is only usable when
    /// `M`, `A` and `M·A` all fit in u128. It panics — loudly, with the actual
    /// bit lengths — when any of them does not, and when the reconstructed
    /// value reaches the `M·A` capacity bound.
    ///
    /// Until 2026-08-12 the `M·A` overflow case did not panic: it fell through
    /// to `v_main.wrapping_add(k.wrapping_mul(self.main_product))` under a
    /// comment reading "we still compute the result mod 2^128". That is not the
    /// value this function's contract promises, and a truncated reconstruction
    /// is indistinguishable from a correct one at the call site — a silent
    /// wrong answer, in a function whose entire job is exactness. Every sibling
    /// capacity boundary in this file already failed loudly
    /// (`extract_k_rns_level`'s `A/2` panic, `for_fhe`'s startup asserts); this
    /// was the exception.
    ///
    /// Bases whose `M·A` exceeds u128 — every shipping FHE config — must use
    /// the U256 path instead: [`DualRNSContext::extract_k_rns_level`] together
    /// with [`RNSContext::to_u256_level`], which is what `k_elim_rescale_dual`
    /// and `extract_digit_dual` in `ops/rns_fhe.rs` actually call.
    pub fn reconstruct(&self, v_main: u128, v_anchor: u128) -> u128 {
        let k = self.extract_k(v_main, v_anchor);

        // hRange (X < M·A) runtime check. Read the narrow checked fields
        // and report the exact bit length the basis actually needs.
        let m = self.main_product_checked.unwrap_or_else(|| {
            panic!(
                "K-Elimination u128 reconstruct: main product M is {} bits and does not \
                 fit in u128. Use the U256 path (extract_k_rns_level + to_u256_level).",
                self.main_product_bit_length
            )
        });
        let a = self.anchor_product_checked.unwrap_or_else(|| {
            panic!(
                "K-Elimination u128 reconstruct: anchor product A is {} bits and does not \
                 fit in u128. Use the U256 path (extract_k_rns_level + to_u256_level).",
                self.anchor_product_bit_length
            )
        });
        // `M*A` is the reconstruction capacity, but it is NOT itself required to
        // fit in u128. The value this function returns is `v_main + k*M` for the
        // unique `k < A`, and that expression is exact whenever it does not
        // overflow u128 — regardless of how large `M*A` is. Refusing purely
        // because the *basis* is wide would reject exact, unambiguous
        // reconstructions (e.g. reading a ~74-bit Δ out of a 152-bit basis),
        // so the guard belongs on the ANSWER, not on the basis.
        //
        // The silent-wraparound bug this replaced was specifically
        // `v_main.wrapping_add(k.wrapping_mul(M))`, i.e. the case where that
        // expression overflows. That case now panics via `checked_*` below.
        let res = k
            .checked_mul(m)
            .and_then(|km| v_main.checked_add(km))
            .unwrap_or_else(|| {
                panic!(
                    "K-Elimination u128 reconstruct: v_main + k*M overflowed u128 \
                     (k={k}, M={m}, v_main={v_main}, M*A needs {} bits). Reconstructing \
                     anyway would silently return the value mod 2^128. Use the U256 path \
                     (extract_k_rns_level + to_u256_level).",
                    self.main_product_bit_length + self.anchor_product_bit_length,
                )
            });

        // hRange (X < M*A): only a real constraint when M*A fits in u128. When
        // it does not, every u128 value is trivially below the capacity and the
        // overflow check above is the whole guard.
        if let Some(total_capacity) = m.checked_mul(a) {
            assert!(
                res < total_capacity,
                "K-Elimination capacity exceeded: X >= M*A (X={res}, M*A={total_capacity})"
            );
        }
        res
    }

    /// K-Elimination exact division: compute v / divisor where divisor | v
    ///
    /// This is the KEY operation for FHE rescaling.
    /// After multiplication, we need to divide by q_last exactly.
    pub fn exact_divide(&self, v_main: u128, v_anchor: u128, divisor: u64) -> u128 {
        let v_full = self.reconstruct(v_main, v_anchor);
        v_full / divisor as u128
    }

    /// Audit the total dual-RNS capacity against a required bit-width.
    ///
    /// Total capacity is M × A. Exact reconstruction requires values < M × A.
    pub fn audit_capacity(
        &self,
        required_bits: u32,
        is_post_switch: bool,
    ) -> crate::noise::boundary::BoundaryDiagnostic {
        let factors: Vec<u64> = self
            .main
            .primes
            .iter()
            .chain(&self.anchor.primes)
            .copied()
            .collect();
        let total_capacity_bits = limbs_bit_length_u64(&product_limbs_u64(&factors));

        crate::noise::boundary::BoundaryDiagnostic::audit(
            required_bits,
            total_capacity_bits,
            is_post_switch,
        )
    }

    /// Exact division with centered representation
    ///
    /// For FHE coefficients, we need signed arithmetic.
    /// If v_full > (M×A)/2, treat as negative.
    pub fn exact_divide_centered(&self, v_main: u128, v_anchor: u128, divisor: u64) -> i128 {
        let a = self
            .anchor_product_checked
            .expect("anchor product must fit u128");
        let v_full = self.reconstruct(v_main, v_anchor);
        let half_capacity = (self.main_product / 2) * (a / 2);

        let signed_v = if v_full > half_capacity {
            -((self.main_product * a - v_full) as i128)
        } else {
            v_full as i128
        };

        signed_v / divisor as i128
    }
}

/// Value in dual-RNS representation
#[derive(Clone, Debug)]
pub struct DualRNSValue {
    pub main_limbs: Vec<u64>,
    pub anchor_limbs: Vec<u64>,
}

/// Dual-RNS Polynomial: coefficients tracked in both RNS systems
///
/// This is the dual-residue data structure used by the BFV evaluator.
/// Each coefficient has main and anchor residues; lane counts follow the context.
#[derive(Clone, Debug, Zeroize)]
pub struct DualRNSPolynomial {
    /// Main RNS limbs: main_limbs[prime_idx][coeff_idx]
    pub main_limbs: Vec<Vec<u64>>,
    /// Anchor RNS limbs: anchor_limbs[prime_idx][coeff_idx]
    pub anchor_limbs: Vec<Vec<u64>>,
    /// Polynomial degree
    pub n: usize,
}

impl DualRNSPolynomial {
    /// Create from coefficient array (converts to dual-RNS form)
    pub fn from_coeffs(coeffs: &[u64], ctx: &DualRNSContext) -> Self {
        let n = coeffs.len();

        let main_limbs: Vec<Vec<u64>> = ctx
            .main
            .primes
            .iter()
            .map(|&p| coeffs.iter().map(|&c| c % p).collect())
            .collect();

        let anchor_limbs: Vec<Vec<u64>> = ctx
            .anchor
            .primes
            .iter()
            .map(|&p| coeffs.iter().map(|&c| c % p).collect())
            .collect();

        Self {
            main_limbs,
            anchor_limbs,
            n,
        }
    }

    /// Create zero polynomial
    pub fn zero(ctx: &DualRNSContext) -> Self {
        let main_limbs = vec![vec![0u64; ctx.n]; ctx.main.num_primes()];
        let anchor_limbs = vec![vec![0u64; ctx.n]; ctx.anchor.num_primes()];
        Self {
            main_limbs,
            anchor_limbs,
            n: ctx.n,
        }
    }

    /// Add two dual-RNS polynomials
    pub fn add(&self, other: &Self, ctx: &DualRNSContext) -> Self {
        assert_eq!(self.n, other.n);

        // Add in main RNS
        let main_limbs: Vec<Vec<u64>> = self
            .main_limbs
            .iter()
            .zip(other.main_limbs.iter())
            .zip(ctx.main.primes.iter())
            .map(|((a, b), &q)| {
                a.iter()
                    .zip(b.iter())
                    .map(|(&ai, &bi)| {
                        let sum = ai as u128 + bi as u128;
                        if sum >= q as u128 {
                            (sum - q as u128) as u64
                        } else {
                            sum as u64
                        }
                    })
                    .collect()
            })
            .collect();

        // Add in anchor RNS
        let anchor_limbs: Vec<Vec<u64>> = self
            .anchor_limbs
            .iter()
            .zip(other.anchor_limbs.iter())
            .zip(ctx.anchor.primes.iter())
            .map(|((a, b), &q)| {
                a.iter()
                    .zip(b.iter())
                    .map(|(&ai, &bi)| {
                        let sum = ai as u128 + bi as u128;
                        if sum >= q as u128 {
                            (sum - q as u128) as u64
                        } else {
                            sum as u64
                        }
                    })
                    .collect()
            })
            .collect();

        Self {
            main_limbs,
            anchor_limbs,
            n: self.n,
        }
    }

    /// Subtract two dual-RNS polynomials
    pub fn sub(&self, other: &Self, ctx: &DualRNSContext) -> Self {
        assert_eq!(self.n, other.n);

        let main_limbs: Vec<Vec<u64>> = self
            .main_limbs
            .iter()
            .zip(other.main_limbs.iter())
            .zip(ctx.main.primes.iter())
            .map(|((a, b), &q)| {
                a.iter()
                    .zip(b.iter())
                    .map(|(&ai, &bi)| if ai >= bi { ai - bi } else { q - bi + ai })
                    .collect()
            })
            .collect();

        let anchor_limbs: Vec<Vec<u64>> = self
            .anchor_limbs
            .iter()
            .zip(other.anchor_limbs.iter())
            .zip(ctx.anchor.primes.iter())
            .map(|((a, b), &q)| {
                a.iter()
                    .zip(b.iter())
                    .map(|(&ai, &bi)| if ai >= bi { ai - bi } else { q - bi + ai })
                    .collect()
            })
            .collect();

        Self {
            main_limbs,
            anchor_limbs,
            n: self.n,
        }
    }

    /// Negate polynomial
    pub fn neg(&self, ctx: &DualRNSContext) -> Self {
        let main_limbs: Vec<Vec<u64>> = self
            .main_limbs
            .iter()
            .zip(ctx.main.primes.iter())
            .map(|(a, &q)| {
                a.iter()
                    .map(|&ai| if ai == 0 { 0 } else { q - ai })
                    .collect()
            })
            .collect();

        let anchor_limbs: Vec<Vec<u64>> = self
            .anchor_limbs
            .iter()
            .zip(ctx.anchor.primes.iter())
            .map(|(a, &q)| {
                a.iter()
                    .map(|&ai| if ai == 0 { 0 } else { q - ai })
                    .collect()
            })
            .collect();

        Self {
            main_limbs,
            anchor_limbs,
            n: self.n,
        }
    }

    // =========================================================================
    // IN-PLACE OPERATIONS (zero-allocation hot path)
    // =========================================================================

    /// In-place addition: self += other (mod each prime, both main and anchor)
    ///
    /// Modifies limbs in-place without allocating new Vecs.
    #[inline]
    pub fn add_assign_poly(&mut self, other: &Self, ctx: &DualRNSContext) {
        assert_eq!(self.n, other.n);

        // Main limbs
        for ((a_limb, b_limb), &q) in self
            .main_limbs
            .iter_mut()
            .zip(other.main_limbs.iter())
            .zip(ctx.main.primes.iter())
        {
            let q128 = q as u128;
            for (a, &b) in a_limb.iter_mut().zip(b_limb.iter()) {
                let sum = *a as u128 + b as u128;
                *a = if sum >= q128 {
                    (sum - q128) as u64
                } else {
                    sum as u64
                };
            }
        }

        // Anchor limbs
        for ((a_limb, b_limb), &q) in self
            .anchor_limbs
            .iter_mut()
            .zip(other.anchor_limbs.iter())
            .zip(ctx.anchor.primes.iter())
        {
            let q128 = q as u128;
            for (a, &b) in a_limb.iter_mut().zip(b_limb.iter()) {
                let sum = *a as u128 + b as u128;
                *a = if sum >= q128 {
                    (sum - q128) as u64
                } else {
                    sum as u64
                };
            }
        }
    }

    /// In-place subtraction: self -= other (mod each prime, both main and anchor)
    ///
    /// Modifies limbs in-place without allocating new Vecs.
    #[inline]
    pub fn sub_assign_poly(&mut self, other: &Self, ctx: &DualRNSContext) {
        assert_eq!(self.n, other.n);

        // Main limbs
        for ((a_limb, b_limb), &q) in self
            .main_limbs
            .iter_mut()
            .zip(other.main_limbs.iter())
            .zip(ctx.main.primes.iter())
        {
            for (a, &b) in a_limb.iter_mut().zip(b_limb.iter()) {
                *a = if *a >= b { *a - b } else { q - b + *a };
            }
        }

        // Anchor limbs
        for ((a_limb, b_limb), &q) in self
            .anchor_limbs
            .iter_mut()
            .zip(other.anchor_limbs.iter())
            .zip(ctx.anchor.primes.iter())
        {
            for (a, &b) in a_limb.iter_mut().zip(b_limb.iter()) {
                *a = if *a >= b { *a - b } else { q - b + *a };
            }
        }
    }

    /// In-place negation: self = -self (mod each prime, both main and anchor)
    ///
    /// Modifies limbs in-place without allocating new Vecs.
    #[inline]
    pub fn neg_assign(&mut self, ctx: &DualRNSContext) {
        for (a_limb, &q) in self.main_limbs.iter_mut().zip(ctx.main.primes.iter()) {
            for a in a_limb.iter_mut() {
                *a = if *a == 0 { 0 } else { q - *a };
            }
        }
        for (a_limb, &q) in self.anchor_limbs.iter_mut().zip(ctx.anchor.primes.iter()) {
            for a in a_limb.iter_mut() {
                *a = if *a == 0 { 0 } else { q - *a };
            }
        }
    }

    /// Multiply two dual-RNS polynomials using parallel NTT
    ///
    /// Multiplication is done independently in each limb (main and anchor)
    pub fn mul(&self, other: &Self, ctx: &DualRNSContext) -> Self {
        assert_eq!(self.n, other.n);

        // Multiply in main RNS using NTT
        let main_limbs: Vec<Vec<u64>> = self
            .main_limbs
            .iter()
            .zip(other.main_limbs.iter())
            .zip(ctx.main.ntt_engines.iter())
            .map(|((a, b), ntt)| ntt.multiply(a, b))
            .collect();

        // Multiply in anchor RNS using NTT
        let anchor_limbs: Vec<Vec<u64>> = self
            .anchor_limbs
            .iter()
            .zip(other.anchor_limbs.iter())
            .zip(ctx.anchor.ntt_engines.iter())
            .map(|((a, b), ntt)| ntt.multiply(a, b))
            .collect();

        Self {
            main_limbs,
            anchor_limbs,
            n: self.n,
        }
    }

    /// K-Elimination rescaling: exact division by q_last
    ///
    /// This operation performs K-Elimination under its range and anchor preconditions;
    /// it does not establish unlimited encrypted depth.
    /// After tensor product, divide each coefficient exactly by q_last
    /// and return result in reduced RNS (without q_last).
    ///
    /// Note: For large moduli products, we use modular arithmetic to avoid
    /// overflow. The key insight is that we can compute (v / q_last) mod p
    /// for each output prime p without fully reconstructing v.
    ///
    /// IMPORTANT: The limb for p == q_last is undefined in this fast path
    /// (no modular inverse exists). It is set to 0 and should be dropped
    /// before any full reconstruction.
    pub fn k_elim_rescale(&self, ctx: &DualRNSContext, q_last: u64) -> Self {
        let num_main = ctx.main.num_primes();

        // Result will have same number of limbs (we don't drop primes yet)
        let mut result_main = vec![vec![0u64; self.n]; num_main];
        let mut result_anchor = vec![vec![0u64; self.n]; ctx.anchor.num_primes()];

        // Precompute q_last^{-1} mod p for each output prime p
        let q_last_inv_main: Vec<Option<u64>> = ctx
            .main
            .primes
            .iter()
            .map(|&p| {
                let ql_mod_p = q_last % p;
                if ql_mod_p == 0 {
                    None
                } else {
                    Some(mod_inverse(ql_mod_p, p))
                }
            })
            .collect();

        let q_last_inv_anchor: Vec<Option<u64>> = ctx
            .anchor
            .primes
            .iter()
            .map(|&p| {
                let ql_mod_p = q_last % p;
                if ql_mod_p == 0 {
                    None
                } else {
                    Some(mod_inverse(ql_mod_p, p))
                }
            })
            .collect();

        for coeff_idx in 0..self.n {
            // For each coefficient, we need to compute (v / q_last) mod each prime.
            //
            // Key insight: If v ≡ 0 (mod q_last), then v = q_last × r for some r.
            // We want r mod p for each prime p.
            //
            // Using CRT: r ≡ v × q_last^{-1} (mod p)
            //
            // So we just multiply each residue by q_last^{-1} mod p.

            // For main primes
            for (limb_idx, &p) in ctx.main.primes.iter().enumerate() {
                let v_i = self.main_limbs[limb_idx][coeff_idx];
                // r_i = v_i × q_last^{-1} mod p (skip when p == q_last)
                let result = if let Some(inv) = q_last_inv_main[limb_idx] {
                    ((v_i as u128 * inv as u128) % p as u128) as u64
                } else {
                    0
                };
                result_main[limb_idx][coeff_idx] = result;
            }

            // For anchor primes
            for (limb_idx, &p) in ctx.anchor.primes.iter().enumerate() {
                let v_i = self.anchor_limbs[limb_idx][coeff_idx];
                // r_i = v_i × q_last^{-1} mod p
                let result = if let Some(inv) = q_last_inv_anchor[limb_idx] {
                    ((v_i as u128 * inv as u128) % p as u128) as u64
                } else {
                    0
                };
                result_anchor[limb_idx][coeff_idx] = result;
            }
        }

        Self {
            main_limbs: result_main,
            anchor_limbs: result_anchor,
            n: self.n,
        }
    }

    /// Full K-Elimination rescaling with CRT reconstruction (for small moduli)
    ///
    /// This version reconstructs the full value using CRT, which requires
    /// M × A to fit in u128. Use `k_elim_rescale` for large moduli.
    pub fn k_elim_rescale_full(&self, ctx: &DualRNSContext, q_last: u64) -> Self {
        let a = ctx
            .anchor_product_checked
            .expect("small-basis anchor must fit u128");
        let num_main = ctx.main.num_primes();
        let mut result_main = vec![vec![0u64; self.n]; num_main];
        let mut result_anchor = vec![vec![0u64; self.n]; ctx.anchor.num_primes()];

        for coeff_idx in 0..self.n {
            let main_residues: Vec<u64> =
                self.main_limbs.iter().map(|limb| limb[coeff_idx]).collect();
            let v_main = ctx.main.to_int(&main_residues);

            let anchor_residues: Vec<u64> = self
                .anchor_limbs
                .iter()
                .map(|limb| limb[coeff_idx])
                .collect();
            let v_anchor = ctx.anchor.to_int(&anchor_residues);

            let v_full = ctx.reconstruct(v_main, v_anchor);

            let half_m = ctx.main_product / 2;
            let (is_neg, abs_v) = if v_full > half_m {
                (
                    true,
                    ctx.main_product.saturating_mul(a).saturating_sub(v_full),
                )
            } else {
                (false, v_full)
            };

            // Nearest-integer division (not floor) to avoid systematic bias
            let q_last_128 = q_last as u128;
            let divided = (abs_v + q_last_128 / 2) / q_last_128;

            let result_val = if is_neg && divided > 0 {
                ctx.main_product.saturating_sub(divided % ctx.main_product)
            } else {
                divided % ctx.main_product
            };

            for (limb_idx, &p) in ctx.main.primes.iter().enumerate() {
                result_main[limb_idx][coeff_idx] = (result_val % p as u128) as u64;
            }

            let result_anchor_val = if is_neg && divided > 0 {
                a.saturating_sub(divided % a)
            } else {
                divided % a
            };
            for (limb_idx, &p) in ctx.anchor.primes.iter().enumerate() {
                result_anchor[limb_idx][coeff_idx] = (result_anchor_val % p as u128) as u64;
            }
        }

        Self {
            main_limbs: result_main,
            anchor_limbs: result_anchor,
            n: self.n,
        }
    }

    /// Convert to standard RNSPolynomial (main limbs only)
    pub fn to_rns_polynomial(&self) -> RNSPolynomial {
        RNSPolynomial {
            limbs: self.main_limbs.clone(),
            n: self.n,
        }
    }

    /// Create from RNSPolynomial by adding anchor limbs
    pub fn from_rns_polynomial(poly: &RNSPolynomial, ctx: &DualRNSContext) -> Self {
        // First reconstruct each coefficient from main RNS
        let mut anchor_limbs = vec![vec![0u64; poly.n]; ctx.anchor.num_primes()];

        for coeff_idx in 0..poly.n {
            let main_residues: Vec<u64> = poly.limbs.iter().map(|limb| limb[coeff_idx]).collect();
            let v_main = ctx.main.to_int(&main_residues);

            // Reduce into anchor limbs
            for (limb_idx, &p) in ctx.anchor.primes.iter().enumerate() {
                anchor_limbs[limb_idx][coeff_idx] = (v_main % p as u128) as u64;
            }
        }

        Self {
            main_limbs: poly.limbs.clone(),
            anchor_limbs,
            n: poly.n,
        }
    }
}

/// Modular addition of normalized residues without overflowing u128.
fn add_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    if a >= m - b {
        a - (m - b)
    } else {
        a + b
    }
}

/// Modular multiplication over the full u128 range.
fn mul_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    // For values that fit in 64 bits, direct multiplication is safe
    if a < (1u128 << 64) && b < (1u128 << 64) {
        (a * b) % m
    } else {
        // Use peasant multiplication for larger values
        let mut result = 0u128;
        let mut a = a % m;
        let mut b = b;

        while b > 0 {
            if b & 1 == 1 {
                result = add_mod_u128(result, a, m);
            }
            a = add_mod_u128(a, a, m);
            b >>= 1;
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // For basic RNS integer tests, we don't need NTT.
    // Create a simpler context that skips NTT for non-polynomial tests.

    #[test]
    fn doubled_native_fhe_anchor_basis_constructs_with_63_bit_main_lanes() {
        let main = [9_223_372_036_853_661_697, 9_223_372_036_852_744_193];
        let dual = DualRNSContext::for_fhe(&main, 32_768);
        assert_eq!(dual.anchor.primes.len(), 10);
        assert!(dual.anchor.primes.iter().all(|&q| (q - 1) % 65_536 == 0));
        let first_three: u128 = dual.anchor.primes[..3].iter().map(|&q| q as u128).product();
        assert!(first_three > main[0] as u128 * 32_768);
    }

    #[test]
    fn test_rns_roundtrip() {
        // Use NTT-compatible primes
        let primes = vec![998244353, 985661441];
        let ctx = RNSContext::new(primes, 4);

        for x in [0u64, 1, 100, 1000, 7000] {
            let rns = ctx.from_int(x);
            let back = ctx.to_int(&rns);
            assert_eq!(back, x as u128, "Roundtrip failed for {}", x);
        }
    }

    #[test]
    fn test_rns_add() {
        let primes = vec![998244353, 985661441];
        let ctx = RNSContext::new(primes, 4);

        let a = ctx.from_int(100);
        let b = ctx.from_int(200);
        let sum = ctx.add(&a, &b);
        let result = ctx.to_int(&sum);

        assert_eq!(result, 300);
    }

    #[test]
    fn test_rns_mul() {
        let primes = vec![998244353, 985661441];
        let ctx = RNSContext::new(primes, 4);

        let a = ctx.from_int(12);
        let b = ctx.from_int(34);
        let prod = ctx.mul(&a, &b);
        let result = ctx.to_int(&prod);

        assert_eq!(result, 408);
    }

    #[test]
    fn u256_fixed_work_compare_matches_unsigned_order_at_word_boundaries() {
        let values = [
            U256::zero(),
            U256::one(),
            U256 {
                lo: (1u128 << 127) - 1,
                hi: 0,
            },
            U256 {
                lo: 1u128 << 127,
                hi: 0,
            },
            U256 {
                lo: (1u128 << 127) + 1,
                hi: 0,
            },
            U256 {
                lo: u128::MAX,
                hi: 0,
            },
            U256 { lo: 0, hi: 1 },
            U256 {
                lo: u128::MAX,
                hi: 1u128 << 127,
            },
            U256 {
                lo: u128::MAX,
                hi: u128::MAX,
            },
        ];

        for &left in &values {
            for &right in &values {
                assert_eq!(
                    left.ge_ct(right),
                    left.ge(right),
                    "fixed-work U256 ordering mismatch: left={left:?}, right={right:?}"
                );
                let selected = U256::select_mask_ct(right, left, left.ge_mask_ct(right));
                assert_eq!(selected, if left.ge(right) { left } else { right });
            }
        }
    }

    #[test]
    fn u256_fixed_work_mul_u64_matches_checked_helper_under_proved_bound() {
        let values = [
            U256::zero(),
            U256::one(),
            U256::from_u128((1u128 << 120) + 17),
            U256 {
                lo: u128::MAX,
                hi: (1u128 << 60) - 1,
            },
        ];
        for value in values {
            for multiplier in [0u64, 1, 3, 17, u32::MAX as u64] {
                assert_eq!(value.mul_u64_ct(multiplier), value.mul_u64(multiplier));
            }
        }
    }

    #[test]
    fn test_rns_polynomial_add() {
        let primes = vec![998244353, 985661441];
        let ctx = RNSContext::new(primes, 4);

        let a = vec![1, 2, 3, 4];
        let b = vec![5, 6, 7, 8];

        let rns_a = RNSPolynomial::from_poly(&a, &ctx);
        let rns_b = RNSPolynomial::from_poly(&b, &ctx);

        let rns_sum = rns_a.add(&rns_b, &ctx);

        // Check first limb
        assert_eq!(rns_sum.limbs[0], vec![6, 8, 10, 12]);
    }

    #[test]
    fn test_rns_polynomial_mul() {
        let primes = vec![998244353, 985661441];
        let ctx = RNSContext::new(primes, 8);

        // (1 + 2x) * (3 + 4x) = 3 + 10x + 8x^2
        let a = vec![1, 2, 0, 0, 0, 0, 0, 0];
        let b = vec![3, 4, 0, 0, 0, 0, 0, 0];

        let rns_a = RNSPolynomial::from_poly(&a, &ctx);
        let rns_b = RNSPolynomial::from_poly(&b, &ctx);

        let rns_prod = rns_a.mul(&rns_b, &ctx);

        // Check both limbs have correct result
        assert_eq!(rns_prod.limbs[0][0], 3);
        assert_eq!(rns_prod.limbs[0][1], 10);
        assert_eq!(rns_prod.limbs[0][2], 8);

        assert_eq!(rns_prod.limbs[1][0], 3);
        assert_eq!(rns_prod.limbs[1][1], 10);
        assert_eq!(rns_prod.limbs[1][2], 8);
    }

    // ========================================================================
    // Dual-RNS K-Elimination Tests
    // ========================================================================
    //
    // NOTE: Tests use NTT-compatible primes where (p-1) is divisible by 2N.
    // For n=4: need (p-1) % 8 == 0
    // For n=1024: need (p-1) % 2048 == 0

    /// Get NTT-compatible primes for small n (tests)
    /// For n=4, we need (p-1) divisible by 8
    fn small_ntt_primes() -> (Vec<u64>, Vec<u64>) {
        // Main primes: 17, 41 are small primes with (p-1) % 8 == 0
        // 17-1=16, 41-1=40, 73-1=72, 89-1=88, 97-1=96
        let main = vec![17, 41];
        // Anchor primes: 73, 89
        let anchor = vec![73, 89];
        (main, anchor)
    }

    #[test]
    fn test_dual_rns_k_elimination_basic() {
        // Test the K-Elimination formula with NTT-compatible primes
        let (main_primes, anchor_primes) = small_ntt_primes();

        let ctx = DualRNSContext::new(main_primes, anchor_primes, 4);

        println!("K-Elimination test:");
        println!("  Main product M = {}", ctx.main_product);
        println!(
            "  Anchor product A = {}",
            ctx.anchor_product_checked
                .expect("small-basis anchor must fit u128")
        );
        println!("  M^-1 mod A = {}", ctx.main_inv_anchor);

        // Test value that fits within M (17 × 41 = 697)
        let v: u128 = 500;
        let v_main = v % ctx.main_product;
        let v_anchor = v % ctx
            .anchor_product_checked
            .expect("small-basis anchor must fit u128");

        println!("  Testing v = {}", v);
        println!("    v mod M = {}", v_main);
        println!("    v mod A = {}", v_anchor);

        // Reconstruct using K-Elimination
        let k = ctx.extract_k(v_main, v_anchor);
        let reconstructed = ctx.reconstruct(v_main, v_anchor);

        println!("    k = {}", k);
        println!("    reconstructed = {}", reconstructed);

        assert_eq!(reconstructed, v, "K-Elimination reconstruction failed!");
    }

    #[test]
    fn test_dual_rns_exact_division() {
        let (main_primes, anchor_primes) = small_ntt_primes();
        let ctx = DualRNSContext::new(main_primes, anchor_primes, 4);

        // Test: 600 / 6 = 100 (values fit within M = 17 × 41 = 697)
        let v: u128 = 600;
        let divisor = 6u64;
        let expected = 100u128;

        let v_main = v % ctx.main_product;
        let v_anchor = v % ctx
            .anchor_product_checked
            .expect("small-basis anchor must fit u128");

        let result = ctx.exact_divide(v_main, v_anchor, divisor);
        assert_eq!(result, expected, "Exact division failed!");
    }

    /// A basis whose `M` and `A` each fit in u128 but whose product does not.
    /// `M = 998244353 * 985661441 * 754974721` is ~89 bits and
    /// `A = 2013265921 * 2281701377` is ~62 bits, so `M*A` is ~151 bits.
    /// Every prime here is NTT-compatible with `n = 1024`.
    fn overflowing_capacity_ctx() -> DualRNSContext {
        DualRNSContext::new(
            vec![998244353, 985661441, 754974721],
            vec![2013265921, 2281701377],
            1024,
        )
    }

    /// The overflow branch of `DualRNSContext::reconstruct` must FAIL, not wrap.
    ///
    /// It used to return `v_main.wrapping_add(k.wrapping_mul(main_product))` —
    /// the reconstruction mod 2^128 — which is a wrong answer that looks exactly
    /// like a right one. Every sibling capacity boundary in this file panics;
    /// this one now does too.
    #[test]
    #[should_panic(expected = "overflowed u128")]
    fn reconstruct_panics_instead_of_wrapping_when_the_answer_exceeds_u128() {
        let ctx = overflowing_capacity_ctx();
        // Both products individually fit, so the failure is specifically the
        // reconstructed value overflowing — not a sentinel.
        assert!(ctx.main_product_checked.is_some());
        assert!(ctx.anchor_product_checked.is_some());
        assert_eq!(
            ctx.main_product_bit_length + ctx.anchor_product_bit_length,
            152
        );

        // Choose residues forcing a large winding: k near A-1 puts k*M around
        // 152 bits, well past u128. Pre-fix, `wrapping_add`/`wrapping_mul`
        // returned that value mod 2^128 — a wrong answer indistinguishable
        // from a right one at the call site.
        let m = ctx.main_product;
        let a = ctx
            .anchor_product_checked
            .expect("small-basis anchor must fit u128");
        let v_main = 12345u128 % m;
        // v_anchor chosen so extract_k yields a near-maximal k.
        let k_target = a - 1;
        let v_anchor = (v_main + (k_target % a) * (m % a)) % a;
        let _ = ctx.reconstruct(v_main, v_anchor);
    }

    /// The complement of the test above: a wide basis (M*A = 152 bits, past
    /// u128) is NOT by itself a failure. Reading a value that comfortably fits
    /// must still reconstruct exactly — the guard is on the answer, not the
    /// basis. This pins the over-strict-guard regression.
    #[test]
    fn reconstruct_succeeds_on_wide_basis_when_the_value_fits() {
        let ctx = overflowing_capacity_ctx();
        assert!(
            ctx.main_product
                .checked_mul(
                    ctx.anchor_product_checked
                        .expect("small-basis anchor must fit u128")
                )
                .is_none(),
            "this basis is chosen precisely because M*A exceeds u128"
        );
        for v in [0u128, 1, 65537, 1234567, ctx.main_product / 65537] {
            let v_main = v % ctx.main_product;
            let v_anchor = v % ctx
                .anchor_product_checked
                .expect("small-basis anchor must fit u128");
            assert_eq!(
                ctx.reconstruct(v_main, v_anchor),
                v,
                "exact reconstruction must survive a wide basis"
            );
        }
    }

    /// The same loud failure, reached through the public `exact_divide` wrapper
    /// (the FHE-facing entry point), so the guard cannot be bypassed by callers
    /// that never touch `reconstruct` directly.
    #[test]
    #[should_panic(expected = "overflowed u128")]
    fn exact_divide_panics_instead_of_wrapping_when_the_answer_exceeds_u128() {
        let ctx = overflowing_capacity_ctx();
        let m = ctx.main_product;
        let a = ctx
            .anchor_product_checked
            .expect("small-basis anchor must fit u128");
        let v_main = 600u128 % m;
        // Same near-maximal winding as the `reconstruct` test, reached through
        // the public `exact_divide` wrapper so the guard cannot be bypassed by
        // callers that never touch `reconstruct` directly.
        let k_target = a - 1;
        let v_anchor = (v_main + (k_target % a) * (m % a)) % a;
        let _ = ctx.exact_divide(v_main, v_anchor, 6);
    }

    #[test]
    fn test_dual_rns_fhe_capacity() {
        // Test with FHE-sized primes (all NTT-compatible for n=1024)
        // These primes satisfy (p-1) % 2048 == 0
        let main_primes = vec![998244353, 985661441, 754974721];
        // Use NTT-compatible anchor primes > 2×10^9
        // All must be larger than rescaled coefficients (~1.3×10^9)
        let anchor_primes = vec![2013265921, 2281701377];

        let ctx = DualRNSContext::new(main_primes, anchor_primes, 1024);

        println!("FHE-sized K-Elimination:");
        println!(
            "  M = {} ({} bits)",
            ctx.main_product,
            128u32.saturating_sub(ctx.main_product.leading_zeros())
        );
        println!(
            "  A = {} ({} bits)",
            ctx.anchor_product_checked
                .expect("small-basis anchor must fit u128"),
            128u32.saturating_sub(
                ctx.anchor_product_checked
                    .expect("small-basis anchor must fit u128")
                    .leading_zeros()
            )
        );
        println!(
            "  Total capacity = {} + {} = {} bits",
            128u32.saturating_sub(ctx.main_product.leading_zeros()),
            128u32.saturating_sub(
                ctx.anchor_product_checked
                    .expect("small-basis anchor must fit u128")
                    .leading_zeros()
            ),
            128u32.saturating_sub(ctx.main_product.leading_zeros())
                + 128u32.saturating_sub(
                    ctx.anchor_product_checked
                        .expect("small-basis anchor must fit u128")
                        .leading_zeros()
                )
        );

        // Test large value (simulating Δ² after tensor product)
        // Δ ≈ M/t where t = 65537
        // Δ² ≈ M²/t² which is still < M×A for reasonable t
        let delta: u128 = ctx.main_product / 65537;
        let delta_sq = delta.saturating_mul(delta);

        println!(
            "  Δ = M/t = {} ({} bits)",
            delta,
            128u32.saturating_sub(delta.leading_zeros())
        );
        println!(
            "  Δ² = {} ({} bits)",
            delta_sq,
            128u32.saturating_sub(delta_sq.leading_zeros())
        );
        println!(
            "  Δ² < M×A? {}",
            delta_sq
                < ctx.main_product.saturating_mul(
                    ctx.anchor_product_checked
                        .expect("small-basis anchor must fit u128")
                )
        );

        // Create dual-RNS representation of delta_sq
        let drns = ctx.from_u128(delta_sq);
        let v_main = ctx.main.to_int(&drns.main_limbs);
        let v_anchor = ctx.anchor.to_int(&drns.anchor_limbs);

        // Verify reconstruction
        let reconstructed = ctx.reconstruct(v_main, v_anchor);
        assert_eq!(
            reconstructed, delta_sq,
            "Large value reconstruction failed!"
        );
    }

    #[test]
    fn test_dual_rns_polynomial_operations() {
        let (main_primes, anchor_primes) = small_ntt_primes();
        let ctx = DualRNSContext::new(main_primes, anchor_primes, 4);

        // Create polynomials with small coefficients
        let a_coeffs = vec![1, 2, 3, 4];
        let b_coeffs = vec![5, 6, 7, 8];

        let a = DualRNSPolynomial::from_coeffs(&a_coeffs, &ctx);
        let b = DualRNSPolynomial::from_coeffs(&b_coeffs, &ctx);

        // Test addition
        let sum = a.add(&b, &ctx);

        // Verify: reconstruct first coefficient from main
        let c0_main: Vec<u64> = sum.main_limbs.iter().map(|l| l[0]).collect();
        let c0_reconstructed = ctx.main.to_int(&c0_main);
        assert_eq!(
            c0_reconstructed, 6,
            "Polynomial addition coefficient 0 failed"
        );

        // Verify last coefficient
        let c3_main: Vec<u64> = sum.main_limbs.iter().map(|l| l[3]).collect();
        let c3_reconstructed = ctx.main.to_int(&c3_main);
        assert_eq!(
            c3_reconstructed, 12,
            "Polynomial addition coefficient 3 failed"
        );
    }

    #[test]
    fn test_k_elim_rescale() {
        // Test the critical rescaling operation with NTT-compatible primes
        let (main_primes, anchor_primes) = small_ntt_primes();
        let ctx = DualRNSContext::new(main_primes, anchor_primes, 4);

        // Use divisor = 41 (one of the main primes)
        let q_last = 41u64;

        // Coefficients that are multiples of q_last
        let coeffs: Vec<u64> = vec![
            q_last * 1, // 41
            q_last * 2, // 82
            q_last * 3, // 123
            q_last * 4, // 164
        ];

        let poly = DualRNSPolynomial::from_coeffs(&coeffs, &ctx);

        // Rescale by dividing by q_last
        let rescaled = poly.k_elim_rescale(&ctx, q_last);

        // Verify: residues match for all primes except q_last (which is dropped)
        for i in 0..4 {
            let expected = (i + 1) as u64;
            for (limb_idx, &p) in ctx.main.primes.iter().enumerate() {
                let got = rescaled.main_limbs[limb_idx][i];
                if p == q_last {
                    assert_eq!(
                        got, 0,
                        "Rescaling coefficient {} failed: q_last limb should be zero",
                        i
                    );
                } else {
                    assert_eq!(
                        got,
                        expected % p,
                        "Rescaling main coefficient {} failed for p={}: got {} expected {}",
                        i,
                        p,
                        got,
                        expected % p
                    );
                }
            }

            for (limb_idx, &p) in ctx.anchor.primes.iter().enumerate() {
                let got = rescaled.anchor_limbs[limb_idx][i];
                assert_eq!(
                    got,
                    expected % p,
                    "Rescaling anchor coefficient {} failed for p={}: got {} expected {}",
                    i,
                    p,
                    got,
                    expected % p
                );
            }
        }

        println!("K-Elimination rescaling test passed!");
    }

    #[test]
    fn test_dual_rns_fhe_full_chain() {
        // Test with actual FHE primes for n=1024
        let main_primes = vec![998244353, 985661441, 754974721];
        let anchor_primes = vec![2013265921, 2281701377];

        let ctx = DualRNSContext::new(main_primes.clone(), anchor_primes, 1024);

        println!("=== Full Dual-RNS FHE Chain Test ===");
        println!("Main primes: {:?}", main_primes);
        println!(
            "M = {} ({} bits)",
            ctx.main_product,
            128u32.saturating_sub(ctx.main_product.leading_zeros())
        );
        println!(
            "A = {} ({} bits)",
            ctx.anchor_product_checked
                .expect("small-basis anchor must fit u128"),
            128u32.saturating_sub(
                ctx.anchor_product_checked
                    .expect("small-basis anchor must fit u128")
                    .leading_zeros()
            )
        );

        // Simulate: m = 5 encoded as m * Δ
        let t = 65537u64;
        let m = 5u64;
        let delta = ctx.main_product / t as u128;

        println!(
            "t = {}, Δ = M/t = {} ({} bits)",
            t,
            delta,
            128u32.saturating_sub(delta.leading_zeros())
        );

        // Encode message
        let encoded = delta * m as u128;
        println!(
            "Encoded m = {} × Δ = {} ({} bits)",
            m,
            encoded,
            128u32.saturating_sub(encoded.leading_zeros())
        );

        // Actually, let's just test the k_elim path with a simpler value
        // Simulate tensor product: (m₁ × Δ) × (m₂ × Δ) = m₁m₂ × Δ²
        // After rescale by Δ, should get m₁m₂ × Δ

        // Create a value that is exactly Δ (scaled by 1)
        let v_main = delta % ctx.main_product;
        let v_anchor = delta
            % ctx
                .anchor_product_checked
                .expect("small-basis anchor must fit u128");

        let reconstructed = ctx.reconstruct(v_main, v_anchor);
        assert_eq!(reconstructed, delta, "Delta reconstruction failed");

        println!("Δ reconstruction: OK");

        // Test exact division of Δ²/Δ = Δ
        let delta_sq = delta.saturating_mul(delta);
        // Note: M × A would overflow u128, so we can't check directly
        // But we can verify the division works for values within range
        if delta_sq < u128::MAX / 2 {
            // This should give us Δ
            // But we can't divide by Δ directly since Δ is u128
            // In practice, we divide by q_last
            let q_last = main_primes[2]; // 754974721

            // Create a value divisible by q_last
            let test_val = q_last as u128 * 12345;
            let test_main = test_val % ctx.main_product;
            let test_anchor = test_val
                % ctx
                    .anchor_product_checked
                    .expect("small-basis anchor must fit u128");

            let divided = ctx.exact_divide(test_main, test_anchor, q_last);
            assert_eq!(divided, 12345, "q_last division failed");

            println!("Exact division by q_last: OK");
        }

        println!("=== Full chain test PASSED ===");
    }

    // ========================================================================
    // HIGH-002: Edge Case Tests for Gap Analysis
    // ========================================================================

    /// Test 4-prime CRT reconstruction with large k values (up to ~99 bits)
    #[test]
    fn test_4prime_crt_large_k() {
        // 4-prime config: k_max can be ~99 bits, requiring 4 anchor primes (~125 bits capacity)
        let main_primes = vec![998244353u64, 985661441, 754974721, 469762049];

        let ctx = DualRNSContext::for_fhe(&main_primes, 4096);

        println!("=== 4-Prime CRT Large k Test ===");
        println!("Main primes: {:?}", main_primes);
        println!(
            "Anchor primes: {:?}",
            &ctx.anchor.primes[..4.min(ctx.anchor.primes.len())]
        );

        // Compute M_level = product of main primes (we work mod this truncated to u128 range)
        let m_level: u128 = main_primes
            .iter()
            .fold(1u128, |acc, &p| acc.saturating_mul(p as u128));
        println!(
            "M_level = {} ({} bits)",
            m_level,
            128 - m_level.leading_zeros()
        );

        // Test with k values of increasing size that fit in anchor capacity
        let a4_capacity: u128 = ctx.anchor.primes[..4.min(ctx.anchor.primes.len())]
            .iter()
            .map(|&p| p as u128)
            .product();
        println!(
            "Anchor capacity (4 primes) = {} ({} bits)",
            a4_capacity,
            128 - a4_capacity.leading_zeros()
        );

        let test_k_values: Vec<u128> = vec![
            0,
            1,
            (1u128 << 32) - 1, // 32-bit k
            (1u128 << 60) - 1, // 60-bit k (safe range)
            (1u128 << 80) - 1, // 80-bit k
        ];

        for k_true in test_k_values {
            if k_true >= a4_capacity {
                println!(
                    "  k = {} ({} bits): SKIP (exceeds anchor capacity)",
                    k_true,
                    128 - k_true.leading_zeros()
                );
                continue;
            }

            // Construct v = v_main + k * M, then compute v_anchor_rns
            // For simplicity, use v_main = 0, so v = k * M
            let v_main = U256::zero();
            // v_exact = k * M (may overflow u128, so compute residues directly)

            // Compute v_anchor_rns[i] = (k * M) mod anchor_primes[i]
            // = ((k mod a_i) * (M mod a_i)) mod a_i
            let v_anchor_rns: Vec<u64> = ctx
                .anchor
                .primes
                .iter()
                .map(|&a_i| {
                    let k_mod_ai = (k_true % a_i as u128) as u64;
                    let m_mod_ai = (m_level % a_i as u128) as u64;
                    ((k_mod_ai as u128 * m_mod_ai as u128) % a_i as u128) as u64
                })
                .collect();

            // Use extract_k_rns_level to recover k
            let k_reconstructed = ctx
                .extract_k_rns_level(v_main, &v_anchor_rns, &main_primes)
                .unwrap();

            assert_eq!(
                k_reconstructed,
                U256::from_u128(k_true),
                "4-prime CRT failed for k = {} ({} bits)",
                k_true,
                128 - k_true.leading_zeros().max(1)
            );
            println!(
                "  k = {} ({} bits): OK",
                k_true,
                128 - k_true.leading_zeros().max(1)
            );
        }

        println!("=== 4-Prime CRT Large k Test PASSED ===");
    }

    /// PROOF #1 (mechanism isolation, depth-2 investigation): the most minimal
    /// possible reproduction, with no `DualRNSContext`, no ciphertext, no FHE
    /// machinery of any kind -- a single call to the literal CRT reconstruction
    /// primitive (`crt_reconstruct_u256`, rns.rs:841) that both
    /// `extract_k_rns_level` (rns.rs:1346) and `to_u256_level` bottom out in.
    ///
    /// It uses the exact 5 canonical anchor primes `DualRNSContext::for_fhe`
    /// selects for every n <= 8192 NINE65 FHEConfig (secure_128 and
    /// secure_128_deep share this fixed set -- see
    /// `canonical_anchor_primes_for_n`; n = 16384 tiers get 3 extra primes).
    ///
    /// Claim under test: reconstructing a value from CRT residues over a
    /// SUBSET of anchor primes whose product is smaller than the true value
    /// silently returns `true_value mod (product of that subset)` -- a
    /// deterministic wraparound, not an error -- when the true value exceeds
    /// that subset's capacity but still fits the full anchor set's capacity.
    #[test]
    fn test_crt_reconstruct_u256_wraps_past_prime_subset_capacity() {
        let anchors = DualRNSContext::canonical_anchor_primes_for_n(8192);
        assert_eq!(
            anchors,
            vec![
                2013265921, 2281701377, 2483027969, 2885681153, 3221225473, 3221422081, 3222306817
            ],
            "canonical anchor set must match what production actually uses at n=8192"
        );

        // Capacity of the first 4 anchors -- what extract_k_rns_level selects
        // whenever level_main_primes.len() == 4 (e.g. every multiply at
        // secure_128_deep, since the basis no longer shrinks post-ladder-
        // removal) -- versus the full 5-anchor capacity.
        let a4 = U256::product_u64s(&anchors[..4]);
        let a5 = U256::product_u64s(&anchors[..5]);
        assert_eq!(a4.bitlen(), 125, "sanity: 4-anchor capacity (A4)");
        assert_eq!(a5.bitlen(), 157, "sanity: 5-anchor capacity (A5)");

        // A value in the exact band the isolation report measured for a
        // depth-2 K-Elimination k (max ~152 bits): bigger than A4 (125 bits),
        // still comfortably inside A5 (157 bits).
        let k_true = U256 {
            lo: 0x9E3779B97F4A7C15F39CC0605CEDC835u128,
            hi: 1u128 << 24,
        };
        assert_eq!(
            k_true.bitlen(),
            153,
            "sanity: chosen test value's bit length"
        );
        assert!(
            k_true.bitlen() > a4.bitlen(),
            "test value must exceed A4 capacity"
        );
        assert!(
            k_true.bitlen() < a5.bitlen(),
            "test value must still fit A5 capacity"
        );

        // Residues of k_true in each of the 5 anchor primes. This per-lane
        // reduction is plain modular arithmetic and is not in question --
        // the isolation independently verified this step is correct at both
        // depths by reproducing the crate's own anchor residues from scratch.
        let k_rns: Vec<u64> = anchors.iter().map(|&p| k_true.mod_u64(p)).collect();

        // Reconstructing with the FULL 5-anchor basis recovers k_true exactly
        // -- proves the CRT algorithm itself is correct given enough primes.
        let reconstructed_5 = crt_reconstruct_u256(&k_rns, &anchors);
        assert_eq!(
            reconstructed_5, k_true,
            "5-anchor CRT must round-trip a value within its own capacity"
        );

        // Reconstructing with only the first 4 anchors -- exactly the subset
        // `extract_k_rns_level` passes to this same function whenever
        // level_main_primes.len() == 4 -- silently wraps.
        let reconstructed_4 = crt_reconstruct_u256(&k_rns[..4], &anchors[..4]);
        assert_ne!(
            reconstructed_4, k_true,
            "4-anchor CRT reconstruction of a value needing 5 anchors' worth of \
             capacity MUST diverge from the true value -- this is the capacity bug, \
             proven independent of any BFV ciphertext or relinearization machinery"
        );
        assert_eq!(
            reconstructed_4,
            k_true.rem_u256(a4),
            "the wrong 4-anchor result is exactly k_true mod A4: a deterministic \
             silent wraparound, not garbage -- confirms it is a pure capacity \
             defect, not an algorithmic error in the CRT step"
        );
    }

    /// PROOF #2 (mechanism isolation, depth-2 investigation), UPDATED after
    /// the fix: this originally reproduced the wraparound through the actual
    /// production entry point, `DualRNSContext::extract_k_rns_level`, called
    /// exactly as `k_elim_rescale_dual` (rns_fhe.rs) and `extract_digit_dual`
    /// call it -- with secure_128_deep's real 4 main primes as
    /// `level_main_primes`. That call used to select only 4 of the 5 anchor
    /// primes (a tier keyed off `level_main_primes.len()`, which no longer
    /// carries depth information once the ladder that used to shrink it was
    /// retired) and silently wrap. `extract_k_rns_level` now always
    /// reconstructs from the full canonical anchor set regardless of
    /// `level_main_primes.len()`, so this same call recovers `k_true`
    /// exactly. Kept, inverted, as a regression test for the fix: no
    /// ciphertext, no encrypt/decrypt, no NTT convolution, just a direct
    /// (v_main, v_anchor_rns, level_main_primes) triple constructed so that
    /// `v_exact = v_main + k_true * M_level` holds by definition, with
    /// k_true in the depth-2 magnitude band the isolation measured (~150
    /// bits, which A4=125 bits could not hold but A5=157 bits does).
    ///
    /// This is precisely the case `test_4prime_crt_large_k` (above) and
    /// `test_4prime_crt_near_u128_limit` (below) explicitly SKIP
    /// ("SKIP (exceeds anchor capacity)") rather than assert on -- that
    /// skip was exactly the coverage gap that let the original bug ship
    /// silently.
    #[test]
    fn test_extract_k_rns_level_recovers_depth2_k_beyond_4anchor_capacity_secure_128_deep() {
        let main_primes = vec![998244353u64, 985661441, 754974721, 469762049]; // secure_128_deep, verbatim
        let ctx = DualRNSContext::for_fhe(&main_primes, 8192);
        assert_eq!(ctx.anchor.primes.len(), 7);

        let m_level = U256::product_u64s(&main_primes);
        assert_eq!(m_level.bitlen(), 119); // matches "4 NTT primes (~120 bits)" doc comment

        let a4: U256 = U256::product_u64s(&ctx.anchor.primes[..4]);
        assert_eq!(a4.bitlen(), 125);
        let a6: U256 = U256::product_u64s(&ctx.anchor.primes);
        assert_eq!(a6.bitlen(), 220);

        // Same k_true as PROOF #1: exceeds A4 (125 bits), fits comfortably
        // under the full anchor product (220 bits), and sits in the ~150-bit
        // band the isolation measured for a real depth-2 tensor-product k
        // (d0's coefficient 0: "+152 bits magnitude").
        let k_true = U256 {
            lo: 0x9E3779B97F4A7C15F39CC0605CEDC835u128,
            hi: 1u128 << 24,
        };
        assert_eq!(k_true.bitlen(), 153);
        assert!(k_true.bitlen() > a4.bitlen());

        let v_main_val: u64 = 777;
        let v_main = U256::from_u64(v_main_val);

        // v_anchor_rns[i] = (v_main + k_true * M_level) mod anchor[i], computed
        // WITHOUT ever materializing the ~270-bit v_exact as a single integer
        // (which itself overflows U256's 256 bits at this depth -- consistent
        // with the isolation's own "true_magnitude_bits_depth2: 271" figure).
        // Each term is reduced mod anchor[i] before combining, which is
        // arithmetically identical to reducing the full sum mod anchor[i].
        let v_anchor_rns: Vec<u64> = ctx
            .anchor
            .primes
            .iter()
            .map(|&a_i| {
                let k_mod_ai = k_true.mod_u64(a_i) as u128;
                let m_mod_ai = m_level.mod_u64(a_i) as u128;
                let term = (k_mod_ai * m_mod_ai) % a_i as u128;
                ((v_main_val as u128 + term) % a_i as u128) as u64
            })
            .collect();

        // What k_elim_rescale_dual / extract_digit_dual actually call for
        // secure_128_deep (4 main primes, ct_level == 4 always post-ladder-
        // removal): extract_k_rns_level now always reconstructs from the
        // full 5-anchor canonical set, independent of level_main_primes.len().
        let k_reconstructed = ctx
            .extract_k_rns_level(v_main, &v_anchor_rns, &main_primes)
            .unwrap();

        assert_eq!(
            k_reconstructed, k_true,
            "extract_k_rns_level must recover k EXACTLY for a depth-2-sized \
             true k against secure_128_deep's real 4-main-prime level, now that \
             it always reconstructs from the full 5-anchor set (A5=157 bits) \
             instead of a level_main_primes.len()-gated subset (A4=125 bits, \
             which this k_true deliberately exceeds) -- this is the actual \
             production call path, with no BFV/ciphertext involved at all"
        );
        assert_ne!(
            k_reconstructed,
            k_true.rem_u256(a4),
            "must NOT collapse to the old 4-anchor wraparound value -- that \
             was the bug this test used to reproduce"
        );

        // Sanity check: an independent 5-anchor reconstruction built from the
        // same per-lane residue formula (rather than calling the production
        // function) agrees with what extract_k_rns_level now returns --
        // confirming the fix is exactly "use the full anchor set", not some
        // other divergent path.
        let k_rns_full: Vec<u64> = ctx
            .anchor
            .primes
            .iter()
            .map(|&a_i| k_true.mod_u64(a_i))
            .collect();
        let k_via_5_anchors = crt_reconstruct_u256(&k_rns_full, &ctx.anchor.primes);
        assert_eq!(
            k_via_5_anchors, k_true,
            "5-anchor reconstruction of the SAME true k is exact -- the CRT \
             algorithm itself is correct; the fix was purely the anchor-count \
             SELECTION in extract_k_rns_level"
        );
    }

    /// Test signed-k boundary behavior at A/2
    #[test]
    fn test_signed_k_boundary() {
        let main_primes = vec![998244353u64, 985661441, 754974721];
        let _anchor_primes = vec![2013265921u64, 2281701377, 2483027969];

        let ctx = DualRNSContext::for_fhe(&main_primes, 4096);

        // Compute A (product of 3 anchor primes) - this is ~94 bits
        let a_product: u128 = ctx.anchor.primes[..3].iter().map(|&p| p as u128).product();
        let a_half = a_product / 2;

        println!("=== Signed-k Boundary Test ===");
        println!(
            "A (3 anchors) = {} ({} bits)",
            a_product,
            128 - a_product.leading_zeros()
        );
        println!("A/2 = {}", a_half);

        // Test values around A/2 boundary
        let test_cases: Vec<(u128, bool)> = vec![
            (a_half - 100, false), // Below A/2: positive k
            (a_half - 1, false),   // Just below A/2: positive k
            (a_half, true),        // Exactly A/2: could be either (boundary)
            (a_half + 1, true),    // Just above A/2: negative k
            (a_half + 100, true),  // Above A/2: negative k
        ];

        for (k_value, expected_negative) in test_cases {
            if k_value >= a_product {
                continue; // Skip values outside range
            }

            // Check if k is interpreted as negative (k > A/2)
            let is_negative = k_value > a_half;

            // Compute signed magnitude
            let magnitude = if is_negative {
                a_product - k_value // |k_signed| = A - k
            } else {
                k_value
            };

            println!(
                "  k = {}: is_negative = {} (expected {}), magnitude = {}",
                k_value, is_negative, expected_negative, magnitude
            );

            // Verify boundary behavior is consistent
            if k_value != a_half {
                // Skip exact boundary (ambiguous)
                assert_eq!(
                    is_negative, expected_negative,
                    "Signed-k boundary mismatch at k = {}",
                    k_value
                );
            }
        }

        println!("=== Signed-k Boundary Test PASSED ===");
    }

    /// Test anchor capacity validation assertion
    #[test]
    #[should_panic(expected = "Level exceeds main prime count")]
    fn test_anchor_capacity_insufficient() {
        // Create context with only 3 main primes
        let main_primes = vec![998244353u64, 985661441, 754974721]; // 3 main initially
        let anchor_primes = vec![2013265921u64, 2281701377, 2483027969]; // Only 3 anchor

        // Create context with 3 main primes
        let ctx = DualRNSContext::new(main_primes.clone(), anchor_primes, 4096);

        // Now try to extract_k with 4 main primes - should panic because
        // the context was created with only 3 main primes
        let four_main_primes = vec![998244353u64, 985661441, 754974721, 469762049];
        let v_anchor_rns = vec![0u64; ctx.anchor.primes.len()];
        let _ = ctx.extract_k_rns_level(U256::zero(), &v_anchor_rns, &four_main_primes);
    }

    /// Test u128 overflow boundary in 4-prime CRT
    #[test]
    fn test_4prime_crt_near_u128_limit() {
        let main_primes = vec![998244353u64, 985661441, 754974721, 469762049];

        let ctx = DualRNSContext::for_fhe(&main_primes, 4096);

        // Compute M_level
        let m_level: u128 = main_primes
            .iter()
            .fold(1u128, |acc, &p| acc.saturating_mul(p as u128));

        // 4 anchor primes give ~125 bits capacity
        let a4_product: u128 = ctx.anchor.primes[..4.min(ctx.anchor.primes.len())]
            .iter()
            .map(|&p| p as u128)
            .product();

        println!("=== 4-Prime CRT u128 Boundary Test ===");
        println!(
            "A4 product = {} ({} bits)",
            a4_product,
            128 - a4_product.leading_zeros()
        );
        println!(
            "M_level = {} ({} bits)",
            m_level,
            128 - m_level.leading_zeros()
        );

        // Test k values that fit in anchor capacity
        // Stay well under capacity to avoid edge issues
        let test_k_values: Vec<u128> = vec![
            (1u128 << 90) - 1,  // 90-bit k
            (1u128 << 100) - 1, // 100-bit k (if fits)
            a4_product / 4,     // Quarter of capacity
        ];

        for k_true in test_k_values {
            if k_true >= a4_product {
                println!(
                    "  k ({} bits): SKIP (exceeds anchor capacity)",
                    128 - k_true.leading_zeros()
                );
                continue;
            }

            // Construct v_anchor_rns = (k * M) mod each anchor prime
            let v_main = U256::zero();
            let v_anchor_rns: Vec<u64> = ctx
                .anchor
                .primes
                .iter()
                .map(|&a_i| {
                    let k_mod_ai = (k_true % a_i as u128) as u64;
                    let m_mod_ai = (m_level % a_i as u128) as u64;
                    ((k_mod_ai as u128 * m_mod_ai as u128) % a_i as u128) as u64
                })
                .collect();

            let k_reconstructed = ctx
                .extract_k_rns_level(v_main, &v_anchor_rns, &main_primes)
                .unwrap();

            assert_eq!(
                k_reconstructed,
                U256::from_u128(k_true),
                "u128 boundary CRT failed for k = {} ({} bits)",
                k_true,
                128 - k_true.leading_zeros()
            );
            println!("  k ({} bits): OK", 128 - k_true.leading_zeros());
        }

        println!("=== 4-Prime CRT u128 Boundary Test PASSED ===");
    }

    // ========================================================================
    // U256 Arithmetic Correctness Tests
    // ========================================================================

    #[test]
    fn test_wide_mul_256_mid_carry_overflow() {
        // wide_mul_256(u128::MAX, u128::MAX) computes (2^128-1)^2.
        //
        // Correct: (2^128-1)^2 = 2^256 - 2^129 + 1
        //   lo = 1
        //   hi = 2^128 - 2 = u128::MAX - 1
        //
        // Bug: The internal cross-term sum `mid = hi_lo + lo_hi` overflows u128
        // when both inputs have all four 64-bit quarter-words populated (here
        // each quarter is u64::MAX). The lost carry corrupts the result.
        let (lo, hi) = U256::wide_mul_256(u128::MAX, u128::MAX);
        assert_eq!(lo, 1, "lo of (2^128-1)^2 should be 1");
        assert_eq!(
            hi,
            u128::MAX - 1,
            "hi of (2^128-1)^2 should be u128::MAX - 1"
        );
    }

    #[test]
    fn test_wide_mul_256_cross_term_boundary() {
        // A targeted case where hi_lo + lo_hi just barely overflows u128.
        //
        // Choose a = (u64::MAX << 64) | u64::MAX = u128::MAX
        //        b = (1 << 64) | u64::MAX
        //
        // b = 2^64 + (2^64 - 1) = 2^65 - 1
        // a * b = (2^128-1)(2^65-1) = 2^193 - 2^128 - 2^65 + 1
        //
        // Decompose into (lo, hi) where value = lo + hi * 2^128:
        //   Start:    hi = 2^65, lo = 0       (from 2^193)
        //   -2^128:   hi = 2^65 - 1, lo = 0
        //   -2^65:    hi = 2^65 - 2, lo = 2^128 - 2^65  (borrow from hi)
        //   +1:       hi = 2^65 - 2, lo = 2^128 - 2^65 + 1
        let a = u128::MAX;
        let b = (1u128 << 64) | (u64::MAX as u128);
        let (lo, hi) = U256::wide_mul_256(a, b);

        let expected_lo = u128::MAX - (1u128 << 65) + 2; // 2^128 - 2^65 + 1
        let expected_hi = (1u128 << 65) - 2;
        assert_eq!(lo, expected_lo, "lo mismatch for cross-term boundary case");
        assert_eq!(hi, expected_hi, "hi mismatch for cross-term boundary case");
    }

    #[test]
    fn test_mul_low_large_lo_triggers_wide_mul_overflow() {
        // mul_low delegates to wide_mul_256(self.lo, other.lo) when both .hi are 0.
        // This exercises the same mid carry overflow path.
        //
        // (2^128-1)^2 = 2^256 - 2^129 + 1
        // Low 256 bits: U256 { lo: 1, hi: u128::MAX - 1 }
        let a = U256 {
            lo: u128::MAX,
            hi: 0,
        };
        let b = U256 {
            lo: u128::MAX,
            hi: 0,
        };
        let result = a.mul_low(b);
        assert_eq!(
            result,
            U256 {
                lo: 1,
                hi: u128::MAX - 1
            }
        );
    }

    #[test]
    fn test_mul_low_kelim_scale_values() {
        // Simulate extract_digit_dual: k.mul_low(m_product_level) where both
        // k.lo and m_product_level.lo have large upper 64-bit halves.
        //
        // Use the secure_192 scale: M_level ~= 2^150, k can be up to ~2^150.
        // Both .lo fields are full 128-bit values with all quarters populated.
        //
        // Verify correctness by checking (a * b) mod several coprime u64 moduli.
        // If wide_mul_256 is wrong, the residues won't match.
        let a = U256 {
            lo: 0xDEADBEEF_12345678_CAFEBABE_87654321_u128,
            hi: 0,
        };
        let b = U256 {
            lo: 0xFEDCBA98_AABBCCDD_11223344_55667788_u128,
            hi: 0,
        };
        let result = a.mul_low(b);

        // Cross-check: (a.lo * b.lo) mod p should equal result mod p for small primes.
        // This works because when both .hi are 0, mul_low is just wide_mul_256.
        let check_primes: &[u64] = &[998244353, 985661441, 754974721, 469762049];
        for &p in check_primes {
            let a_mod = (a.lo % p as u128) as u64;
            let b_mod = (b.lo % p as u128) as u64;
            let expected = ((a_mod as u128) * (b_mod as u128) % (p as u128)) as u64;
            let got = result.mod_u64(p);
            assert_eq!(
                got, expected,
                "mul_low residue mod {} mismatch: got {}, expected {}",
                p, got, expected
            );
        }
    }

    #[test]
    fn test_product_u64s_large_prime_set() {
        // Verify product_u64s correctly computes the product of 7 NTT primes
        // (~207 bits total). This exercises mul_u64 iteratively.
        let primes: &[u64] = &[
            998244353, 985661441, 754974721, 469762049, 167772161, 595591169, 645922817,
        ];
        let product = U256::product_u64s(primes);

        // Cross-check: product mod each prime should be 0
        for &p in primes {
            assert_eq!(
                product.mod_u64(p),
                0,
                "product_u64s mod prime {} should be 0",
                p
            );
        }

        // Verify bit-length is in expected range (~204 bits for these 7 primes)
        let bl = product.bitlen();
        assert!(
            (200..=210).contains(&bl),
            "7-prime product bit-length {} outside expected range 200..210",
            bl
        );
    }

    #[test]
    fn test_mul_u64_kelim_rescale_scale() {
        // Simulate k_mod_delta * t in k_elim_rescale_dual for secure_192.
        //
        // secure_192 primes: [998244353, 985661441, 754974721, 469762049, 167772161]
        // M_level = product ≈ 2^150
        // delta = M_level / t where t = 65537
        // k_mod_delta < delta ≈ 2^134
        // k_base = k_mod_delta * t ≈ 2^150 (must fit in 256 bits)
        let primes: &[u64] = &[998244353, 985661441, 754974721, 469762049, 167772161];
        let m_level = U256::product_u64s(primes);
        let t: u64 = 65537;
        let (delta, r) = m_level.div_mod_u64(t);

        // Use delta - 1 as a worst-case k_mod_delta (just under the maximum)
        let k_mod_delta = delta.sub(U256::one());

        // k_base = k_mod_delta * t
        let k_base = k_mod_delta.mul_u64(t);

        // Verify: k_base < m_level (since k_mod_delta < delta = floor(M/t))
        assert!(k_base.lt(m_level), "k_base should be < m_level");

        // Verify: k_base + r should approximate m_level
        // k_mod_delta * t + k_mod_delta * r ≈ k_mod_delta * (t + r) but we just check k_base fits
        assert!(k_base.bitlen() <= 256, "k_base should fit in 256 bits");

        // k_rem = k_mod_delta * r
        let k_rem = k_mod_delta.mul_u64(r);
        assert!(k_rem.lt(m_level), "k_rem should be < m_level");
    }

    #[test]
    fn test_try_to_int_level_returns_some_for_valid_configs() {
        use crate::params::secure_configs::SecureConfig;
        let config = SecureConfig::secure_128().into_config();
        let rns = RNSContext::new(config.primes.clone(), config.n);

        // secure_128 has 3 x 30-bit primes, product fits u128
        let level = config.primes.len();
        let residues: Vec<u64> = config.primes.iter().map(|&p| 42 % p).collect();

        for lvl in 1..=level {
            let sub_residues: Vec<u64> = residues[..lvl].to_vec();
            let result = rns.try_to_int_level(&sub_residues, lvl);
            assert!(
                result.is_some(),
                "Level {} should succeed for secure_128",
                lvl
            );
        }
    }

    #[test]
    fn test_try_to_int_level_matches_to_int_level() {
        let primes = vec![998244353u64, 985661441, 754974721];
        let n = 4096;
        let rns = RNSContext::new(primes.clone(), n);

        for level in 1..=3 {
            let residues: Vec<u64> = primes[..level].iter().map(|&p| 42 % p).collect();
            let try_result = rns.try_to_int_level(&residues, level);
            assert!(try_result.is_some());
            let direct_result = rns.to_int_level(&residues, level);
            assert_eq!(
                try_result.unwrap(),
                direct_result,
                "try_to_int_level and to_int_level must agree at level {}",
                level
            );
        }
    }

    /// When the full chain's product overflows u128, try_to_int_level at full level
    /// must return None rather than panicking.
    #[test]
    fn test_try_to_int_level_returns_none_for_overflow_chain() {
        use crate::params::production::PRODUCTION_PRIMES_30BIT;
        // Use all 15 primes — product is ~450 bits, way beyond u128
        let primes: Vec<u64> = PRODUCTION_PRIMES_30BIT.to_vec();
        let n = 8192;
        let rns = RNSContext::new(primes.clone(), n);
        // The RNS context's product should be 0 (overflow sentinel)
        assert_eq!(rns.product, 0, "15x30-bit primes should overflow u128");

        // Residues at full level
        let residues: Vec<u64> = primes.iter().map(|&p| 42 % p).collect();
        let result = rns.try_to_int_level(&residues, primes.len());
        assert!(
            result.is_none(),
            "try_to_int_level at full overflow chain must return None, got {:?}",
            result
        );
    }

    /// Partial levels of a large chain that still fit in u128 should still work.
    #[test]
    fn test_try_to_int_level_partial_overflow_chain_works() {
        use crate::params::production::PRODUCTION_PRIMES_30BIT;
        let primes: Vec<u64> = PRODUCTION_PRIMES_30BIT.to_vec();
        let n = 8192;
        let rns = RNSContext::new(primes.clone(), n);

        // 4 primes × 30 bits = 120 bits — fits in u128
        let level = 4;
        let residues: Vec<u64> = primes[..level].iter().map(|&p| 42 % p).collect();
        let result = rns.try_to_int_level(&residues, level);
        assert!(result.is_some(), "4 primes (120 bits) should fit in u128");
    }

    /// Issue #85 item 4: a caller-supplied `level` beyond the context's prime
    /// count used to hit `assert!` inside the fallible API.
    #[test]
    fn try_to_int_level_refuses_out_of_range_level_without_panicking() {
        let primes = vec![998244353u64, 985661441, 754974721];
        let rns = RNSContext::new(primes.clone(), 4096);
        let too_many = primes.len() + 1;
        let residues = vec![0u64; too_many];
        assert_eq!(rns.try_to_int_level(&residues, too_many), None);
        assert_eq!(rns.try_to_int_level(&[], usize::MAX), None);
    }

    /// Issue #85 item 4: a slice whose length differs from `level` used to hit
    /// `assert_eq!` inside the fallible API.
    #[test]
    fn try_to_int_level_refuses_wrong_length_slice_without_panicking() {
        let primes = vec![998244353u64, 985661441, 754974721];
        let rns = RNSContext::new(primes.clone(), 4096);
        for level in 0..=primes.len() {
            let short = vec![1u64; level.saturating_sub(1)];
            let long = vec![1u64; level + 1];
            if level > 0 {
                assert_eq!(rns.try_to_int_level(&short, level), None, "short, {level}");
            }
            assert_eq!(rns.try_to_int_level(&long, level), None, "long, {level}");
        }
    }

    /// A level product in `(2^127, 2^128)` fits `u128`, but the `u128`
    /// accumulator `result + contribution < 2 * Q` can wrap there. The
    /// fallible API refuses it at the full level and at a partial level.
    #[test]
    fn try_to_int_level_refuses_level_product_above_two_pow_127() {
        // Three primes congruent to 1 mod 4 (negacyclic NTT at n = 2), each
        // about 2^42.5; their product has 128 bits.
        let wide = [6219777024001u64, 6219777024049, 6219777024077];
        let product = wide.iter().fold(1u128, |acc, &p| acc * p as u128);
        assert!(product > (1u128 << 127));

        let full = RNSContext::new(wide.to_vec(), 2);
        assert_eq!(full.product, product);
        let top: Vec<u64> = wide.iter().map(|&p| p - 1).collect();
        assert_eq!(full.try_to_int_level(&top, wide.len()), None);

        let mut chain = wide.to_vec();
        chain.push(998244353);
        let partial = RNSContext::new(chain, 2);
        assert_eq!(partial.try_to_int_level(&top, wide.len()), None);
        // Two of the three lanes stay below 2^127 and still reconstruct.
        let two = (wide[0] as u128) * (wide[1] as u128) - 1;
        assert_eq!(partial.try_to_int_level(&top[..2], 2), Some(two));
    }

    /// The infallible sibling keeps the explicit panic contract.
    #[test]
    #[should_panic(expected = "Level cannot exceed number of primes")]
    fn to_int_level_keeps_explicit_panic_on_out_of_range_level() {
        let primes = vec![998244353u64, 985661441, 754974721];
        let rns = RNSContext::new(primes.clone(), 4096);
        let too_many = primes.len() + 1;
        let residues = vec![0u64; too_many];
        let _ = rns.to_int_level(&residues, too_many);
    }

    #[test]
    #[should_panic(expected = "RNS representation must have exactly `level` elements")]
    fn to_int_level_keeps_explicit_panic_on_wrong_length_slice() {
        let primes = vec![998244353u64, 985661441, 754974721];
        let rns = RNSContext::new(primes, 4096);
        let _ = rns.to_int_level(&[1, 2, 3], 2);
    }

    // =====================================================================
    // U256 div_mod_u256 tests
    // =====================================================================

    fn u512_mod_u256_reference(value: U512, modulus: U256) -> U256 {
        let mut remainder = U512::zero();
        let modulus = U512::from_u256(modulus);
        for bit in (0..512).rev() {
            remainder = remainder.shl1();
            if value.get_bit(bit) {
                remainder.d0 |= 1;
            }
            if remainder.ge(modulus) {
                remainder = remainder.sub(modulus);
            }
        }
        remainder.to_u256_truncated()
    }

    /// The masked reducer must preserve the branchy bit-serial arithmetic for
    /// every bit position and across small and full-width moduli.
    #[test]
    fn test_u512_mod_u256_matches_reference_for_sparse_and_dense_values() {
        let moduli = [
            U256::from_u64(1),
            U256::from_u64(2),
            U256::from_u64(41),
            U256::product_u64s(&[998_244_353, 985_661_441, 754_974_721]),
            U256 {
                lo: 0xFEDC_BA09_8765_4321_FEDC_BA09_8765_4321,
                hi: 0x1234_5678_90AB_CDEF_1234_5678_90AB_CDEF,
            },
            U256 {
                lo: u128::MAX,
                hi: u128::MAX,
            },
        ];

        let mut values = vec![U512::zero()];
        for bit in 0..512 {
            let mut value = U512::zero();
            match bit / 128 {
                0 => value.d0 = 1u128 << bit,
                1 => value.d1 = 1u128 << (bit - 128),
                2 => value.d2 = 1u128 << (bit - 256),
                _ => value.d3 = 1u128 << (bit - 384),
            }
            values.push(value);
        }
        values.push(U512 {
            d0: u128::MAX,
            d1: u128::MAX,
            d2: u128::MAX,
            d3: u128::MAX,
        });

        for modulus in moduli {
            for value in &values {
                let got = (*value).mod_u256(modulus);
                assert_eq!(
                    got,
                    u512_mod_u256_reference(*value, modulus),
                    "U512::mod_u256 disagreed for value={value:?}, modulus={modulus:?}"
                );
                assert_eq!(got.cmp(modulus), Ordering::Less);
            }
        }
    }

    #[test]
    fn test_u256_div_mod_u256_basic() {
        // 100 / 7 = 14 remainder 2
        let a = U256::from_u128(100);
        let b = U256::from_u128(7);
        let (q, r) = a.div_mod_u256(b);
        assert_eq!(q.lo, 14);
        assert_eq!(q.hi, 0);
        assert_eq!(r.lo, 2);
        assert_eq!(r.hi, 0);
    }

    #[test]
    fn test_u256_div_mod_u256_large() {
        // Simulate a modswitch rounding: (val * t + q/2) / q
        // where val and q exceed u128
        let primes: &[u64] = &[998244353, 985661441, 754974721, 469762049, 167772161];
        let q = U256::product_u64s(primes);
        let t = U256::from_u64(65537);
        let q_half = q.shr1();

        // val = 42 (small, to verify correctness)
        let val = U256::from_u64(42);
        let numerator = val.mul_low(t).add(q_half);
        let (quotient, _) = numerator.div_mod_u256(q);
        let result = quotient.rem_u256(t);
        // round(42 * 65537 / Q) should be 0 since 42 << Q
        assert_eq!(result.lo, 0, "small val / large Q should round to 0");
    }

    #[test]
    fn test_u256_mod_u64_ct() {
        let a = U256 {
            lo: 0x1234567890ABCDEF1234567890ABCDEF,
            hi: 0xFEDCBA0987654321FEDCBA0987654321,
        };
        let m = 123456789;
        let expected = (a.lo % m as u128
            + (a.hi % m as u128 * (1u128 << 64) % m as u128 * (1u128 << 64) % m as u128))
            % m as u128;
        let got = a.mod_u64_ct(m);
        assert_eq!(got as u128, expected);
    }

    #[test]
    fn test_mod_u64_word_ct_matches_native_across_magnitudes() {
        let values = [
            0,
            1,
            2,
            40,
            41,
            0x1234_5678_90ab_cdef,
            1 << 63,
            u64::MAX - 1,
            u64::MAX,
        ];
        let moduli = [1, 2, 41, 998_244_353, 4_611_686_018_427_387_847, u64::MAX];
        for value in values {
            for modulus in moduli {
                assert_eq!(
                    mod_u64_word_ct(value, modulus),
                    value % modulus,
                    "fixed-work reduction disagreed for value={value}, modulus={modulus}"
                );
            }
        }
    }

    /// F-2/F-3-shaped magnitude classes: the same contrast shapes
    /// `docs/CT_VERIFICATION_PLAN.md` used to measure the timing dependence
    /// this change closes (all-zero, uniform/mixed bit patterns, and
    /// near-`U256::MAX`), reused here for correctness and iteration-count
    /// regression coverage.
    fn ct_division_magnitude_classes() -> Vec<U256> {
        vec![
            U256::zero(),
            U256::from_u64(1),
            U256 {
                lo: 0x1234567890ABCDEF1234567890ABCDEF,
                hi: 0,
            },
            U256 {
                lo: 0x1234567890ABCDEF1234567890ABCDEF,
                hi: 0xFEDCBA0987654321FEDCBA0987654321,
            },
            U256 {
                lo: u128::MAX,
                hi: u128::MAX,
            }, // U256::MAX
            U256 { lo: 0, hi: 1 }, // smallest value needing the high limb
            U256 {
                lo: u128::MAX,
                hi: 0,
            },
        ]
    }

    /// `mod_u64_ct` must agree with the variable-time `mod_u64` on every
    /// value in every magnitude class, over a spread of divisors including
    /// real anchor-prime-shaped values and the smallest possible divisor.
    #[test]
    fn test_u256_mod_u64_ct_matches_vartime_across_magnitude_classes() {
        let divisors: &[u64] = &[1, 2, 41, 998244353, 4611686018427387847, u64::MAX];
        for &m in divisors {
            for &a in &ct_division_magnitude_classes() {
                assert_eq!(
                    a.mod_u64_ct(m),
                    a.mod_u64(m),
                    "mod_u64_ct disagreed with mod_u64 for a={a:?}, m={m}"
                );
            }
        }
    }

    /// `div_mod_u64_ct` must agree with the variable-time `div_mod_u64` --
    /// both quotient and remainder -- on every value in every magnitude
    /// class. This is the direct differential test for the F-2 fix: same
    /// division, constant-time implementation.
    #[test]
    fn test_u256_div_mod_u64_ct_matches_vartime_across_magnitude_classes() {
        let divisors: &[u64] = &[1, 2, 41, 998244353, 4611686018427387847, u64::MAX];
        for &d in divisors {
            for &a in &ct_division_magnitude_classes() {
                let (q_ct, r_ct) = a.div_mod_u64_ct(d);
                let (q_vt, r_vt) = a.div_mod_u64(d);
                assert_eq!(r_ct, r_vt, "remainder disagreed for a={a:?}, d={d}");
                assert_eq!(
                    (q_ct.lo, q_ct.hi),
                    (q_vt.lo, q_vt.hi),
                    "quotient disagreed for a={a:?}, d={d}"
                );
                // Exactness check independent of the vartime implementation:
                // q*d + r must reconstruct a exactly, with r < d.
                assert!(r_ct < d, "remainder {r_ct} not reduced mod {d}");
                let reconstructed = q_ct.mul_u64(d).add(U256::from_u64(r_ct));
                assert_eq!(
                    (reconstructed.lo, reconstructed.hi),
                    (a.lo, a.hi),
                    "q*d + r != a for a={a:?}, d={d}"
                );
            }
        }
    }

    /// Randomized differential coverage on top of the fixed magnitude
    /// classes above, using this crate's own deterministic test RNG so the
    /// run is reproducible.
    #[test]
    fn test_u256_div_mod_u64_ct_matches_vartime_random() {
        let mut state: u64 = 0x9E3779B97F4A7C15;
        let mut next_u128 = || {
            // xorshift64*, run twice to fill a u128 -- deterministic, no
            // external RNG dependency, matching the house style of other
            // deterministic tests in this file.
            let mut splitmix = || {
                state = state.wrapping_add(0x9E3779B97F4A7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
                z ^ (z >> 31)
            };
            ((splitmix() as u128) << 64) | (splitmix() as u128)
        };

        for _ in 0..2000 {
            let a = U256 {
                lo: next_u128(),
                hi: next_u128(),
            };
            let d = (next_u128() as u64) | 1; // never zero
            let (q_ct, r_ct) = a.div_mod_u64_ct(d);
            let (q_vt, r_vt) = a.div_mod_u64(d);
            assert_eq!(r_ct, r_vt, "remainder disagreed for a={a:?}, d={d}");
            assert_eq!(
                (q_ct.lo, q_ct.hi),
                (q_vt.lo, q_vt.hi),
                "quotient disagreed for a={a:?}, d={d}"
            );
        }
    }

    /// Operation-count regression guardrail (the source-level proxy for
    /// "constant-time" that is actually checkable on this shared,
    /// virtualized host -- see the module doc on `ct_division_probe` and the
    /// caveats in `docs/CT_VERIFICATION_PLAN.md` §2 about hardware timing not
    /// being trustworthy here). `mod_u64_ct` must execute exactly 256 loop
    /// iterations -- one per bit of the dividend -- for every magnitude
    /// class, with no early exit and no extra work for any class.
    #[test]
    fn test_mod_u64_ct_iteration_count_is_input_independent() {
        let divisors: &[u64] = &[1, 41, 998244353, u64::MAX];
        for &m in divisors {
            for &a in &ct_division_magnitude_classes() {
                ct_division_probe::reset();
                let _ = core::hint::black_box(a.mod_u64_ct(m));
                assert_eq!(
                    ct_division_probe::get(),
                    256,
                    "mod_u64_ct executed a non-fixed iteration count for a={a:?}, m={m}"
                );
            }
        }
    }

    /// Same guardrail as above, for `div_mod_u64_ct` -- the F-2 fix.
    #[test]
    fn test_div_mod_u64_ct_iteration_count_is_input_independent() {
        let divisors: &[u64] = &[1, 41, 998244353, u64::MAX];
        for &d in divisors {
            for &a in &ct_division_magnitude_classes() {
                ct_division_probe::reset();
                let _ = core::hint::black_box(a.div_mod_u64_ct(d));
                assert_eq!(
                    ct_division_probe::get(),
                    256,
                    "div_mod_u64_ct executed a non-fixed iteration count for a={a:?}, d={d}"
                );
            }
        }
    }

    #[test]
    fn test_u256_div_mod_u256_self() {
        // Q / Q = 1 remainder 0
        let primes: &[u64] = &[998244353, 985661441, 754974721, 469762049, 167772161];
        let q = U256::product_u64s(primes);
        let (quotient, remainder) = q.div_mod_u256(q);
        assert_eq!(quotient.lo, 1);
        assert_eq!(quotient.hi, 0);
        assert!(remainder.is_zero());
    }

    #[test]
    fn test_k_elim_rescale_full_nearest_integer() {
        // Test that k_elim_rescale_full performs nearest-integer rounding
        let (main_primes, anchor_primes) = small_ntt_primes();
        let ctx = DualRNSContext::new(main_primes, anchor_primes, 4);
        let q_last = 41u64;

        // Case 1: value = 41 * 2 + 20 = 102. floor(102/41) = 2, round(102/41) = 2
        let v1 = 102u128;
        let poly1 = DualRNSPolynomial::from_coeffs(&[v1 as u64, 0, 0, 0], &ctx);
        let rescaled1 = poly1.k_elim_rescale_full(&ctx, q_last);
        let res1_main: Vec<u64> = rescaled1.main_limbs.iter().map(|l| l[0]).collect();
        // Since q_last is one of the primes, the reduced system has one less effective prime
        // but we verify mod the other primes.
        assert_eq!(ctx.main.to_int_level(&[res1_main[0]], 1), 2);

        // Case 2: value = 41 * 2 + 21 = 103. floor(103/41) = 2, round(103/41) = 3
        let v2 = 103u128;
        let poly2 = DualRNSPolynomial::from_coeffs(&[v2 as u64, 0, 0, 0], &ctx);
        let rescaled2 = poly2.k_elim_rescale_full(&ctx, q_last);
        let res2_main: Vec<u64> = rescaled2.main_limbs.iter().map(|l| l[0]).collect();
        assert_eq!(ctx.main.to_int_level(&[res2_main[0]], 1), 3);
    }

    #[test]
    fn test_crt_reconstruct_u256_roundtrip() {
        // Verify CRT reconstruction via U256 matches u128 path for small products
        let primes: &[u64] = &[998244353, 985661441, 754974721];
        let test_val: u64 = 123456789;
        let residues: Vec<u64> = primes.iter().map(|&p| test_val % p).collect();

        let result_u256 = crt_reconstruct_u256(&residues, primes);
        assert_eq!(result_u256.lo, test_val as u128);
        assert_eq!(result_u256.hi, 0);
    }

    /// The precomputed, multiply-only plan must agree exactly with the
    /// recompute-everything reference on every residue shape, over the
    /// canonical anchor prime sets actually used for K-Elimination (the
    /// first `min(len, 8)` primes, as `k_reconstruction_anchor_count` picks)
    /// and over small and unreduced-residue cases.
    #[test]
    fn test_crt_u256_plan_matches_reference_reconstruction() {
        let mut prime_sets: Vec<Vec<u64>> = vec![
            vec![998244353, 985661441, 754974721, 469762049, 167772161],
            vec![998244353, 985661441, 754974721],
        ];
        for n in [8192usize, 16384] {
            let anchors = DualRNSContext::canonical_anchor_primes_for_n(n);
            let k = anchors.len().min(8);
            prime_sets.push(anchors[..k].to_vec());
        }
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for primes in &prime_sets {
            let plan = CrtU256Plan::new(primes);
            let k = primes.len();
            let mut cases: Vec<Vec<u64>> = vec![
                vec![0; k],
                vec![u64::MAX; k],
                primes.iter().map(|&p| p - 1).collect(),
                primes.to_vec(), // unreduced: == p
                primes.iter().map(|&p| p + 1).collect(),
                (0..k).map(|i| if i == 0 { 1 } else { 0 }).collect(),
            ];
            for _ in 0..400 {
                cases.push(primes.iter().map(|&p| next() % p).collect());
            }
            for _ in 0..200 {
                cases.push((0..k).map(|_| next()).collect()); // arbitrary u64
            }
            for residues in &cases {
                assert_eq!(
                    plan.reconstruct(residues),
                    crt_reconstruct_u256(residues, primes),
                    "plan disagreed with reference for primes={primes:?} residues={residues:?}"
                );
            }
        }
    }

    /// Check the fixed-work remainder against the bit-serial reference.
    #[test]
    fn test_fixed_divisor_matches_bit_serial_remainder() {
        let mut state = 0x9E37_79B9_7F4A_7C15u128;
        let mut next = || -> u128 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.wrapping_mul(0xD134_2543_DE82_EF95_u128)
        };
        let mut divisors = vec![
            U256::one(),
            U256::from_u64(3),
            U256::from_u64(65_537),
            U256 {
                lo: u128::MAX,
                hi: 0,
            },
            U256 { lo: 1, hi: 1 },
            U256 {
                lo: 0,
                hi: 1u128 << 120,
            },
        ];
        for _ in 0..20 {
            let bits = 2 + (next() % 200) as u32;
            let raw = U256 {
                lo: next(),
                hi: next(),
            };
            let d = FixedDivisor::shr_public(raw, 256 - bits);
            if !d.is_zero() {
                divisors.push(d);
            }
        }
        for d in divisors {
            let fd = FixedDivisor::new(d);
            let mut xs = vec![
                U256::zero(),
                U256::one(),
                d,
                d.sub(U256::one()),
                U256 {
                    lo: u128::MAX,
                    hi: u128::MAX,
                },
            ];
            for _ in 0..200 {
                let shift = (next() % 256) as u32;
                xs.push(FixedDivisor::shr_public(
                    U256 {
                        lo: next(),
                        hi: next(),
                    },
                    shift,
                ));
            }
            for x in xs {
                assert_eq!(fd.rem(x), x.rem_u256(d), "x={x:?} d={d:?}");
            }
        }
    }

    // Independent, variable-time oracle used only for boundary tests. Each
    // remainder is bounded by the dividend prefix already consumed, so its
    // shift cannot overflow U256 even for a 256-bit divisor.
    fn reference_div_rem_u256(x: U256, d: U256) -> (U256, U256) {
        let mut q = U256::zero();
        let mut r = U256::zero();
        for bit in (0..256u32).rev() {
            q = q.shl1();
            r = r.shl1();
            r.lo |= x.get_bit(bit) as u128;
            if r.ge(d) {
                r = r.sub(d);
                q.lo |= 1;
            }
        }
        (q, r)
    }

    fn fixed_divisor_boundary_divisors() -> Vec<U256> {
        vec![
            U256::one(),
            U256::from_u64(2),
            U256::from_u64(3),
            U256 {
                lo: 0,
                hi: 1 << 125,
            }, // smallest 254-bit divisor
            U256 {
                lo: 1,
                hi: 1 << 125,
            },
            U256 {
                lo: u128::MAX,
                hi: (1 << 126) - 1,
            }, // largest 254-bit
            U256 {
                lo: 0,
                hi: 1 << 126,
            }, // smallest 255-bit divisor
            U256 {
                lo: 1,
                hi: 1 << 126,
            },
            U256 {
                lo: u128::MAX,
                hi: (1 << 127) - 1,
            }, // largest 255-bit
            U256 {
                lo: 0,
                hi: 1 << 127,
            }, // smallest 256-bit divisor
            U256 {
                lo: 1,
                hi: 1 << 127,
            },
            U256 {
                lo: u128::MAX,
                hi: u128::MAX,
            },
        ]
    }

    #[test]
    fn test_fixed_divisor_full_width_quotient_and_remainder() {
        let max = U256 {
            lo: u128::MAX,
            hi: u128::MAX,
        };
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for d in fixed_divisor_boundary_divisors() {
            let fd = FixedDivisor::new(d);
            let mut xs = vec![U256::zero(), U256::one(), d.sub(U256::one()), d, max];
            if d != max {
                xs.push(d.add(U256::one()));
            }
            for _ in 0..200 {
                xs.push(U256 {
                    lo: ((next() as u128) << 64) | next() as u128,
                    hi: ((next() as u128) << 64) | next() as u128,
                });
            }
            for x in xs {
                let expected = reference_div_rem_u256(x, d);
                assert_eq!(
                    fd.div_rem(x),
                    expected,
                    "quotient/remainder x={x:?} d={d:?}"
                );
                assert_eq!(fd.rem(x), expected.1, "remainder x={x:?} d={d:?}");
            }
        }
    }

    #[test]
    fn test_round_div_capped_full_width_boundaries() {
        let max = U256 {
            lo: u128::MAX,
            hi: u128::MAX,
        };
        for d in fixed_divisor_boundary_divisors() {
            let fd = FixedDivisor::new(d);
            let threshold = d.sub(d.shr1());
            let mut xs = vec![
                U256::zero(),
                U256::one(),
                threshold.sub(U256::one()),
                threshold,
                d.sub(U256::one()),
                d,
                U256::from_u64(u64::MAX),
                U256::from_u128(u64::MAX as u128 + 1),
                max,
            ];
            // Include rounding boundaries after nonzero quotients, but never
            // wrap the test dividend while constructing those boundaries.
            for q in [1u128, 2, 3] {
                let product = U512::from_u256(d).mul_u128(q);
                if product.d2 == 0 && product.d3 == 0 {
                    let base = product.to_u256_truncated();
                    for remainder in [threshold.sub(U256::one()), threshold] {
                        let (x, overflow) = base.overflowing_add(remainder);
                        if !overflow {
                            xs.push(x);
                        }
                    }
                }
            }
            for x in xs {
                let (q, _) = reference_div_rem_u256(x, d);
                for upper in [0u64, 1, 2, 3, 7, 131_076, u64::MAX] {
                    let capped = if q.ge(U256::from_u64(upper)) {
                        upper
                    } else {
                        q.lo as u64
                    };
                    let product = U512::from_u256(d).mul_u128(capped as u128);
                    assert_eq!((product.d2, product.d3), (0, 0));
                    let remainder = x.sub(product.to_u256_truncated());
                    let expected = capped.saturating_add(u64::from(remainder.ge(threshold)));
                    assert_eq!(
                        fd.round_div_capped(x, upper),
                        expected,
                        "capped quotient x={x:?} d={d:?} upper={upper}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_round_div_capped_matches_binary_search_reference() {
        fn reference(x: U256, delta: U256, upper: u64) -> u64 {
            let (mut lo, mut hi) = (0u64, upper);
            while lo < hi {
                let mid = lo + ((hi - lo + 1) >> 1);
                if delta.mul_u64(mid).le(x) {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            let rem = x.sub(delta.mul_u64(lo));
            if rem.ge(delta.sub(delta.shr1())) {
                lo.saturating_add(1)
            } else {
                lo
            }
        }
        let mut state = 0xA5A5_1234_DEAD_BEEFu128;
        let mut next = || -> u128 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.wrapping_mul(0xD134_2543_DE82_EF95_u128)
        };
        for _ in 0..30 {
            let bits = 20 + (next() % 150) as u32;
            let d = FixedDivisor::shr_public(
                U256 {
                    lo: next(),
                    hi: next(),
                },
                256 - bits,
            );
            if d.is_zero() {
                continue;
            }
            let fd = FixedDivisor::new(d);
            for upper in [1u64, 5, 131_076, 1 << 40] {
                for _ in 0..60 {
                    let q = (next() as u64) % (upper.saturating_add(3));
                    let jitter = FixedDivisor::shr_public(
                        U256 {
                            lo: next(),
                            hi: next(),
                        },
                        256 - (bits - 1).max(1),
                    );
                    let x = d.mul_u64(q).add(jitter);
                    assert_eq!(
                        fd.round_div_capped(x, upper),
                        reference(x, d, upper),
                        "d={d:?} upper={upper} x={x:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_prime_reducer_matches_plain_reduction() {
        let mut primes: Vec<u64> = vec![
            3,
            5,
            7,
            65537,
            998244353,
            (1u64 << 62) - 57,
            (1u64 << 63) - 25,
        ];
        for n in [8192usize, 16384] {
            primes.extend(DualRNSContext::canonical_anchor_primes_for_n(n));
        }
        let mut state = 0xA076_1D64_78BD_642Fu64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for &p in &primes {
            let red = PrimeReducer::new(p);
            let mut values = vec![
                U256::zero(),
                U256::from_u64(1),
                U256::from_u64(p),
                U256::from_u64(p - 1),
                U256::from_u128(u128::MAX),
                U256 {
                    hi: u128::MAX,
                    lo: u128::MAX,
                },
                U256 { hi: 1, lo: 0 },
                U256 {
                    hi: 0,
                    lo: 1u128 << 64,
                },
            ];
            for bit in 0..256usize {
                let mut v = U256::zero();
                if bit < 128 {
                    v.lo = 1u128 << bit;
                } else {
                    v.hi = 1u128 << (bit - 128);
                }
                values.push(v);
            }
            for _ in 0..300 {
                values.push(U256 {
                    hi: (next() as u128) << 64 | next() as u128,
                    lo: (next() as u128) << 64 | next() as u128,
                });
            }
            for v in &values {
                assert_eq!(red.reduce_u256(*v), v.mod_u64(p), "reduce p={p} v={v:?}");
            }
            for _ in 0..300 {
                let (a, b) = (next() % p, next() % p);
                assert_eq!(
                    red.mul_plain(a, b),
                    ((a as u128 * b as u128) % p as u128) as u64,
                    "mul p={p} a={a} b={b}"
                );
            }
            assert_eq!(red.mul_plain(p - 1, p - 1), 1 % p);
            assert_eq!(red.mul_plain(0, p - 1), 0);
        }
    }

    /// `RNSContext::to_u256_level` now goes through a per-level plan. It must
    /// equal the reference reconstruction at every level, on reduced and
    /// unreduced residues, and repeated calls (cached plan) must not drift.
    #[test]
    fn test_to_u256_level_plan_matches_reference_at_every_level() {
        let primes = vec![998244353u64, 985661441, 754974721, 469762049, 167772161];
        let ctx = RNSContext::new(primes.clone(), 16);
        let mut state = 0xD1B5_4A32_D192_ED03u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for level in 1..=primes.len() {
            for round in 0..300 {
                let residues: Vec<u64> = primes
                    .iter()
                    .map(|&p| match round % 3 {
                        0 => next() % p,
                        1 => next(),
                        _ => p - 1,
                    })
                    .collect();
                assert_eq!(
                    ctx.to_u256_level(&residues, level),
                    crt_reconstruct_u256(&residues[..level], &primes[..level]),
                    "level {level} round {round}"
                );
            }
        }
    }

    #[test]
    fn test_to_u256_level_caches_named_secure_profile_plans() {
        use crate::params::secure_configs::SecureConfig;
        for (name, secure) in [
            ("secure_128", SecureConfig::secure_128()),
            ("secure_192", SecureConfig::secure_192()),
            ("secure_256", SecureConfig::secure_256()),
        ] {
            let config = secure.into_config();
            let ctx = RNSContext::new(config.primes.clone(), config.n);
            for level in 1..=config.primes.len() {
                assert!(ctx.level_crt[level].get().is_none());
                let residues: Vec<_> = config.primes.iter().map(|&p| p - 1).collect();
                let expected = U256::checked_product_u64s(&config.primes[..level])
                    .unwrap()
                    .sub(U256::one());
                assert_eq!(
                    ctx.to_u256_level(&residues, level),
                    expected,
                    "{name} level={level}"
                );
                let plan = ctx.level_crt[level].get().unwrap().as_ref().unwrap();
                for residues in [vec![0; level], vec![u64::MAX; level], vec![42; level]] {
                    assert_eq!(
                        ctx.to_u256_level(&residues, level),
                        crt_reconstruct_u256(&residues, &config.primes[..level]),
                        "{name} level={level} residues={residues:?}"
                    );
                    assert!(std::ptr::eq(
                        plan,
                        ctx.level_crt[level].get().unwrap().as_ref().unwrap()
                    ));
                }
            }
        }
    }

    #[test]
    fn test_wide_rns_context_rejects_only_unsupported_u256_conversions() {
        let primes = DualRNSContext::canonical_anchor_primes_for_n(16384);
        assert_eq!(primes.len(), 10);
        assert!(U256::checked_product_u64s(&primes).is_none());
        assert!(U256::checked_product_u64s(&primes[..8]).is_some());
        // Context construction must remain available to arbitrary-width exact
        // evaluators. A small degree isolates the basis-width boundary here.
        let ctx = RNSContext::new(primes, 16);
        let residues = ctx.from_int(42);
        let calls_before = to_u256_level_calls::get();
        #[cfg(feature = "architecture-meter")]
        let metered_before = ctx
            .architecture_meter
            .crt_reconstructions
            .load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(ctx.to_u256_level(&residues, 8), U256::from_u64(42));
        assert_eq!(to_u256_level_calls::get(), calls_before + 1);
        #[cfg(feature = "architecture-meter")]
        assert_eq!(
            ctx.architecture_meter
                .crt_reconstructions
                .load(std::sync::atomic::Ordering::Relaxed),
            metered_before + 1
        );
        for level in [0, 10] {
            for _ in 0..2 {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    ctx.to_u256_level(&residues, level)
                }));
                assert!(result.is_err(), "level={level} must fail closed");
                assert!(ctx.level_crt[level].get().unwrap().is_none());
                assert_eq!(to_u256_level_calls::get(), calls_before + 1);
                #[cfg(feature = "architecture-meter")]
                assert_eq!(
                    ctx.architecture_meter
                        .crt_reconstructions
                        .load(std::sync::atomic::Ordering::Relaxed),
                    metered_before + 1
                );
            }
        }
        // Rejected conversions must not poison an admitted prefix plan.
        assert_eq!(ctx.to_u256_level(&residues, 8), U256::from_u64(42));
        assert_eq!(to_u256_level_calls::get(), calls_before + 2);
    }

    #[test]
    fn test_u256_crt_admission_rejects_empty_and_overflowing_products() {
        let wide = DualRNSContext::canonical_anchor_primes_for_n(16384);
        // Synthetic metadata also exercises a product above 512 bits which
        // wraps to zero in U512. Rejection must precede Montgomery setup.
        for primes in [vec![], wide, vec![1u64 << 63; 9]] {
            assert!(CrtU256Plan::try_new(&primes).is_none());
            let residues = vec![0; primes.len()];
            assert!(std::panic::catch_unwind(|| crt_reconstruct_u256(&residues, &primes)).is_err());
        }
    }

    /// Regression test for removing `crt_reconstruct_u256`'s secret-dependent
    /// `if ri == 0 { continue; }` branch (see the function's own doc comment):
    /// reconstruction must still be exact when one, several, or all residues
    /// are exactly zero -- the case that branch used to shortcut.
    #[test]
    fn test_crt_reconstruct_u256_handles_zero_residues() {
        let primes: &[u64] = &[998244353, 985661441, 754974721, 469762049, 167772161];

        // x = 0: every lane's residue is zero.
        let all_zero: Vec<u64> = vec![0; primes.len()];
        let result = crt_reconstruct_u256(&all_zero, primes);
        assert_eq!((result.lo, result.hi), (0, 0), "x=0 must reconstruct to 0");

        // x = primes[0] * primes[2]: residues[0] and residues[2] are zero,
        // the others are not -- the removed branch used to skip exactly
        // those two lanes' work while still executing the rest.
        let x: u128 = primes[0] as u128 * primes[2] as u128;
        let residues: Vec<u64> = primes.iter().map(|&p| (x % p as u128) as u64).collect();
        assert_eq!(residues[0], 0);
        assert_eq!(residues[2], 0);
        let result = crt_reconstruct_u256(&residues, primes);
        assert_eq!((result.lo, result.hi), (x, 0));
    }
}

#[cfg(test)]
mod checked_capacity_tests {
    use super::*;

    #[test]
    fn fixed_width_product_distinguishes_128_and_256_bit_limits() {
        let below = U256::checked_product_u64s(&[u64::MAX, u64::MAX]).unwrap();
        assert_eq!(below.hi, 0);
        assert_eq!(below.lo, (u64::MAX as u128).pow(2));
        // The known factorization of 2^128 - 1.
        let max128 = [u64::MAX, 274177, 67280421310721];
        assert_eq!(
            U256::checked_product_u64s(&max128),
            Some(U256::from_u128(u128::MAX))
        );
        let above = U256::checked_product_u64s(&[u64::MAX, 274177, 67280421310721, 2]).unwrap();
        assert_eq!(
            above,
            U256 {
                lo: u128::MAX - 1,
                hi: 1
            }
        );
        // (2^64 - 1)^4, independently expanded in powers of 2^64.
        let near256 = U256::checked_product_u64s(&[u64::MAX; 4]).unwrap();
        assert_eq!(
            near256,
            U256 {
                lo: 1 | (((u64::MAX - 3) as u128) << 64),
                hi: 5 | (((u64::MAX - 3) as u128) << 64),
            }
        );
        assert_eq!(near256.bitlen(), 256);
        assert!(U256::checked_product_u64s(&[u64::MAX; 5]).is_none());
        assert!(U256::checked_product_u64s(&[1u64 << 63; 5]).is_none());
    }

    #[test]
    fn wide_anchor_metadata_has_no_zero_sentinel() {
        let ctx = DualRNSContext::for_fhe(&[998244353, 985661441, 754974721, 469762049], 1024);
        assert!(ctx.anchor_product_bit_length > 128);
        assert!(ctx.anchor_product_checked.is_none());
        let exact = ctx
            .anchor_product
            .expect("named anchor basis fits 256 bits");
        assert_ne!(exact, U256::zero());
        assert_eq!(exact.bitlen(), ctx.anchor_product_bit_length);
        let limbs = [
            exact.lo as u64,
            (exact.lo >> 64) as u64,
            exact.hi as u64,
            (exact.hi >> 64) as u64,
        ];
        assert_eq!(
            &limbs[..ctx.anchor_product_limbs.len()],
            ctx.anchor_product_limbs
        );
        for prime in ctx.anchor.primes {
            assert_eq!(exact.mod_u64(prime), 0);
        }
    }
}
