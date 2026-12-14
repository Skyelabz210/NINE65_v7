//! Feature-gated adapter for exact transcendental backends.
//!
//! The public arithmetic APIs keep the same i128 fixed-point interface.
//! When `exact_transcendentals_backend` is enabled we bridge to the
//! Q30 exact-transcendentals engine and convert back to caller scale.

/// Q30 fixed-point scale used by `exact_transcendentals`.
pub const Q30_SCALE: i128 = 1_i128 << 30;

#[cfg(feature = "exact_transcendentals_backend")]
use exact_transcendentals::cordic::{CordicEngine, HyperbolicCordic};
#[cfg(feature = "exact_transcendentals_backend")]
use std::sync::OnceLock;

#[cfg(feature = "exact_transcendentals_backend")]
#[derive(Clone, Debug, Default)]
pub struct ExactTranscendentalBackend {
    circular: CordicEngine,
    hyperbolic: HyperbolicCordic,
}

/// Largest `|x|` (as `x * 2^30`) for which the Q30 hyperbolic engine's
/// `exp(x) = cosh(x) + sinh(x)` stays inside `i64`.
///
/// `exp(x) * 2^30 < 2^63` needs `x < 33 * ln 2 = 22.87...`; the same bound
/// keeps `cosh(|x|)` and `sinh(|x|)` representable for negative `x`. Beyond
/// it the engine's argument-halving recursion saturates and its final
/// `cosh + sinh` wraps (release) or traps (overflow checks): measured,
/// `exp(23 * 2^30)` returned a negative value in a release build and panicked
/// with "attempt to add with overflow" in a dev build. 22 is the largest
/// whole number below the bound.
#[cfg(feature = "exact_transcendentals_backend")]
const EXP_Q30_ABS_ARGUMENT_LIMIT: i64 = 22_i64 << 30;

#[cfg(feature = "exact_transcendentals_backend")]
impl ExactTranscendentalBackend {
    /// `exp(x / scale) * scale`, or `None` when `scale <= 0`, the argument
    /// does not fit the Q30 engine, or `|x / scale|` exceeds the engine's
    /// overflow-free range ([`EXP_Q30_ABS_ARGUMENT_LIMIT`]). `None` is a
    /// refusal, never a wrapped value (issue #85 item 4).
    pub fn exp_integer(&self, x: i128, scale: i128) -> Option<i128> {
        let x_q30 = to_q30(x, scale)?;
        if x_q30.unsigned_abs() > EXP_Q30_ABS_ARGUMENT_LIMIT.unsigned_abs() {
            return None;
        }
        from_q30(self.hyperbolic.exp(x_q30), scale)
    }

    pub fn sin_integer(&self, x: i128, scale: i128) -> Option<i128> {
        // sin(0) = 0 exactly — bypass CORDIC to avoid gain-correction rounding
        if x == 0 {
            return Some(0);
        }
        let x_q30 = to_q30(x, scale)?;
        from_q30(self.circular.sin(x_q30), scale)
    }

    pub fn cos_integer(&self, x: i128, scale: i128) -> Option<i128> {
        // cos(0) = 1 exactly — bypass CORDIC to avoid gain-correction rounding
        // that can produce scale +/- 1 due to integer division truncation in from_q30
        if x == 0 {
            return Some(scale);
        }
        let x_q30 = to_q30(x, scale)?;
        from_q30(self.circular.cos(x_q30), scale)
    }

    pub fn ln_integer(&self, x: i128, scale: i128) -> Option<i128> {
        if x <= 0 {
            return Some(i128::MIN);
        }
        let x_q30 = to_q30(x, scale)?;
        if x_q30 <= 0 {
            return Some(i128::MIN);
        }
        // The engine forms `x + 2^30` in `i64`; refuse the top sliver of the
        // range where that sum does not exist instead of letting it wrap.
        x_q30.checked_add(1_i64 << 30)?;
        let ln_q30 = self.hyperbolic.ln(x_q30);
        if ln_q30 == i64::MIN {
            return Some(i128::MIN);
        }
        from_q30(ln_q30, scale)
    }
}

#[cfg(feature = "exact_transcendentals_backend")]
fn to_q30(value: i128, scale: i128) -> Option<i64> {
    if scale <= 0 {
        return None;
    }
    let scaled = value.checked_mul(Q30_SCALE)?.checked_div(scale)?;
    i64::try_from(scaled).ok()
}

#[cfg(feature = "exact_transcendentals_backend")]
fn from_q30(value: i64, scale: i128) -> Option<i128> {
    if scale <= 0 {
        return None;
    }
    i128::from(value).checked_mul(scale)?.checked_div(Q30_SCALE)
}

#[cfg(feature = "exact_transcendentals_backend")]
fn exact_backend() -> &'static ExactTranscendentalBackend {
    static BACKEND: OnceLock<ExactTranscendentalBackend> = OnceLock::new();
    BACKEND.get_or_init(ExactTranscendentalBackend::default)
}

pub fn try_exp_integer_exact(x: i128, scale: i128) -> Option<i128> {
    #[cfg(feature = "exact_transcendentals_backend")]
    {
        exact_backend().exp_integer(x, scale)
    }
    #[cfg(not(feature = "exact_transcendentals_backend"))]
    {
        let _ = (x, scale);
        None
    }
}

pub fn try_sin_integer_exact(x: i128, scale: i128) -> Option<i128> {
    #[cfg(feature = "exact_transcendentals_backend")]
    {
        exact_backend().sin_integer(x, scale)
    }
    #[cfg(not(feature = "exact_transcendentals_backend"))]
    {
        let _ = (x, scale);
        None
    }
}

pub fn try_cos_integer_exact(x: i128, scale: i128) -> Option<i128> {
    #[cfg(feature = "exact_transcendentals_backend")]
    {
        exact_backend().cos_integer(x, scale)
    }
    #[cfg(not(feature = "exact_transcendentals_backend"))]
    {
        let _ = (x, scale);
        None
    }
}

pub fn try_ln_integer_exact(x: i128, scale: i128) -> Option<i128> {
    #[cfg(feature = "exact_transcendentals_backend")]
    {
        exact_backend().ln_integer(x, scale)
    }
    #[cfg(not(feature = "exact_transcendentals_backend"))]
    {
        let _ = (x, scale);
        None
    }
}

#[cfg(all(test, feature = "exact_transcendentals_backend"))]
mod tests {
    use super::*;

    #[test]
    fn test_exact_exp_at_zero() {
        let result = try_exp_integer_exact(0, 1_000_000_000).expect("conversion should succeed");
        assert!((result - 1_000_000_000).abs() < 2_000_000);
    }

    /// Issue #85 item 4: arguments past the Q30 engine's range used to come
    /// back as wrapped garbage in release and to panic ("attempt to add with
    /// overflow") under overflow checks.
    #[test]
    fn try_exp_refuses_arguments_outside_the_engine_range() {
        let scale = 1_000_000_000_i128;
        for k in [23_i128, 24, 30, 45, 100, 1_000, 8_000_000_000] {
            assert_eq!(try_exp_integer_exact(k * scale, scale), None, "x = {k}");
            assert_eq!(try_exp_integer_exact(-k * scale, scale), None, "x = -{k}");
        }
        assert_eq!(try_exp_integer_exact(i128::MAX, scale), None);
        assert_eq!(try_exp_integer_exact(i128::MIN, scale), None);
        // The boundary itself is still served, and is positive.
        let at_limit = try_exp_integer_exact(22 * scale, scale).expect("x = 22");
        assert!(at_limit > 3_000_000_000 * scale, "exp(22) = {at_limit}");
        assert!(try_exp_integer_exact(-22 * scale, scale).is_some());
    }

    /// Invalid scales are refusals for every entry point and every nonzero
    /// argument. (`x == 0` keeps its exact, scale-independent shortcut:
    /// `sin` returns `0` and `cos` returns `scale` without consulting the
    /// engine; neither can panic.)
    #[test]
    fn try_transcendentals_refuse_non_positive_scale() {
        for scale in [0_i128, -1, i128::MIN] {
            for x in [-5_i128, 1, 7, i128::MAX] {
                assert_eq!(try_exp_integer_exact(x, scale), None);
                assert_eq!(try_sin_integer_exact(x, scale), None);
                assert_eq!(try_cos_integer_exact(x, scale), None);
            }
            assert_eq!(try_ln_integer_exact(7, scale), None);
        }
    }

    /// Issue #85 item 4: `ln` formed `x + 2^30` in `i64`, which wrapped (or
    /// trapped) for the top `2^30` arguments of the Q30 range.
    #[test]
    fn try_ln_refuses_the_unrepresentable_top_of_the_range() {
        let scale = 1_i128 << 30; // x_q30 == x
        let top = i128::from(i64::MAX);
        assert_eq!(try_ln_integer_exact(top, scale), None);
        assert_eq!(try_ln_integer_exact(top - (1 << 30) + 1, scale), None);
        assert!(try_ln_integer_exact(top - (1 << 30), scale).is_some());
        // Extreme circular arguments are total: range reduction is modular.
        assert!(try_sin_integer_exact(top, scale).is_some());
        assert!(try_cos_integer_exact(i128::from(i64::MIN), scale).is_some());
    }

    #[test]
    fn test_exact_ln_at_one() {
        let result =
            try_ln_integer_exact(1_000_000_000, 1_000_000_000).expect("conversion should succeed");
        assert!(result.abs() < 2_000_000);
    }
}
