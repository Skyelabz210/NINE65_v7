//! Fixed-primary S7 phase frame: immutable S6 plus its adjacent StarLift view.
//!
//! S7 is a *frame*, not a replacement seven-prime basis. The ordered S6
//! primary remains {2,3,5,7,11,13}; the seventh coordinate is the dependent
//! adjacent observation modulo M+1=30031. Arbitrary dependent sister trays
//! may be attached without changing S6.
//!
//! The frame stores residue observations only. It never stores X, K, an epoch
//! counter, or a rollover counter. K is derived per query from the current
//! primary address and the same-source sister observations. The primary
//! address modulo M is supplied by the primary CRT tray at its declared
//! observation boundary; this module does not reconstruct it from S6 lanes.
//!
//! All operations here use exact integer arithmetic. There is no float,
//! Garner, mixed-radix conversion, DynCRT, or mid-stream scalar X emission.

#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
#[cfg(feature = "std")]
use std::{vec, vec::Vec};

pub const S6_MODULI: [u64; 6] = [2, 3, 5, 7, 11, 13];
pub const S6_PRODUCT: u64 = 30_030;
pub const STARLIFT_MODULUS: u64 = 30_031;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceEvent {
    source: [u8; 32],
    event: [u8; 32],
}

impl SourceEvent {
    pub const fn new(source: [u8; 32], event: [u8; 32]) -> Self {
        Self { source, event }
    }

    pub const fn source(&self) -> [u8; 32] {
        self.source
    }

    pub const fn event(&self) -> [u8; 32] {
        self.event
    }

    pub const fn with_event(self, event: [u8; 32]) -> Self {
        Self { source: self.source, event }
    }
}

/// Fixed role of each immutable S6 lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum S6Role {
    ParkingOverflow, // 2
    Fabric,           // 3
    Surface,          // 5
    Bridge,           // 7
    CrankRankShadow,  // 11
    Boundary,         // 13
}

pub const S6_ROLES: [S6Role; 6] = [
    S6Role::ParkingOverflow,
    S6Role::Fabric,
    S6Role::Surface,
    S6Role::Bridge,
    S6Role::CrankRankShadow,
    S6Role::Boundary,
];

/// Semantic label for a dependent sister. Labels never change its modulus or
/// grant it an independent CRT dimension; overlap is handled by gcd/LCM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SisterRole {
    Generic,
    ParkingOverflow,
    CrankRankShadow,
    OverflowRecumbent,
    HotPass,
    PrimeAdic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SisterSpec {
    pub modulus: u64,
    pub role: SisterRole,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundResidue {
    modulus: u64,
    residue: u64,
    binding: SourceEvent,
}

impl BoundResidue {
    pub const fn new(modulus: u64, residue: u64, binding: SourceEvent) -> Self {
        Self { modulus, residue, binding }
    }

    pub const fn modulus(&self) -> u64 { self.modulus }
    pub const fn residue(&self) -> u64 { self.residue }
    pub const fn binding(&self) -> SourceEvent { self.binding }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SisterPair {
    role: SisterRole,
    value: BoundResidue,   // X mod a
    quotient: BoundResidue, // (X - (X mod A_ADJ))/A_ADJ mod a
}

impl SisterPair {
    pub const fn new(role: SisterRole, value: BoundResidue, quotient: BoundResidue) -> Self {
        Self { role, value, quotient }
    }

    pub const fn role(&self) -> SisterRole { self.role }
    pub const fn value(&self) -> BoundResidue { self.value }
    pub const fn quotient(&self) -> BoundResidue { self.quotient }
}

/// Complete observation bundle for one event. The primary is always exactly
/// S6; `main_address` is the primary CRT tray's already-produced residue mod
/// 30030, not a value reconstructed here. `star` is the seventh S7 coordinate
/// mod 30031. Every sister carries both its value `X mod a` and its separate
/// adjacent quotient `Q mod a`, where `X = 30031*Q + star`. The latter extends
/// the shared kappa class to the sister's own precision for T03f; it is not K.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct S7Readings {
    primary: [BoundResidue; 6],
    main_address: BoundResidue,
    star: BoundResidue,
    sisters: Vec<SisterPair>,
}

impl S7Readings {
    /// Explicit source-I/O boundary. The scalar source is used only to emit
    /// residue observations; it is not retained in the returned state. The
    /// adjacent quotient `Q=(X-star)/30031` is reduced separately into each
    /// sister modulus. K and Q are distinct; neither is stored as a scalar.
    pub fn ingress(
        source: [u8; 32],
        event: [u8; 32],
        x: i128,
        sister_specs: &[SisterSpec],
    ) -> Result<Self, S7Error> {
        if let Some((index, _)) = sister_specs.iter().enumerate().find(|(_, spec)| spec.modulus < 2) {
            return Err(S7Error::one(
                Gate::Configuration,
                Some(index),
                ViolationKind::InvalidModulus,
            ));
        }
        let binding = SourceEvent::new(source, event);
        let main_address = x.rem_euclid(S6_PRODUCT as i128) as u64;
        let star_residue = x.rem_euclid(STARLIFT_MODULUS as i128) as u64;
        let star_quotient = x.div_euclid(STARLIFT_MODULUS as i128);
        let primary = core::array::from_fn(|i| {
            BoundResidue::new(
                S6_MODULI[i],
                x.rem_euclid(S6_MODULI[i] as i128) as u64,
                binding,
            )
        });
        let main_address = BoundResidue::new(S6_PRODUCT, main_address, binding);
        let star = BoundResidue::new(STARLIFT_MODULUS, star_residue, binding);
        let sisters = sister_specs
            .iter()
            .map(|spec| {
                let a = spec.modulus as i128;
                let value = BoundResidue::new(
                    spec.modulus,
                    x.rem_euclid(a) as u64,
                    binding,
                );
                let quotient = BoundResidue::new(
                    spec.modulus,
                    star_quotient.rem_euclid(a) as u64,
                    binding,
                );
                SisterPair::new(spec.role, value, quotient)
            })
            .collect();
        Ok(Self { primary, main_address, star, sisters })
    }

    /// Build from authentic already-produced readings. No source scalar is
    /// accepted or reconstructed by this constructor.
    pub fn from_observations(
        primary: [BoundResidue; 6],
        main_address: BoundResidue,
        star: BoundResidue,
        sisters: Vec<SisterPair>,
    ) -> Self {
        Self { primary, main_address, star, sisters }
    }

    pub fn primary(&self) -> &[BoundResidue; 6] { &self.primary }
    pub fn main_address(&self) -> BoundResidue { self.main_address }
    pub fn star(&self) -> BoundResidue { self.star }
    pub fn sisters(&self) -> &[SisterPair] { &self.sisters }

    pub fn binding(&self) -> SourceEvent { self.main_address.binding }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    Configuration,
    O8SameSourceEvent,
    T05OverlapLock,
    T03fDefect,
    T08SynchronousMap,
    T08bSingleTrayStep,
    HShadow,
    A2SyntheticEmission,
    Readability,
    Arithmetic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ViolationKind {
    WrongMainModulus,
    WrongStarModulus,
    InvalidModulus,
    NonCanonicalResidue,
    SourceMismatch,
    EventMismatch,
    PrimaryAddressMismatch,
    PrimaryOverlapMismatch,
    SisterOverlapMismatch,
    QuotientOverlapMismatch,
    T03fNonzeroDefect,
    SisterShapeChanged,
    ViewCountMismatch,
    OperationShapeMismatch,
    NonUnitAffineMap,
    SharedQuotientMapMismatch,
    EventDidNotAdvance,
    SourceChanged,
    NoSolution,
    TargetUnreadable,
    CapacityOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GateViolation {
    pub gate: Gate,
    pub view: Option<usize>,
    pub kind: ViolationKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct S7Error {
    pub violations: Vec<GateViolation>,
}

impl S7Error {
    fn one(gate: Gate, view: Option<usize>, kind: ViolationKind) -> Self {
        Self { violations: vec![GateViolation { gate, view, kind }] }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct S7Frame {
    readings: S7Readings,
    operation: Option<[u8; 32]>,
}

impl S7Frame {
    /// Fail-closed admission. All applicable gate failures are collected; no
    /// T09/T03f-style check can mask an earlier O8/T05 failure.
    pub fn admit(readings: S7Readings) -> Result<Self, S7Error> {
        let violations = audit_readings(&readings);
        if violations.is_empty() {
            Ok(Self { readings, operation: None })
        } else {
            Err(S7Error { violations })
        }
    }

    /// Convenience for tests and explicit ingress adapters. Production
    /// producers should normally supply `S7Readings::from_observations`.
    pub fn ingress(
        source: [u8; 32],
        event: [u8; 32],
        x: i128,
        sister_specs: &[SisterSpec],
    ) -> Result<Self, S7Error> {
        let readings = S7Readings::ingress(source, event, x, sister_specs)?;
        Self::admit(readings)
    }

    pub const fn readings(&self) -> &S7Readings { &self.readings }
    pub const fn operation(&self) -> Option<[u8; 32]> { self.operation }
    pub fn sister_count(&self) -> usize { self.readings.sisters.len() }

    /// StarLift's on-demand K query: K = (r-s) mod (M+1). No K field is
    /// stored. The adjacent inverse is -1 by inspection. This is not the
    /// sister's adjacent quotient Q=(X-s)/(M+1), which is a separate rail.
    pub fn starlift_winding(&self) -> u64 {
        sub_mod(
            self.readings.main_address.residue,
            self.readings.star.residue,
            STARLIFT_MODULUS,
        )
    }

    /// The S7 defect coordinate kappa=(r-s) mod M, equal to Q mod M for
    /// Q=(X-s)/(M+1). It is a residue query, not a stored epoch or scalar.
    pub fn kappa_mod_s6(&self) -> u64 {
        sub_mod(
            self.readings.main_address.residue,
            self.readings.star.residue % S6_PRODUCT,
            S6_PRODUCT,
        )
    }

    /// Exact reduced-period resolution R=lcm_i(A_i/gcd(M,A_i)). The result
    /// is a wide integer capacity descriptor, not an emitted source value.
    pub fn winding_resolution(&self) -> Result<u128, S7Error> {
        let mut resolution = reduced_period(STARLIFT_MODULUS);
        for sister in &self.readings.sisters {
            resolution = checked_lcm(resolution, reduced_period(sister.value.modulus))
                .ok_or_else(|| S7Error::one(
                    Gate::Arithmetic,
                    None,
                    ViolationKind::CapacityOverflow,
                ))?;
        }
        Ok(resolution)
    }

    /// Derive K modulo the exact reduced target period h_b and apply the fifth
    /// operator without materializing X or a full K. Sister contributions are
    /// intersected modulo gcd(h_i,h_b); their combined modulus is the LCM.
    pub fn transduce(&self, target: u64) -> Result<u64, S7Error> {
        if target == 0 {
            return Err(S7Error::one(
                Gate::Configuration,
                None,
                ViolationKind::InvalidModulus,
            ));
        }
        if target == 1 {
            return Ok(0);
        }
        let h_target = exact_quotient_u64(target, gcd_u64(S6_PRODUCT, target));
        let mut known_modulus = 1u64;
        let mut known_residue = 0u64;
        let mut observations = Vec::with_capacity(self.readings.sisters.len() + 1);
        observations.push((STARLIFT_MODULUS, self.readings.star.residue));
        observations.extend(
            self.readings
                .sisters
                .iter()
                .map(|s| (s.value.modulus, s.value.residue)),
        );

        for (anchor, sister_residue) in observations {
            let h_anchor = exact_quotient_u64(anchor, gcd_u64(S6_PRODUCT, anchor));
            let shared = gcd_u64(h_anchor, h_target);
            if shared == 1 {
                continue;
            }
            let k_anchor = solve_winding_residue(
                self.readings.main_address.residue,
                sister_residue,
                anchor,
            )?;
            let k_shared = k_anchor % shared;
            let merged = merge_congruences(
                known_residue,
                known_modulus,
                k_shared,
                shared,
            )?;
            known_residue = merged.0;
            known_modulus = merged.1;
        }

        if known_modulus != h_target {
            return Err(S7Error::one(
                Gate::Readability,
                None,
                ViolationKind::TargetUnreadable,
            ));
        }
        let r_b = self.readings.main_address.residue % target;
        let m_b = S6_PRODUCT % target;
        let lift = ((m_b as u128 * (known_residue % target) as u128) % target as u128) as u64;
        Ok(add_mod(r_b, lift, target))
    }

    /// Read the adjacent quotient Q modulo a declared target from kappa mod M
    /// and the recumbent sister rails. Sisters combine by compatible CRT and
    /// LCM; no X or scalar Q is reconstructed. A caller can feed this residue
    /// into a later hot-pass operator under that operator's own contract.
    pub fn transduce_recumbent(&self, target: u64) -> Result<u64, S7Error> {
        if target == 0 {
            return Err(S7Error::one(
                Gate::Configuration,
                None,
                ViolationKind::InvalidModulus,
            ));
        }
        if target == 1 {
            return Ok(0);
        }
        let mut combined_residue = self.kappa_mod_s6();
        let mut combined_modulus = S6_PRODUCT;
        for sister in &self.readings.sisters {
            let merged = merge_congruences(
                combined_residue,
                combined_modulus,
                sister.quotient.residue,
                sister.quotient.modulus,
            )?;
            combined_residue = merged.0;
            combined_modulus = merged.1;
        }
        if combined_modulus % target != 0 {
            return Err(S7Error::one(
                Gate::Readability,
                None,
                ViolationKind::TargetUnreadable,
            ));
        }
        Ok(combined_residue % target)
    }

    /// Commit one complete heterogeneous producer snapshot atomically.
    ///
    /// The caller supplies *all* next readings in one value; there is no API
    /// for stepping one S6 lane, StarLift, or sister independently. This method
    /// enforces fixed frame shape, stable source identity, a fresh event tag,
    /// O8, T05 and T03f on the complete successor snapshot. The operation
    /// implementation remains responsible for proving its own semantic map,
    /// shared-quotient descent law, H_shadow=0 (or a typed loss receipt), and
    /// A2 emission policy. This method is the atomic admission boundary, not a
    /// substitute for those operation-specific proofs.
    pub fn commit_heterogeneous_batch(
        &self,
        next_readings: S7Readings,
        operation_id: [u8; 32],
    ) -> Result<Self, S7Error> {
        let old = self.readings.binding();
        let new = next_readings.binding();
        let mut violations = Vec::new();
        if old.source != new.source {
            violations.push(GateViolation {
                gate: Gate::O8SameSourceEvent, view: None, kind: ViolationKind::SourceChanged,
            });
        }
        if old.event == new.event {
            violations.push(GateViolation {
                gate: Gate::O8SameSourceEvent, view: None, kind: ViolationKind::EventDidNotAdvance,
            });
        }
        if self.readings.sisters.len() != next_readings.sisters.len() {
            violations.push(GateViolation {
                gate: Gate::T08bSingleTrayStep, view: None, kind: ViolationKind::ViewCountMismatch,
            });
        }
        if self.readings.main_address.modulus != next_readings.main_address.modulus
            || self.readings.star.modulus != next_readings.star.modulus
            || self.readings.primary.iter().zip(next_readings.primary.iter())
                .any(|(a, b)| a.modulus != b.modulus)
            || self.readings.sisters.iter().zip(next_readings.sisters.iter())
                .any(|(a, b)| a.value.modulus != b.value.modulus
                    || a.quotient.modulus != b.quotient.modulus
                    || a.role != b.role)
        {
            violations.push(GateViolation {
                gate: Gate::T08bSingleTrayStep, view: None, kind: ViolationKind::SisterShapeChanged,
            });
        }
        violations.extend(audit_readings(&next_readings));
        if !violations.is_empty() {
            return Err(S7Error { violations });
        }
        Ok(Self { readings: next_readings, operation: Some(operation_id) })
    }

    /// Atomic reversible affine transition. Every S6 lane, the M=30030
    /// address, StarLift, and both rails of every sister update from the same
    /// prior snapshot. The affine slope must be a unit on every view, so the
    /// full product map is bijective (H_shadow=0). No intermediate X or K is
    /// formed; quotient rails receive only the StarLift carry correction.
    pub fn advance_affine(
        &self,
        multiplier: u64,
        offset: u64,
        next_event: [u8; 32],
        operation_id: [u8; 32],
    ) -> Result<Self, S7Error> {
        let mut violations = Vec::new();
        let old_binding = self.readings.binding();
        if old_binding.event == next_event {
            violations.push(GateViolation {
                gate: Gate::O8SameSourceEvent,
                view: None,
                kind: ViolationKind::EventDidNotAdvance,
            });
        }
        for (index, view) in all_value_and_quotient_views(&self.readings).iter().enumerate() {
            if gcd_u64(multiplier, view.modulus) != 1 {
                violations.push(GateViolation {
                    gate: Gate::HShadow,
                    view: Some(index),
                    kind: ViolationKind::NonUnitAffineMap,
                });
            }
        }
        if !violations.is_empty() {
            return Err(S7Error { violations });
        }

        let a = STARLIFT_MODULUS as u128;
        let old_star = self.readings.star.residue as u128;
        let raw_star = multiplier as u128 * old_star + offset as u128;
        let new_star = (raw_star % a) as u64;
        let star_carry = exact_quotient_u128(raw_star - new_star as u128, a);
        let binding = old_binding.with_event(next_event);

        let map_reading = |reading: BoundResidue| -> BoundResidue {
            BoundResidue::new(
                reading.modulus,
                affine_residue(reading.residue, multiplier, offset, reading.modulus),
                binding,
            )
        };
        let primary = core::array::from_fn(|i| map_reading(self.readings.primary[i]));
        let main_address = map_reading(self.readings.main_address);
        let star = BoundResidue::new(STARLIFT_MODULUS, new_star, binding);
        let sisters = self
            .readings
            .sisters
            .iter()
            .map(|sister| {
                let value = map_reading(sister.value);
                let quotient = BoundResidue::new(
                    sister.quotient.modulus,
                    add_mod(
                        affine_residue(
                            sister.quotient.residue,
                            multiplier,
                            0,
                            sister.quotient.modulus,
                        ),
                        (star_carry % sister.quotient.modulus as u128) as u64,
                        sister.quotient.modulus,
                    ),
                    binding,
                );
                SisterPair::new(sister.role, value, quotient)
            })
            .collect();
        let readings = S7Readings { primary, main_address, star, sisters };
        self.commit_heterogeneous_batch(readings, operation_id)
    }
}

fn audit_readings(readings: &S7Readings) -> Vec<GateViolation> {
    let mut errors = Vec::new();
    let base = readings.main_address.binding;
    if readings.main_address.modulus != S6_PRODUCT {
        errors.push(GateViolation { gate: Gate::Configuration, view: None, kind: ViolationKind::WrongMainModulus });
    }
    if readings.star.modulus != STARLIFT_MODULUS {
        errors.push(GateViolation { gate: Gate::Configuration, view: None, kind: ViolationKind::WrongStarModulus });
    }

    let mut all = Vec::new();
    all.extend(readings.primary.iter().copied());
    all.push(readings.main_address);
    all.push(readings.star);
    for sister in &readings.sisters {
        all.push(sister.value);
        all.push(sister.quotient);
    }

    for (index, reading) in all.iter().enumerate() {
        if reading.modulus < 2 {
            errors.push(GateViolation { gate: Gate::Configuration, view: Some(index), kind: ViolationKind::InvalidModulus });
            continue;
        }
        if reading.residue >= reading.modulus {
            errors.push(GateViolation { gate: Gate::Configuration, view: Some(index), kind: ViolationKind::NonCanonicalResidue });
        }
        if reading.binding.source != base.source {
            errors.push(GateViolation { gate: Gate::O8SameSourceEvent, view: Some(index), kind: ViolationKind::SourceMismatch });
        }
        if reading.binding.event != base.event {
            errors.push(GateViolation { gate: Gate::O8SameSourceEvent, view: Some(index), kind: ViolationKind::EventMismatch });
        }
    }

    for i in 0..6 {
        if readings.primary[i].modulus != S6_MODULI[i] {
            errors.push(GateViolation { gate: Gate::Configuration, view: Some(i), kind: ViolationKind::InvalidModulus });
        }
        if readings.main_address.modulus >= 2 && readings.primary[i].residue < readings.primary[i].modulus {
            if readings.primary[i].residue != readings.main_address.residue % S6_MODULI[i] {
                errors.push(GateViolation { gate: Gate::T05OverlapLock, view: Some(i), kind: ViolationKind::PrimaryAddressMismatch });
            }
        }
    }

    if readings.main_address.modulus >= 2 && readings.main_address.residue < readings.main_address.modulus
        && readings.star.modulus >= 2 && readings.star.residue < readings.star.modulus {
        let kappa_m = sub_mod(
            readings.main_address.residue,
            readings.star.residue % S6_PRODUCT,
            S6_PRODUCT,
        );
        for (i, sister) in readings.sisters.iter().enumerate() {
            let a = sister.value.modulus;
            if a < 2 || sister.value.residue >= a || sister.quotient.modulus != a || sister.quotient.residue >= a {
                errors.push(GateViolation { gate: Gate::Configuration, view: Some(8 + 2 * i), kind: ViolationKind::InvalidModulus });
                continue;
            }
            let d = gcd_u64(S6_PRODUCT, a);
            if sister.value.residue % d != readings.main_address.residue % d {
                errors.push(GateViolation { gate: Gate::T05OverlapLock, view: Some(i), kind: ViolationKind::PrimaryOverlapMismatch });
            }
            if sister.quotient.residue % d != kappa_m % d {
                errors.push(GateViolation { gate: Gate::T05OverlapLock, view: Some(i), kind: ViolationKind::QuotientOverlapMismatch });
            }
            let defect = sub_mod(
                sub_mod(sister.value.residue % a, readings.star.residue % a, a),
                mul_mod(STARLIFT_MODULUS % a, sister.quotient.residue, a),
                a,
            );
            if defect != 0 {
                errors.push(GateViolation { gate: Gate::T03fDefect, view: Some(i), kind: ViolationKind::T03fNonzeroDefect });
            }
        }
        // StarLift is itself a dependent same-source view. Every sister value
        // must agree with it on their shared quotient, just as sister pairs
        // must agree with one another.
        for (i, sister) in readings.sisters.iter().enumerate() {
            let d = gcd_u64(readings.star.modulus, sister.value.modulus);
            if d >= 2 && readings.star.residue % d != sister.value.residue % d {
                errors.push(GateViolation {
                    gate: Gate::T05OverlapLock, view: Some(i), kind: ViolationKind::SisterOverlapMismatch,
                });
            }
        }
        for i in 0..readings.sisters.len() {
            for j in (i + 1)..readings.sisters.len() {
                let left = readings.sisters[i];
                let right = readings.sisters[j];
                let d = gcd_u64(left.value.modulus, right.value.modulus);
                if d >= 2 && left.value.residue % d != right.value.residue % d {
                    errors.push(GateViolation { gate: Gate::T05OverlapLock, view: Some(j), kind: ViolationKind::SisterOverlapMismatch });
                }
                if d >= 2 && left.quotient.residue % d != right.quotient.residue % d {
                    errors.push(GateViolation { gate: Gate::T05OverlapLock, view: Some(j), kind: ViolationKind::QuotientOverlapMismatch });
                }
            }
        }
    }
    errors
}

fn all_value_and_quotient_views(readings: &S7Readings) -> Vec<BoundResidue> {
    let mut all = Vec::with_capacity(8 + 2 * readings.sisters.len());
    all.extend(readings.primary.iter().copied());
    all.push(readings.main_address);
    all.push(readings.star);
    for sister in &readings.sisters {
        all.push(sister.value);
        all.push(sister.quotient);
    }
    all
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WindingClass {
    pub residue: u64,
    pub modulus: u64,
}

/// Solve K modulo `anchor/gcd(M,anchor)` from the same-source observations
/// `r=X mod M` and `s=X mod anchor`. This is a GMI readout, not Q.
fn solve_winding_residue(main_residue: u64, sister_residue: u64, anchor: u64) -> Result<u64, S7Error> {
    let d = gcd_u64(S6_PRODUCT, anchor);
    let reduced_anchor = exact_quotient_u64(anchor, d);
    if reduced_anchor == 1 {
        return Ok(0);
    }
    let delta = sister_residue as i128 - main_residue as i128;
    if delta.rem_euclid(d as i128) != 0 {
        return Err(S7Error::one(Gate::T05OverlapLock, None, ViolationKind::NoSolution));
    }
    let reduced_main = exact_quotient_u64(S6_PRODUCT, d);
    let inverse = inverse_mod(reduced_main % reduced_anchor, reduced_anchor)
        .ok_or_else(|| S7Error::one(Gate::Arithmetic, None, ViolationKind::NoSolution))?;
    let quotient = exact_quotient_i128(delta, d as i128);
    Ok(signed_mul_mod(quotient, inverse, reduced_anchor))
}

fn merge_congruences(a: u64, m: u64, b: u64, n: u64) -> Result<(u64, u64), S7Error> {
    if m == 1 { return Ok((b % n, n)); }
    if n == 1 { return Ok((a % m, m)); }
    let d = gcd_u64(m, n);
    let delta = b as i128 - a as i128;
    if delta.rem_euclid(d as i128) != 0 {
        return Err(S7Error::one(Gate::T05OverlapLock, None, ViolationKind::NoSolution));
    }
    let m1 = exact_quotient_u64(m, d);
    let n1 = exact_quotient_u64(n, d);
    let step = if n1 == 1 {
        0
    } else {
        let inverse = inverse_mod(m1 % n1, n1)
            .ok_or_else(|| S7Error::one(Gate::Arithmetic, None, ViolationKind::NoSolution))?;
        signed_mul_mod(exact_quotient_i128(delta, d as i128), inverse, n1)
    };
    let lcm = exact_quotient_u128(m as u128, d as u128) * n as u128;
    if lcm > u64::MAX as u128 {
        return Err(S7Error::one(Gate::Arithmetic, None, ViolationKind::CapacityOverflow));
    }
    let residue = ((a as u128 + m as u128 * step as u128) % lcm) as u64;
    Ok((residue, lcm as u64))
}

fn reduced_period(anchor: u64) -> u128 {
    exact_quotient_u64(anchor, gcd_u64(S6_PRODUCT, anchor)) as u128
}

fn checked_lcm(a: u128, b: u128) -> Option<u128> {
    let d = gcd_u128(a, b);
    exact_quotient_u128(a, d).checked_mul(b)
}

fn exact_quotient_u64(numerator: u64, denominator: u64) -> u64 {
    assert!(denominator > 0 && numerator % denominator == 0);
    numerator.div_euclid(denominator)
}

fn exact_quotient_u128(numerator: u128, denominator: u128) -> u128 {
    assert!(denominator > 0 && numerator % denominator == 0);
    numerator.div_euclid(denominator)
}

fn exact_quotient_i128(numerator: i128, denominator: i128) -> i128 {
    assert!(denominator > 0 && numerator.rem_euclid(denominator) == 0);
    numerator.div_euclid(denominator)
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 { let r = a % b; a = b; b = r; }
    a
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 { let r = a % b; a = b; b = r; }
    a
}

fn sub_mod(a: u64, b: u64, modulus: u64) -> u64 {
    let a = a % modulus;
    let b = b % modulus;
    if a >= b { a - b } else { modulus - (b - a) }
}

fn add_mod(a: u64, b: u64, modulus: u64) -> u64 {
    ((a as u128 + b as u128) % modulus as u128) as u64
}

fn mul_mod(a: u64, b: u64, modulus: u64) -> u64 {
    ((a as u128 * b as u128) % modulus as u128) as u64
}

fn affine_residue(value: u64, multiplier: u64, offset: u64, modulus: u64) -> u64 {
    ((value as u128 * multiplier as u128 + offset as u128) % modulus as u128) as u64
}

fn signed_mul_mod(value: i128, multiplier: u64, modulus: u64) -> u64 {
    let m = modulus as u128;
    let left = value.rem_euclid(modulus as i128) as u128;
    ((left * multiplier as u128) % m) as u64
}

fn inverse_mod(value: u64, modulus: u64) -> Option<u64> {
    if modulus == 1 { return Some(0); }
    let (g, x, _) = extended_gcd(value as i128, modulus as i128);
    if g != 1 { None } else { Some(x.rem_euclid(modulus as i128) as u64) }
}

fn extended_gcd(a: i128, b: i128) -> (i128, i128, i128) {
    if b == 0 { return (a.abs(), a.signum(), 0); }
    let (g, x1, y1) = extended_gcd(b, a.rem_euclid(b));
    let q = a.div_euclid(b);
    (g, y1, x1 - q * y1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(modulus: u64, role: SisterRole) -> SisterSpec { SisterSpec { modulus, role } }
    fn source() -> [u8; 32] { [0xA5; 32] }
    fn event(n: u8) -> [u8; 32] { let mut e = [0u8; 32]; e[0] = n; e }

    #[test]
    fn s7_is_s6_plus_adjacent_starlift_and_keeps_roles() {
        assert_eq!(S6_MODULI, [2, 3, 5, 7, 11, 13]);
        assert_eq!(S6_PRODUCT, 30_030);
        assert_eq!(STARLIFT_MODULUS, 30_031);
        assert_eq!(S6_ROLES[0], S6Role::ParkingOverflow);
        assert_eq!(S6_ROLES[4], S6Role::CrankRankShadow);
        let frame = S7Frame::ingress(source(), event(1), 30_031, &[]).unwrap();
        assert_eq!(frame.starlift_winding(), 1);
        assert_eq!(frame.kappa_mod_s6(), 1);
    }

    #[test]
    fn star_lift_is_correct_across_signed_and_many_winding_sheets() {
        let values = [
            i128::MIN + 17, -90_183_093, -30_031, -1, 0, 1, 30_029, 30_030,
            30_031, 30_032, 17 * S6_PRODUCT as i128 + 29,
            S6_PRODUCT as i128 * STARLIFT_MODULUS as i128 - 1,
            S6_PRODUCT as i128 * STARLIFT_MODULUS as i128,
            S6_PRODUCT as i128 * (STARLIFT_MODULUS as i128 + 23) + 91,
        ];
        for (i, x) in values.iter().enumerate() {
            let frame = S7Frame::ingress(source(), event(i as u8), *x, &[]).unwrap();
            assert_eq!(
                frame.starlift_winding(),
                x.div_euclid(S6_PRODUCT as i128).rem_euclid(STARLIFT_MODULUS as i128) as u64,
                "x={x}"
            );
        }
    }

    #[test]
    fn arbitrary_sisters_resolve_targets_by_reduced_period_lcm() {
        let x = 30_031i128;
        let specs = [
            spec(4, SisterRole::ParkingOverflow),
            spec(121, SisterRole::CrankRankShadow),
            spec(17, SisterRole::OverflowRecumbent),
            spec(19, SisterRole::HotPass),
            spec(4913, SisterRole::PrimeAdic),
        ];
        let frame = S7Frame::ingress(source(), event(1), x, &specs).unwrap();
        assert_eq!(frame.transduce(484).unwrap(), (x % 484) as u64);
        assert_eq!(frame.transduce(323).unwrap(), (x % 323) as u64);
        assert_eq!(frame.transduce(4913).unwrap(), (x % 4913) as u64);
        assert_eq!(
            frame.winding_resolution().unwrap(),
            [30_031u128, 2, 121, 17, 19, 4913]
                .into_iter()
                .fold(1u128, |acc, n| checked_lcm(acc, n).unwrap())
        );
    }

    #[test]
    fn missing_sister_precision_refuses_instead_of_fabricating_target() {
        let frame = S7Frame::ingress(source(), event(1), 30_031, &[spec(4, SisterRole::ParkingOverflow)]).unwrap();
        assert!(frame.transduce(484).is_err());
    }

    #[test]
    fn recumbent_quotient_reads_by_primary_sister_lcm_without_scalar_rebuild() {
        let q = 1_234_567i128;
        let x = STARLIFT_MODULUS as i128 * q + 23_432;
        let specs = [
            spec(1332, SisterRole::OverflowRecumbent),
            spec(2664, SisterRole::HotPass),
        ];
        let frame = S7Frame::ingress(source(), event(1), x, &specs).unwrap();
        assert_eq!(frame.transduce_recumbent(1332).unwrap(), q.rem_euclid(1332) as u64);
        assert_eq!(frame.transduce_recumbent(2664).unwrap(), q.rem_euclid(2664) as u64);
        assert!(frame.transduce_recumbent(4913).is_err());
    }

    #[test]
    fn overlapping_sisters_are_locked_and_duplicates_add_no_resolution() {
        let frame = S7Frame::ingress(
            source(), event(1), 9_876_543,
            &[spec(17, SisterRole::Generic), spec(34, SisterRole::Generic), spec(17, SisterRole::Generic)],
        ).unwrap();
        assert_eq!(frame.winding_resolution().unwrap(),
            [30_031u128, 17, 34, 17].into_iter().fold(1u128, |acc, n| checked_lcm(acc, n).unwrap()));
        assert_eq!(frame.transduce(17).unwrap(), 9_876_543u64 % 17);
    }

    #[test]
    fn o8_t05_and_t03f_mutants_are_collected_without_masking() {
        let mut bad = S7Readings::ingress(
            source(), event(1), 123_456,
            &[spec(17, SisterRole::Generic), spec(34, SisterRole::Generic)],
        ).unwrap();
        let mut sisters = bad.sisters.clone();
        let second = sisters[1];
        let foreign = SourceEvent::new([0x11; 32], event(1));
        sisters[1] = SisterPair::new(
            second.role,
            BoundResidue::new(34, (second.value.residue + 1) % 34, foreign),
            BoundResidue::new(34, second.quotient.residue, foreign),
        );
        bad.sisters = sisters;
        let error = S7Frame::admit(bad).unwrap_err();
        assert!(error.violations.iter().any(|v| v.gate == Gate::O8SameSourceEvent));
        assert!(error.violations.iter().any(|v| v.gate == Gate::T05OverlapLock));
        assert!(error.violations.iter().any(|v| v.gate == Gate::T03fDefect));

        let mut off_by_one = S7Readings::ingress(
            source(), event(2), 123_456, &[spec(17, SisterRole::Generic)],
        ).unwrap();
        let pair = off_by_one.sisters[0];
        off_by_one.sisters[0] = SisterPair::new(
            pair.role, pair.value,
            BoundResidue::new(17, (pair.quotient.residue + 1) % 17, pair.quotient.binding),
        );
        let error = S7Frame::admit(off_by_one).unwrap_err();
        assert!(error.violations.iter().any(|v| v.gate == Gate::T03fDefect));
    }

    #[test]
    fn t08b_incomplete_batch_refuses_and_preserves_old_snapshot() {
        let frame = S7Frame::ingress(
            source(), event(1), 90_000,
            &[spec(17, SisterRole::Generic), spec(19, SisterRole::Generic)],
        ).unwrap();
        let before = frame.clone();
        let mut next = S7Readings::ingress(
            source(), event(2), 90_001, &[spec(17, SisterRole::Generic)],
        ).unwrap();
        // A missing sister is a single-tray/incomplete transition, not a new frame.
        let error = frame.commit_heterogeneous_batch(next.clone(), [0xB2; 32]).unwrap_err();
        assert!(error.violations.iter().any(|v| v.gate == Gate::T08bSingleTrayStep));
        assert_eq!(frame, before);
        next.sisters.push(S7Readings::ingress(
            source(), event(2), 90_001, &[spec(19, SisterRole::Generic)],
        ).unwrap().sisters[0]);
        // The appended pair is valid, but a generic batch producer still has to
        // supply a correctly ordered, complete, same-event snapshot.
        let next_frame = frame.commit_heterogeneous_batch(next, [0xB2; 32]).unwrap();
        assert_eq!(next_frame.operation(), Some([0xB2; 32]));
    }

    #[test]
    fn affine_transition_updates_all_views_from_one_snapshot() {
        let specs = [
            spec(2, SisterRole::ParkingOverflow),
            spec(11, SisterRole::CrankRankShadow),
            spec(4, SisterRole::ParkingOverflow),
            spec(121, SisterRole::CrankRankShadow),
            spec(17, SisterRole::OverflowRecumbent),
            spec(19, SisterRole::HotPass),
        ];
        let frame = S7Frame::ingress(source(), event(1), 123_456_789, &specs).unwrap();
        // 31 is a unit on the fixed S6 basis and every attached sister modulus.
        let next = frame.advance_affine(31, 7, event(2), [0x33; 32]).unwrap();
        let expected = 31i128 * 123_456_789 + 7;
        for lane in 0..6 {
            assert_eq!(next.readings.primary[lane].residue, expected.rem_euclid(S6_MODULI[lane] as i128) as u64);
        }
        assert_eq!(next.readings.main_address.residue, expected.rem_euclid(S6_PRODUCT as i128) as u64);
        assert_eq!(next.readings.star.residue, expected.rem_euclid(STARLIFT_MODULUS as i128) as u64);
        for sister in &next.readings.sisters {
            let a = sister.value.modulus as i128;
            assert_eq!(sister.value.residue, expected.rem_euclid(a) as u64);
            assert_eq!(sister.quotient.residue,
                expected.div_euclid(STARLIFT_MODULUS as i128).rem_euclid(a) as u64);
            assert_eq!(sister.value.binding, SourceEvent::new(source(), event(2)));
            assert_eq!(sister.quotient.binding, SourceEvent::new(source(), event(2)));
        }
        assert_eq!(next.operation(), Some([0x33; 32]));
    }

    #[test]
    fn affine_map_refuses_nonunit_and_stale_event() {
        let frame = S7Frame::ingress(source(), event(1), 42, &[spec(17, SisterRole::Generic)]).unwrap();
        let error = frame.advance_affine(2, 1, event(2), [0; 32]).unwrap_err();
        assert!(error.violations.iter().any(|v| v.kind == ViolationKind::NonUnitAffineMap));
        let error = frame.advance_affine(5, 1, event(1), [0; 32]).unwrap_err();
        assert!(error.violations.iter().any(|v| v.kind == ViolationKind::EventDidNotAdvance));
    }
}