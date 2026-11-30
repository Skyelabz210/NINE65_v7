//! Trusted signed S6 ingress and phase query for the order-34 consumer.
//! This is a plaintext residue path, not an encrypted evaluator or wire protocol.
//! One immutable allocation represents one source event; handles cannot forge it.

#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
#[cfg(feature = "std")]
use std::sync::Arc;

use crate::transduction::S6_BASIS;

const M: i128 = 30_030;
const STAR: i128 = 60_061;
// Direct CRT idempotents for (2,3,5,7,11,13); no mixed-radix digits.
const WEIGHTS: [i128; 6] = [15_015, 20_020, 6_006, 25_740, 16_380, 6_930];

struct Event {
    lanes: [i128; 6],
    star: i128,
}

/// Primary observation of a specific immutable source event.
#[derive(Clone)]
pub struct Primary(Arc<Event>);

/// Mod-60061 sister observation of a specific immutable source event.
#[derive(Clone)]
pub struct StarSister(Arc<Event>);

/// One live signed source, represented only by immutable S6 and sister residues.
/// Replacing the event invalidates previously issued observations for this source.
pub struct Order34Source(Arc<Event>);

#[derive(Debug, PartialEq, Eq)]
pub enum AdmissionError {
    ForeignOrStalePrimary,
    MissingStar,
    ForeignOrStaleStar,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Phases {
    pub order34: i128,
    pub order10: i128,
}

impl Order34Source {
    /// Scalar-to-residue descent at the declared signed input boundary.
    pub fn descend(x: i128) -> Self {
        Self(Arc::new(Event {
            lanes: S6_BASIS.map(|p| x.rem_euclid(p)),
            star: x.rem_euclid(STAR),
        }))
    }

    /// Apply the same signed translation to every lane and issue a new event.
    /// Only bounded residues participate in addition, even at i128 endpoints.
    pub fn advance_by(&mut self, delta: i128) {
        let lanes = core::array::from_fn(|j| {
            let p = S6_BASIS[j];
            (self.0.lanes[j] + delta.rem_euclid(p)) % p
        });
        self.0 = Arc::new(Event {
            lanes,
            star: (self.0.star + delta.rem_euclid(STAR)) % STAR,
        });
    }

    pub fn primary(&self) -> Primary {
        Primary(Arc::clone(&self.0))
    }

    pub fn star(&self) -> StarSister {
        StarSister(Arc::clone(&self.0))
    }

    pub fn phases(
        &self,
        primary: &Primary,
        star: Option<&StarSister>,
    ) -> Result<Phases, AdmissionError> {
        if !Arc::ptr_eq(&self.0, &primary.0) {
            return Err(AdmissionError::ForeignOrStalePrimary);
        }
        let star = star.ok_or(AdmissionError::MissingStar)?;
        if !Arc::ptr_eq(&self.0, &star.0) {
            return Err(AdmissionError::ForeignOrStaleStar);
        }
        let r = primary
            .0
            .lanes
            .iter()
            .zip(WEIGHTS)
            .map(|(v, e)| v * e)
            .sum::<i128>()
            % M;
        let q = (-2 * (star.0.star - r)).rem_euclid(STAR) % 17;
        // Reduced fifth-operator projection: 8*17 = 0 (mod 34).
        // q is derived only here and is not claimed to be K mod 34.
        Ok(Phases {
            order34: (r + 8 * q) % 34,
            order10: r % 10,
        })
    }
}
