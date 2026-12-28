# S7: Fixed Safe Basis + adjacent StarLift frame

This document fixes the implementation meaning of **S7** in NINE65. It is not a seven-prime replacement for the Safe Basis.

## Frame layout

The immutable primary remains

`S6 = {2, 3, 5, 7, 11, 13}`, with address period `M = 30,030`.

Its lane roles remain ordered and intact: 2 parking/overflow, 3 fabric, 5 surface, 7 bridge, 11 crank-rank/shadow, and 13 boundary. S7 adds the dependent adjacent StarLift observation

`A_ADJ = M + 1 = 30,031`.

Thus **S7 = S6 primary + one adjacent StarLift observation**. StarLift is not admitted as a new primary prime, and no S6 lane is removed, split, or repurposed. The degree-two Boolean/operator subtray B5 remains an operation view only; it does not replace S6 or S7 state.

## Two adjacent readouts — do not conflate them

For source `X`, let `r = X mod M` and `s = X mod A_ADJ`.

The winding used by the Fifth Operator is the query-local class

`K mod A_ADJ = (r - s) mod A_ADJ`.

It is derived when needed and is not stored. For another anchor `a`, the generalized readout returns `K mod (a/gcd(M,a))` when the observed difference is compatible.

A sister also carries the separate adjacent quotient rail

`Q mod a`, where `Q = (X - s)/A_ADJ`.

That rail extends the `kappa = (r-s) mod M` class to the sister's own precision, since `Q ≡ kappa (mod M)`. It is the rail used by the defect relation

`(X mod a - s - A_ADJ * (Q mod a)) mod a = 0`.

`Q` is not `K`. `SisterPair` stores them as separate typed observations: the sister value `X mod a` is used for winding/target readout, while the adjacent quotient rail is used for T03f and phase-coherence checks. This is what allows sister precision beyond the fixed M-address period without pretending that a canonical residue modulo M is already a residue at every larger modulus.

## Arbitrary dependent sisters and exact readability

Each sister is a dependent same-source view with an explicitly declared modulus and role. Overlap is legal. Role-labelled sister views can park/extend 2-adic overflow (for example modulus 4) or 11-adic crank-rank/shadow precision (for example modulus 121) without altering the primary roles. Prime powers are permitted here as dependent sister precision, not as new primary compute lanes. For a sister modulus `a`, its additional winding precision is

`h_a = a / gcd(M,a)`.

The combined precision is

`R = lcm(A_ADJ/gcd(M,A_ADJ), h_a for every attached sister a)`.

Sisters combine by **LCM**, not product. Duplicating a lane or repeating a prime factor does not manufacture new information. A target `b` is readable when `h_b = b/gcd(M,b)` divides `R`. The implementation merges only the needed shared-factor congruences for that target; it does not produce a positional integer or a global K value.

## Same-event state and transitions

Every reading is tagged with one source identifier and one event identifier. This is the Lane 1 time/event hook as metadata, not a stored modulus-one counter or rollover integer. The tags are binding metadata supplied by the producer; they are not, by themselves, cryptographic authentication of the producer.

Admission collects the applicable failures rather than stopping at the first one:

- fixed S6 and StarLift modulus/canonical-residue checks;
- O8 source/event equality;
- T05 primary-to-sister, StarLift-to-sister, and pairwise sister overlap checks on the corresponding gcd quotients;
- T03f for every sister's adjacent quotient rail.

There is no public API for advancing one lane or one sister independently. `commit_heterogeneous_batch` accepts one complete successor snapshot, preserves the source and frame shape, requires a fresh event tag, and re-runs the complete admission suite. It is the atomic admission seam for heterogeneous producers. The operation implementation must still establish its own shared-quotient map law, reversibility/loss receipt, and A2 emission contract; a valid successor snapshot alone is not a proof of those operation semantics.

`advance_affine` supplies one built-in checked reversible example. It advances S6, its M-address view, StarLift, all sister values, and every adjacent quotient rail from the same old snapshot. The slope must be a unit on every participating modulus. The quotient update uses the exact StarLift carry correction. The map is coordinatewise bijective, and it introduces no Garner, mixed-radix, stored K, or internal number-line emission.

## Continuum and finite software

The frame supports exact finite observations and exact compatible refinement. Prime-adic sister moduli can increase precision when their producer supplies authentic, mutually compatible readings; the LCM and generalized inverse calculations remain integer-exact. A finite runtime frame stores a finite precision prefix. It does not store an arbitrary infinite inverse-limit element or turn that mathematical object into a single bounded machine word. The useful software consequence is that each requested finite precision can be computed exactly without a floating-point approximation, while the refinement contract relates successive frames.

## Current implementation boundary

The Rust module `exact_transcendentals::s7` provides the fixed S7 frame, typed source/event observations, arbitrary sister views, fail-closed O8/T05/T03f admission, LCM readability, query-local StarLift/GMI transduction, an all-at-once heterogeneous successor admission seam, and a built-in reversible affine transition.

This is a substrate and integration point, not yet a completed universal CRAM operator engine. The operation-specific proof/refinement for every nonlinear heterogeneous operator, the production source/event authenticator, and the extension-lane T09 syndrome producer remain separate integration obligations. T09 is not represented by a label-only check: its extension-lane syndrome producer must supply the actual redundant relation before that gate can be enabled. The existing 3-SAT/MANA test is extended to carry its SAT/UNSAT result through S7 target transduction; that is a finite integration control, not a claim that every gate in the solver has been replaced by this frame.

The Archimedes cascade feature remains an analysis-coordinate tool until labelled image-recovery fixtures demonstrate actual recovery accuracy. No state-of-the-art superiority claim is made by this S7 change.