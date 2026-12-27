# Target-driven residue observability on the 3-SAT/MANA corpus

**Date:** 27 December 2026  
**Status:** Exact finite-fixture result; integration assertions added to `cram_3sat_mana`. The Rust test has not yet been compiled or executed in this environment.

## Purpose

The 3-SAT run already evaluates the formula family and checks its results against both the sequential path and an independent Boolean oracle. The next question is more specific:

> Given the currently observed residue signature, which individual variables are already determined, and what is the smallest additional observation that resolves a remaining target?

For a satisfying-state set `S(F)`, an observation map `B`, and target variable `x_j`, the target is determined exactly when

`B(x)=B(y) \implies x_j=y_j` for every `x,y \in S(F)`.

Equivalently, the two-copy witness relation

`F(x) \land F(y) \land B(x)=B(y) \land (x_j\ne y_j)`

must be unsatisfiable. A satisfying pair is an explicit ambiguity witness and identifies the missing observation requirement.

## First residue packet

This pilot uses only the distinct prime lanes **3, 5, and 7**. It does not introduce prime-power compute lanes or change the fixed S6/S7 frame.

For a Boolean assignment (x_0,\ldots,x_{n-1}), define the quadratic-index signature

`S_p(x) = sum((i+1)^2 * x_i) mod p, for p in {3, 5, 7}.`

Each lane evaluates the same form with the native CRAM operators `Sqr → Mul → Add`. The resulting packet is the three-coordinate observation `(S_3,S_5,S_7)`.

When a requested variable still has a two-assignment collision, the test asks for one extra observation:

`L_3(x)=\sum_{i=0}^{n-1}(i+1)x_i \pmod 3`.

The fallback is target-demanded: it is checked only for targets not determined by the first packet.

## Exact result on the current fixture

The existing corpus contains 314 formulas and 81,872 assignment evaluations: 288 SAT formulas and 26 UNSAT formulas. The SAT formulas contain 1,098 satisfying assignments and expose 1,016 individual variable-target queries.

| Measure | Result |
|---|---:|
| Targets forced by the formula constraints alone | 269 / 1,016 |
| Targets determined by the quadratic 3/5/7 packet | 1,012 / 1,016 |
| Remaining target ambiguities | 4 |
| Ambiguities resolved by the additional linear mod-3 read | 4 / 4 |
| Linear mod-3 residue evaluations actually performed | **5** (one per satisfying assignment, reused across all four targets) |
| Targets determined after the targeted refinement | **1,016 / 1,016** |

The four remaining ambiguities occur in formula index 299 (a 10-variable formula). Assignments 550 and 1,006 have the same quadratic signature `(2,4,2)`, but disagree on variables 3, 6, 7, and 8 (zero-based). Their linear mod-3 observations are 0 and 1, so the additional observation separates the pair. The test records this pair as a concrete witness rather than merely counting a mismatch. The linear observation is lazy: it is not computed during the first pass. Once the first ambiguous target demands it, the five satisfying assignments receive one linear mod-3 reading each; that same-event packet is reused across all four ambiguous variable targets. This performs five additional scalar residue evaluations rather than repeating the same five reads four times.

The quadratic packet therefore determines 743 targets beyond those already forced by the formulas; the one extra linear observation resolves the final four.

## What this establishes

- Target observability can be asked one variable at a time rather than requiring full source-state reconstruction.
- An ambiguity is constructive: the test returns two satisfying states with equal current observations and a different requested variable.
- The missing observation is selected by the actual collision. In this fixture the quadratic packet is sufficient for 1,012 targets, and a single linear mod-3 read resolves the four remaining targets.
- The residue summaries are evaluated with exact CRAM operators on distinct prime lanes.

## Next implementation step

The present harness still enumerates the assignment table to establish the result. This is an exact observability-profile test, not yet a faster SAT execution or an orders-of-magnitude benchmark. The next runtime step is to move the same target-demand query ahead of broad assignment materialization: propagate the requested variable, test whether the available packet fixes it, and produce only the additional observation demanded by a collision. Record operator counts, fallback counts, and execution time against the current exhaustive path.

The quadratic-index signature is an experimental observable chosen for this test. Its success on this corpus is not, by itself, a proof that Ramanujan's parametric identities generate the entire proposed continuum. The next mathematical step is to substitute coefficients derived from the exact Ramanujan family under test and repeat the same witness/refinement procedure.
