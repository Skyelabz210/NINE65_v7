# Independent replay: CRAM fluid bundle (32³ production readout, 128³ recovery, continuum certificates)

2026-12-14. This records an independent re-execution, on a separate machine, of the
`CRAM-Fluid-Complete.zip` bundle archived in Theory of the One at commit
`bdfb76e9000e20c0becab37dc535db7117196c06` ("Archive the complete verified CRAM fluid
replay bundle", 2026-12-06) on the unmerged branch `codex/cram-research-cycle`
(tip `8308e40d8da837989651b349cea88c3a558eca45` at the time of this replay). The bundle is
not on that repository's `main` (`a22121a76928ad361c9dfc333c6b1db7348b7dd6`) and is not
yet listed in its `evidence/STATUS.md`. This record is replay evidence for the owner's
promotion process; it does not merge, publish or re-scope the bundle.

The record is filed here because NINE65_v7 is the repository this session can write to,
because the bundle pins NINE65 lineage (`qmnf_crtbigint` integer sine; the mod-60061
star also used by [`order34.rs`](../../../crates/exact_transcendentals/src/order34.rs)),
and because NINE65's CRAM evidence directory already carries dated cross-repository
records. The natural final home is Theory of the One's `evidence/` tree.

## What the bundle claims

From `CRAM-Fluid/README.md` inside the archive (quoted scope, not re-interpreted):

- **32³ production readout.** Adding star sisters 30,031 and 60,061 to the intact primary
  (period 30,030) and the squared sisters 9, 25, 49, 121 gives a combined period of
  62,560,421,947,173,150 = 30,030 · 1,155 · 30,031 · 60,061, the lcm of all seven moduli;
  the sisters and stars without the primary have lcm 2,406,170,074,891,275. Across 25 production
  steps of the pinned N32 solver (Taylor–Green amplitude 100 for 5 steps, Taylor–Green
  amplitude 1000 for 15 steps, ABC amplitude 100 for 5 steps) the widened readout matched
  all 2,457,600 vorticity component readings; 530,944 of them lay outside the earlier
  signed window `|v| <= 2^24`, first at Taylor–Green amplitude 1000, step 8.
- **128³ exact recovery.** For cyclic amplitude 1/33 and 1/4 at viscosity one, the
  lane-native predictor recovers all 6,291,456 velocity components and all 6,291,456
  centered-curl components against the direct integer calculation (16³, 32³, 64³ and 128³
  for amplitude 1/33; 128³ for amplitude 1/4).
- **Two continuum certificate outcomes** for amplitude 1/4 on 128³. First grid step 1/512:
  ten accepted intervals through 7/512, then an inconclusive interval. First grid step
  1/65,536: 36 accepted intervals (four grid-step subintervals, then 32 Fourier intervals)
  through 4,097/65,536, passing the small-data terminal test. The bundle states:
  "Continuation follows from viscosity and the continuum estimates. General 3D regularity
  remains open."

The bundle's own wording for the 32³ comparison is that it "tests finite-grid integer
semantics"; the production solver "uses its own reconstruction inside the spectral step".

## Provenance checks performed here

| Check | Result |
|---|---|
| Archive hash vs committed `SHA256SUMS` | `fe1d4a28fb4f5ce200a2f4f3f925e263edb7df512760362b797123a2c83ad97f`, matches |
| Inner manifest (221 entries) | all OK |
| `source/n32/*.rs` (6 files) vs N32 satellite `005b7f13254b07f7e1fb931dd3e75857b4bb4ac9` | every blob id listed in `GIT-BLOBS` recomputed and found in that tree |
| `source/ns/scripts/*.py` (12 files) vs NS-Regularity `5662881315eb72adc4595ae34015a14acac94181` | byte-identical; `scripts/` unchanged through NS-Regularity `main` `551e62c` |
| `source/theory/*` vs Theory of the One `188aeb79622fe67f977327293eb6d133df54e72c` | byte-identical (`IntegerSpecialization.lean`, `PUBLICATION_SCOPE.md`, `lean-toolchain`) |
| New bundle code (`scale/n32.rs`, 88 lines; `scale/replay.py`, 216 lines) | read in full before execution; integer/rational arithmetic only, stdout and result files only |

Verifier exactness: `verify_continuation.py` and `certify_fourier_flow.py` use `fractions.Fraction`
and Gaussian rationals throughout, with 2π enclosed by Machin's identity (`two_pi_bounds`); no
floating-point operation appears in either file.

## Replay environment

Linux 6.18.44, 4 threads. `rustc 1.89.0 (29483883e 2025-08-04)` (the bundle's pinned
compiler), Python 3.11.18, NumPy 2.3.5 installed into an isolated target directory. Lean was
not available (see "Not replayed").

## Results

Commands were run from the extracted `CRAM-Fluid/` directory. Output files were compared
byte for byte (`cmp`) against the archived `scale/results/` files.

| Step | Command | Wall time | Outcome |
|---|---|---|---|
| 32³ production (25 steps, both solvers, widened readout) | `bash scale/run_n32.sh <build> > production.csv` | 48 s (compile + run) | **identical** to archived `production.csv` (`faf23454…`) |
| Star-omission and splice controls | `python3 -B scale/replay.py controls <out>` | 0.1 s | **identical** to `controls.json` (`2470cc9c…`) |
| Four-grid refinement 16³–128³, amplitude 1/33 | `python3 -B scale/replay.py refinement <out>` | 4.3 s | **identical** to `refinement.jsonl` (`05882d1c…`) |
| 128³ amplitude 1/4, first grid step 1/512 | `python3 -B scale/replay.py strong <out> --clock 512` | 49 s | **identical** `strong-512.json` (`41848952…`) and `certificate-512.json` (`3157ec0a…`) |
| 128³ amplitude 1/4, first grid step 1/65,536 | `python3 -B scale/replay.py strong <out> --clock 65536` | 4 min 10 s | **identical** `strong-65536.json` (`ae8bd285…`) and `certificate-65536.json` (`6c4c909b…`, 4,845,161 bytes) |
| Verify archived `certificate-512.json` with pinned upstream verifier | `certify_fourier_flow.py --amplitude 1/4 --verify …` | 16 s | `global=False`, elapsed `7/512`, radius `299791752490277315369763693401/79228162514264337593543950336` |
| Verify archived `certificate-65536.json` with pinned upstream verifier | `certify_fourier_flow.py --amplitude 1/4 --verify …` | 89 s | `global=True`, elapsed `4097/65536`, radius `2954711508094904076975901911/39614081257132168796771975168` |

The two verifier radii equal the `final_A3_bound` fields of the archived `strong-512.json`
and `strong-65536.json` exactly.

Exact tally of the regenerated `production.csv`: 25 rows; components 2,457,600; widened
matches 2,457,600; outside the `2^24` window 530,944; raw residue mismatches 0; signed
mismatches 0; first Taylor–Green amplitude-1000 row with an excess is step 8. The runner
asserts, for every cell and step, that all six raw residues equal the direct value's
residues and that the widened signed readout equals the direct value, so a single
disagreement would have aborted the run.

Regenerated `refinement.jsonl` reports `velocity_matches = curl_matches = 3·N³` at each of
N = 16, 32, 64, 128 (6,291,456 at N = 128) with `primary_only_wrong` of 6,289,920 velocity and
6,291,432 curl components at N = 128: the six-lane primary alone is wrong for almost every
component at that scale, and the squared sisters and two stars supply the entire correction.

### From-scratch cross-check of the terminal inequality

Independently of the verifier's `check_terminal`, the final field of each archived
certificate was decoded, the Parseval sum Σ|k|²·|v̂(k)|² recomputed by a separate loop, and
the written condition `9·(G + 2π·ρ/8) < 2ν` evaluated in exact rationals with
`2π < 6.2831853072` and ρ the replayed final radius.

| Certificate | ρ (final A₃ radius) | allowed = 2/9 − 2πρ/8 | G_upper² vs allowed² | Terminal test |
|---|---|---|---|---|
| `certificate-65536.json` (36 intervals) | ≈ 0.0745874 | ≈ 0.163641 | 0.0265778 < 0.0267785 | passes |
| `certificate-512.json` (10 intervals) | ≈ 3.7839 | ≈ −2.74965 | not applicable (allowed ≤ 0) | fails |

The passing margin is small: the squared gradient bound is about 99.25% of the allowed
square. This is sufficient for the certificate as stated and is recorded so later work
does not loosen a bound by accident.

## Not replayed

- **Lean proof (`omega/`).** `omega/run.sh` requires `lean` at `leanprover/lean4:v4.27.0-rc1`
  (commit hash `2fcce7258eeb6e324366bc25f9058293b04b7547`). The hosts that serve that
  toolchain (`release.lean-lang.org`, `github.com/leanprover/elan` releases) were refused by
  this session's network policy (HTTP 403 through the proxy). The archived `omega/proof.log`
  and `omega/result.json` were not regenerated here. `omega/result.json` was read: it records
  the 4³ cyclic flow with 192 velocity and 192 curl checks, the rejected wrong-event and
  splice controls, and the four-subslab continuation accepted at 1/512.
- **The 128³ Rust predictor itself** is implemented in `scale/replay.py` (NumPy integer arrays
  with exact rationals), so the 128³ results above are a Python regeneration, not a second
  independent implementation. The production N32 run is a Rust regeneration from the pinned
  satellite blobs.

## What this establishes and what it does not

Established by replay here: every archived receipt under `scale/results/` was regenerated
byte for byte from the pinned sources and the recorded commands; the archived certificates pass
the pinned NS-Regularity verifier; and the terminal inequality holds for the 1/65,536 chain
under an independent recomputation.

Scope of the certified statement (unchanged from the bundle): one explicit initial datum
(cyclic amplitude 1/4, viscosity one, unit three-torus) and the written a posteriori
argument in NS-Regularity's `NS_CONTINUATION_CERTIFICATE.md` (mild-solution contraction in
the weighted Fourier space A₃ followed by small-data continuation). The CRAM grid step is the
candidate generator; the continuum verifier checks the actual rational candidate including
its nonlinear residual. Exact finite-grid recovery is a statement about integer semantics on
the grid, not by itself a continuum statement. General three-dimensional regularity remains
open, as the bundle says.

Open items visible from this replay:

1. Promotion: the bundle is on an unmerged branch with no `evidence/STATUS.md` entry. This
   record supplies the independent replay that the owner's promotion table asks for.
2. Lean replay: regenerate `omega/proof.log` once the toolchain host is reachable.
3. Solver semantics: the production solver still reconstructs inside the spectral step; the
   fusion-free tray step on the N32 satellite branch `claude/fusion-free-n32` (2026-12-11)
   addresses that separately and is not covered by this replay.
4. NINE65 side: `order34.rs` carries a single mod-60061 star. The production readout
   exercised here uses squared sisters 9, 25, 49, 121 plus both stars 30,031 and 60,061
   with declared window and capacity contracts (`2·bound < period`, `8·bound < period < 2^62`
   in the predictor). A typed, fail-closed NINE65 reader for that widened contract, tested
   against the archived constants (period 62,560,421,947,173,150; omission aliases
   2,083,194,763,650 and 1,041,614,724,150), is the natural next producer-side task.

## Reproduction

```sh
# from a checkout of Theory of the One with branch codex/cram-research-cycle fetched
git show bdfb76e:evidence/current/cram-research-cycle/cram-fluid-loop/session-bundle/CRAM-Fluid-Complete.zip > CRAM-Fluid-Complete.zip
sha256sum CRAM-Fluid-Complete.zip   # fe1d4a28fb4f5ce200a2f4f3f925e263edb7df512760362b797123a2c83ad97f
unzip -q CRAM-Fluid-Complete.zip && cd CRAM-Fluid && sha256sum -c SHA256SUMS
bash scale/run_n32.sh /tmp/n32-build > /tmp/production.csv && cmp /tmp/production.csv scale/results/production.csv
PYTHONPATH=<dir with numpy> python3 -B scale/replay.py controls   /tmp/out
PYTHONPATH=<dir with numpy> python3 -B scale/replay.py refinement /tmp/out
PYTHONPATH=<dir with numpy> python3 -B scale/replay.py strong     /tmp/out --clock 512
PYTHONPATH=<dir with numpy> python3 -B scale/replay.py strong     /tmp/out --clock 65536
for f in scale/results/*; do cmp "$f" "/tmp/out/${f##*/}"; done
python3 -B source/ns/scripts/certify_fourier_flow.py --amplitude 1/4 --verify scale/results/certificate-512.json
python3 -B source/ns/scripts/certify_fourier_flow.py --amplitude 1/4 --verify scale/results/certificate-65536.json
```

`python3 -I` cannot be used for `certify_fourier_flow.py` directly because isolated mode
drops the script directory from the import path; `scale/replay.py` inserts that path itself
and runs under `-I` as in the bundle's `replay.sh`.
