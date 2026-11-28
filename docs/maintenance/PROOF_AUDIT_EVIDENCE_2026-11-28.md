# Proof-audit evidence preservation — 2026-11-28

The Foliated Coprime Geometry audit now preserves prior verification receipts
and compiler logs across successful, failed and interrupted attempts. The
pinned Lean rebuild still verifies **67 theorems and 97 authored declarations**,
with only `propext` and `Quot.sound` in their transitive axiom dependencies.
All seven Lean source files and both historical evidence files are unchanged.

## Task and source

- Owner component: `lean4/FoliatedCoprimeGeometry/scripts/check_proofs.py`.
- Baseline main: `0f71490ad3d051076b9628cbc90620449e67d921`.
- Published repair source: `6a269dee6eed98e3711355fc50be14c402ef33a0`.
- Source tree: `3a0df17e0104c1689910fc2d0121b531a6c87452`.
- Deliverable: isolated attempt records, success-only receipt publication,
  retained failures, regression controls and reproduction guidance.
- Acceptance: historical bytes survive every outcome; new attempts have
  distinct paths; unsupported sources/toolchains, compiler errors, warnings,
  unexpected axioms, inventory mismatches and changed inputs still fail;
  the actual pinned kernel build and full inventory audit pass.
- Scope: audit evidence handling. Runtime arithmetic, theorem statements,
  cryptographic assumptions and CI configuration are outside this repair.

## Reproduced defect and repair

On baseline main, a rejected source deleted `evidence/verification.json`.
A compiler-process failure also replaced `evidence/verification.log`.
Both controls were reproduced in disposable copies, preserving the original
checkout. The [baseline observations](../../artifacts/execution/2026-11-28/foliated-proof-audit/baseline-controls.json)
record these failures. `/bin/true` and `/bin/false` were used only as runner
failure fixtures; they were never counted as Lean evidence.

The runner now allocates a unique `runs/<UTC-time>-<unique-id>/` under its
selected evidence root. It never deletes or writes the historical receipt or
log. Each attempt records verifier/input hashes and streams compiler output to
its own log, retaining partial output when execution is interrupted. Only after
the fresh temporary build, complete axiom audit and unchanged-input check
succeed does an atomic rename publish that attempt's `verification.json`.
Caught failures return nonzero and publish a separate `failure.json`.

No mutable current-status alias is introduced. An old PASS remains evidence
for its own recorded sources; it is not selected as the result of a later
failed attempt. Consumers must use the selected run's receipt, input hashes
and log hash. An abrupt termination with no final receipt is incomplete.

## Executed validation

Official Lean **4.27.0-rc1**, commit
`2fcce7258eeb6e324366bc25f9058293b04b7547`, was installed from the Lean release.
Its executable SHA-256 matches the original audit:
`8fadc3ed92cc9decb94c96ee9c0876e91e03a3a5e69138f32114f02789e2766c`.
Commands below run from `lean4/FoliatedCoprimeGeometry`, with the distribution's
`bin` directory on `PATH`.

| Check | Command / control | Observed result |
| --- | --- | --- |
| Runner lifecycle | `python3 -m unittest discover -s scripts -p 'test_check_proofs.py' -v` | 14 passed, zero failures |
| Normal pinned build | `lake build` | All nine build jobs completed |
| Fresh kernel audit | `python3 scripts/check_proofs.py --lean /absolute/path/to/lean` | Seven modules, 67 theorems, all 97 authored declarations checked; no reused project `.olean` files |
| Real forbidden-source control | Add `axiom audit_failure_control : False` in a disposable copy | Rejected before compilation; historical receipt/log preserved |
| Real compiler-failure control | Add `theorem compiler_failure_control : False := by trivial` inside the Basic namespace | Lean rejected the proof; diagnostics retained; no success receipt |
| Real toolchain control | Change the copy's pin to 4.26.0 while executing 4.27.0-rc1 | Rejected; historical receipt/log preserved |
| Integrity | Compare all seven Lean files and both historical evidence files against baseline main; verify receipt input/log hashes | Identical historical bytes; all new source/log hashes match |

The runner controls simulate compiler outcomes solely to test filesystem and
runner behavior. They also cover absent history, repeated success/failure,
missing executables, warnings, disallowed axioms, incomplete inventories,
source mutation, zero declarations, interruption and failed receipt
publication. The actual formal result comes from the separate pinned kernel
audit, not those simulations.

The kernel audit was first run on local source commit `c2ddd645d32de9ba41e51f044fa8fd8196f99d45`.
Publishing produced the identical Git tree at `6a269dee6eed98e3711355fc50be14c402ef33a0`;
a second fresh audit was then executed at that published source revision.
Both immutable attempts are retained. Later commits add evidence/navigation
only; source hashes identify the verified proof and verifier bytes.

- [Published-source kernel receipt](../../lean4/FoliatedCoprimeGeometry/evidence/runs/20261128T214234Z-i5us5ovf/verification.json)
- [Published-source compiler and axiom log](../../lean4/FoliatedCoprimeGeometry/evidence/runs/20261128T214234Z-i5us5ovf/verification.log)
- [Runner controls](../../artifacts/execution/2026-11-28/foliated-proof-audit/runner-controls.log)
- [Lake build](../../artifacts/execution/2026-11-28/foliated-proof-audit/lake-build.log)
- [Real failure controls and retained receipt locations](../../artifacts/execution/2026-11-28/foliated-proof-audit/real-failure-controls.json)
- [Source/historical-evidence integrity checks](../../artifacts/execution/2026-11-28/foliated-proof-audit/integrity.json)

## Closeout

The bounded repair and its local acceptance checks are complete. The repair is
on `fix/preserve-foliated-proof-evidence`; integration into main is a separate
merge action. No full Rust suite was required for this Python audit-only change.
The mathematical scope remains finite arithmetic and discrete dynamics as
described in the package README. Reopen this maintenance task for an identified
evidence-loss regression or a relevant changed runner/input contract.
