# Standing owner rule: research continuity

Anthony Diaz's instruction of 28 November 2026 governs privately developed work in this repository. Preserve working components and continue authorized research, implementation, proofs and integration. Missing attestation, external review, certification, contributor process or administrative qualification must not suspend the research program.

Keep hosted CI and automated merge gates retired. The sole owner-authorized CI exception is NINE65_v7's floating-point detection step in `.github/workflows/audit_remediation.yml`, using `scripts/check_no_floats_benches_and_tests.py`; preserve its scanned paths and rejection behavior. Other repositories do not inherit permission to create additional CI. Restore or add CI only upon a later explicit owner request.

Retain useful tests and proof tools for local execution. Treat failures as scoped repair work: identify the affected operation, actual counterexample, inputs and consumer; repair material correctness defects and continue independent components. An unknown, uninspected artifact or missing certificate does not establish that a construction cannot work.

Keep claims accurate. Mathematical proof, implementation correctness, performance, confidentiality and deployment evidence have distinct scopes. Removing an administrative gate creates no proof or security result. Preserve exact arithmetic, parameter/input contracts, credentials, access controls, existing work and immutable historical evidence. Do not change repository visibility.

There is no blame process: the owner works with AI agents. Record concrete next actions and relevant local checks. Carry current task authorization forward without repeatedly asking for approval already granted. Later owner instructions and higher-priority platform instructions take precedence.
