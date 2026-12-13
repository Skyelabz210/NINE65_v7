# WR-8 (PR #115) before/after performance evidence

PR #115 (WR-8, issues #84, #85, #86, #89 and #94) merged on 2026-09-15 as
`a79288b1bf2a3d07e992fc7eeedf7f2cbabe8b4b` without the before/after
measurements those issues make mandatory. This record supplies them. The
"before" is that merge's first parent,
`09edef24c458cc4f93f0140f2614f561f502f118`; the "after" is
`a79288b1bf2a3d07e992fc7eeedf7f2cbabe8b4b` itself. Current `main`
(`dc76788`) carries roughly 170 unrelated later commits and is not part of
the comparison; it is used only to check that the harness still builds and
runs there.

Raw numbers, every sample, run metadata and the comparisons are in
[the manifest](../../../artifacts/execution/2026-12-08/wr8-perf-evidence/manifest.json),
assembled by
[`assemble_manifest.py`](../../../artifacts/execution/2026-12-08/wr8-perf-evidence/assemble_manifest.py)
from the per-run files the harnesses wrote.

## Result in one paragraph

No measured operation shows a before/after slowdown that reproduces beyond
this host's measurement noise, and every output the format contract
fixes is unchanged except the two behaviours #115 deliberately changed.
In plain release the 112 nine65 before/after median comparisons
(#85, #86, #84) range from -440‰ to +407‰ (median
-45‰), and in 102 of 112 the before and after sample
ranges overlap; the debug-assertion variant gives -554‰ to
+189‰ (median -52‰, 95 of 112 overlapping).
The canonical op suite, whose encrypt, add and multiply code #115 did not
change and whose decrypts only take the unchanged lower-half branch, moves by -26‰ to +123‰ between the
two commits with overlapping ranges in 20 of 20 operations, which
is the size of the run-to-run, ordering and whole-program code-layout effects
on this shared 4-vCPU VM (fat LTO, one codegen unit). The same before
binary, run twice on chunk 1, differed from itself by -414‰ to
+471‰ (plain release) and -412‰ to +235‰ (debug
assertions), and the reversed-order repeat flips the sign of roughly half
of the chunk-1 differences. The one difference that reproduces in both
passes is that bincode validated decode is 117‰ to 554‰ faster after #115 in
the debug-assertion variant only (plain release shows no such shift), for which
#115's source change on that path (one `consumed == len` comparison and
`>` to `!=` on the level check) offers no mechanism; no cause was identified
(a build-variant code-layout effect is the most plausible, not shown), and in
any case it is not a cost. `try_new` with the
production screen active (plain release) shows no before/after difference
beyond that spread: the screen's `assert!` → `Result` conversion has no
measurable cost. Ciphertext and key-set encodings are byte-identical (JSON and
bincode, all four configs); seeded first-encrypt and first-multiply digests,
decoded plaintexts and first-use-after-decode result digests are identical.
#84: lower-half margins are unchanged; upper-half margins change by exactly
the grid offset the fix removes (independently checked with exact integer
arithmetic), and `try_decrypt_dual`, which before #115 refused every
upper-half corpus ciphertext with `NoiseExhausted`, now decrypts all of them.
#94: parsing a representative authenticated request costs one extra 64-byte
allocation (request-line token vector); parse and end-to-end timings are
within the observed spread; status codes and response bytes are identical
except the deliberate `Connection: keep-alive` → `Connection: close` change.
Keep-alive sequential throughput is not applicable: keep-alive was removed
(fail-closed framing).

## What was measured, on what

| item | value |
|---|---|
| before commit | `09edef24c458cc4f93f0140f2614f561f502f118` (first parent of the #115 merge) |
| after commit | `a79288b1bf2a3d07e992fc7eeedf7f2cbabe8b4b` (#115 merge) |
| toolchain | `rustc 1.89.0 (29483883e 2025-08-04)`, `cargo 1.89.0 (c24e10642 2025-06-23)` (pinned by `rust-toolchain.toml` on both commits) |
| host | Linux 6.18.44 x86_64, 4 vCPU `Intel(R) Xeon(R) Processor @ 2.10GHz`, 15 GiB RAM, shared managed VM |
| cargo profile | workspace `[profile.release]` on both commits: `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`; `Cargo.lock` is identical on both commits |
| nine65 default features | `exact_transcendentals_backend`, `accelerated`, `exact_rational`, `clockwork`, `adaptive-threading` (plus the variant features below) |
| date | 2026-12-13, all runs in one session, before and after back to back |
| samples | 21 per timed operation per run (odd, so the median is one sample); the canonical op suite and the HTTP harness were invoked several times per side and pooled (see their sections) |
| unit | `u128` nanoseconds from `std::time::Instant`; no floating point anywhere in the harnesses, the manifest or its assembly (relative change is integer per-mille, truncated toward zero; load averages are copied verbatim from `/proc/loadavg` as text) |

### Build variants

Two build variants were needed, because neither alone can measure everything:

| variant | flags | why |
|---|---|---|
| **plain release** | `cargo test --release -p nine65 --features serde` (and `-p fhe-service --release`) | The production screen inside `RNSFHEContext::try_new` (`assert_production_safe_fhe_config` before, `verify_production_safe_fhe_config` after) returns early under `cfg(any(test, debug_assertions, feature = "allow_insecure"))`. Only a plain release build without `allow_insecure` executes the code path issue #85 changed. |
| **release + debug assertions + `allow_insecure`** | `RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" cargo test --release -p nine65 --features allow_insecure,serde` | Seeded `ShadowHarvester` keygen/encryption is refused by `require_secure_rng` outside test/debug/`allow_insecure`, and on the after commit `allow_insecure` in a release build without debug assertions is a `compile_error!` (re-enabled by #115 for issue #74; confirmed: `cargo check -p nine65 --release --features allow_insecure` on `a79288b` fails with "The `allow_insecure` feature must not be enabled in release builds"). This is the repository's documented route for release-optimised seeded measurement (`benchmarks/BASELINE.md`, `docs/LADDER_REMOVAL.md`). It generates the seeded corpus, gives seeded first-encrypt/multiply digests, and runs the canonical op suite. With debug assertions on, `decrypt_dual_with_diagnostics` resolves to its `cfg(any(test, debug_assertions))` variant; the plain-release runs measure the other (release) variant. #115 changed both identically. |

Each commit and variant had its own target directory:
`target_wr8_before`, `target_wr8_after` (plain release) and
`target_wr8_before_da`, `target_wr8_after_da` (debug assertions), all under
the session scratchpad.

## Method

* Two clean detached worktrees, one per commit. The same two harness files
  were copied into both (SHA-256 identical in both trees):
  `crates/nine65/tests/wr8_perf_evidence.rs`
  (`e98ef7dad8490641e160b05e2fe9decdfddc9d28a388bcea0fcd9d8c2bee6445`) and
  `crates/fhe-service/tests/wr8_http_perf.rs`
  (`93b2e00c22eee9f536e6522f4903b60c3e3f6deea765b5150cafa15731381c86`), and
  the same stanza was appended to `crates/nine65/Cargo.toml` in both:
  `[[test]] name = "wr8_perf_evidence" required-features = ["serde"]`.
  No other file was modified in either tree.
* The harness uses only API present on both commits. Where #115 added an
  API with no "before" (`RNSFHEContext::decode_dual_ciphertext_{json,bytes}`),
  the harness measures the closest pre-existing path on both commits: those
  two functions are, verbatim, `DualRNSCiphertext::from_{json,bytes}_validated`
  followed by `RNSFHEContext::validate_dual_ciphertext`, and both halves exist
  on `09edef2`, so the composite is timed identically on both sides
  (`ct_ctx_decode_json`, `ct_ctx_decode_bincode`). The named entry points are
  measured on current main by the adapted copy (below).
* **Identical seeded corpus.** `wr8_00_generate_seeded_corpus` ran on both
  commits (debug-assertion variant). For every named config it generates the
  full key set with `ShadowHarvester::with_seed(0x57523800 + i)` (i = 0..3 in
  the order `secure_128`, `secure_128_deep`, `secure_192`, `secure_256`) and
  25 ciphertexts: fresh encryptions of
  `0, 1, 2, 3, 42, t/2-1, t/2, t/2+1, t-2, t-1` (t = 65537); five
  depth-1 `mul_dual_public` products (`1x2`, `42x3`, `(t-1)x2`, `(t-2)x1`,
  `(t/2+1)x1`); and every fresh ciphertext mod-switched to level 3 with
  `mod_switch_ct_to_level`. Each entry's decryption was asserted during
  generation. The bincode corpus files generated on the two commits are
  byte-identical (table below). Every measurement run, in both variants and on
  both commits, loads the corpus generated on the before commit.
* Every timed call is followed by an assertion that its output is exactly the
  expected value: decrypted plaintext, re-encoded bytes equal to the reference
  encoding, result-ciphertext SHA-256 equal to the reference, or the
  `(decoded, margin)` pair equal to the first call's. A failed assertion
  aborts the run; all runs passed.
* Runs were chunked by config (`WR8_CONFIGS`) so each invocation stays short:
  c1 = `secure_128` + `secure_128_deep`, c2 = `secure_192`, c3 =
  `secure_256`. Within each chunk the order was before/plain, after/plain,
  before/debug-assertions, after/debug-assertions, each started only after the
  1-minute load average fell below 1.50 (capped at 180 s of waiting). The
  harness records `/proc/loadavg` at the start and end of every run (manifest
  `runs_before` / `runs_after`). The nine65 workload itself is multi-threaded
  (`adaptive-threading`), so the 1-minute load rises to about 3.5-4.1 during
  a run; that is the run's own load, not a competing build. No build ran
  concurrently with any timed run (only brief single-threaded post-processing
  of finished result files did).

### Seeded corpus identity

| config | seed | key-set bytes | key-set SHA-256 (before) | after | entries | corpus bytes | corpus SHA-256 (before) | after |
|---|---|---|---|---|---|---|---|---|
| `secure_128` | `0x57523800` | 8,320,297 | `3c8bf92ba9f272dd8cbc90073ecfa555db9265580db8a639ffbcdc9f12a978c0` | equal | 25 | 21,710,554 | `09b4f2bfbbe1f1d4a0a97482488efb417771a8122c8a6f95e5d74c8bab7e6c3b` | equal |
| `secure_128_deep` | `0x57523801` | 8,316,137 | `79b584c9e07374c4eadec5de815652d07c946845a8554942bdf2c3e6ce5cbb0e` | equal | 25 | 21,710,602 | `8fdff219dadacb3ffd5b3c7f4004372692c3eacb04ee37b931158df98d13a462` | equal |
| `secure_192` | `0x57523802` | 27,609,665 | `84345edbb1a71671df5d832844cddf48dc293e397853f743891190fd27eca84f` | equal | 25 | 58,164,616 | `283cfce499684e6ed0663a6c25e5e50d05b8c970ebb5a4175527a8b17cc86d47` | equal |
| `secure_256` | `0x57523803` | 32,072,582 | `127a3d4d20a2a766a56679aef4ff91d86ee5e5fe87af0c20038e6b13595d8ffa` | equal | 25 | 60,622,224 | `9bf2183a005c4b4d08ca9b61a52fa01406b51637d73fc0ca789a8a79bbe80ce5` | equal |

Key-set bytes are the bincode of the full key set (secret, public and evaluation key).

## Issue #85: context construction and first operations

`RNSFHEContext::try_new` is timed for every named config, followed on the
new context by the first `encrypt`, the first `mul_dual_public` (fresh
encryption of 7 times the corpus encryption of 2, with the corpus evaluation
key) and the first `decrypt_dual` (of that product). Each of the 21 rounds
constructs a fresh context. In the plain-release variant the first encrypt
uses `encrypt_dual_secure` (OS randomness), so the comparable output is the
exact plaintext: every round asserted `decrypt(product) = 14` and
`decrypt(fresh) = 7`. In the debug-assertion variant the first encrypt uses
`ShadowHarvester::with_seed(0x57523885)`, so the fresh ciphertext and the
product are byte-deterministic; their SHA-256 digests were asserted equal
across all rounds and are equal across the two commits. (The seeded first
encrypt is several times cheaper than the OS-randomness one; the two
variants' encrypt rows are not comparable with each other, only before with
after within a variant.)

Issue #89's speed item asks for timing of each hot-path panic-to-`Result`
conversion. The one #115 made, the production screen inside
`RNSFHEContext::try_new`, is exactly the `try_new` row of the plain-release
table below: that is the only variant that executes the screen.

#### plain-release

| config | operation | before median ns | after median ns | Δ ns | Δ ‰ | before min–max | after min–max | output comparison |
|---|---|---|---|---|---|---|---|---|
| `secure_128` | try_new | 106,580,317 | 101,824,533 | -4,755,784 | -44 | 96,251,164–132,482,375 | 95,872,305–132,229,379 | decrypted equal |
| `secure_128` | first_encrypt | 40,296,283 | 39,440,060 | -856,223 | -21 | 38,242,877–60,648,914 | 35,725,509–49,750,797 | decrypted equal |
| `secure_128` | first_mul_dual_public | 1,041,263,815 | 990,560,399 | -50,703,416 | -48 | 892,472,333–1,220,305,749 | 839,929,090–1,195,173,312 | decrypted equal |
| `secure_128` | first_decrypt_dual | 3,526,152 | 3,097,420 | -428,732 | -121 | 2,451,324–4,692,103 | 2,416,310–4,358,204 | decrypted equal |
| `secure_128_deep` | try_new | 104,292,504 | 126,484,573 | 22,192,069 | +212 | 96,411,397–138,838,347 | 94,110,078–158,892,710 | decrypted equal |
| `secure_128_deep` | first_encrypt | 39,805,888 | 47,788,323 | 7,982,435 | +200 | 36,579,659–49,440,666 | 36,725,873–53,059,705 | decrypted equal |
| `secure_128_deep` | first_mul_dual_public | 1,055,598,126 | 1,089,101,510 | 33,503,384 | +31 | 850,909,509–1,147,154,551 | 816,849,130–1,226,053,387 | decrypted equal |
| `secure_128_deep` | first_decrypt_dual | 3,112,375 | 4,037,945 | 925,570 | +297 | 2,495,105–4,453,958 | 2,348,425–4,861,391 | decrypted equal |
| `secure_192` | try_new | 278,011,831 | 265,489,185 | -12,522,646 | -45 | 264,117,059–307,970,236 | 256,018,935–281,577,549 | decrypted equal |
| `secure_192` | first_encrypt | 98,280,719 | 98,543,869 | 263,150 | +2 | 92,658,214–111,888,566 | 88,499,603–113,345,027 | decrypted equal |
| `secure_192` | first_mul_dual_public | 2,448,833,881 | 2,426,189,260 | -22,644,621 | -9 | 2,298,345,927–2,778,000,015 | 2,283,369,884–2,578,440,224 | decrypted equal |
| `secure_192` | first_decrypt_dual | 6,893,389 | 6,860,140 | -33,249 | -4 | 6,345,015–9,606,978 | 6,169,750–10,250,961 | decrypted equal |
| `secure_256` | try_new | 320,728,329 | 307,186,901 | -13,541,428 | -42 | 305,606,902–422,226,157 | 290,282,301–339,205,997 | decrypted equal |
| `secure_256` | first_encrypt | 122,831,282 | 119,187,321 | -3,643,961 | -29 | 113,434,151–145,966,525 | 110,656,037–136,168,730 | decrypted equal |
| `secure_256` | first_mul_dual_public | 3,135,596,460 | 2,952,697,577 | -182,898,883 | -58 | 2,821,054,728–3,440,133,336 | 2,703,032,012–3,301,245,716 | decrypted equal |
| `secure_256` | first_decrypt_dual | 8,219,843 | 7,951,316 | -268,527 | -32 | 6,775,042–10,805,552 | 6,683,616–10,278,230 | decrypted equal |

#### release+debug-assertions+allow_insecure

| config | operation | before median ns | after median ns | Δ ns | Δ ‰ | before min–max | after min–max | output comparison |
|---|---|---|---|---|---|---|---|---|
| `secure_128` | try_new | 108,831,735 | 109,001,812 | 170,077 | +1 | 93,141,359–134,623,572 | 95,003,963–132,631,783 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_128` | first_encrypt | 9,423,518 | 9,375,882 | -47,636 | -5 | 8,020,715–11,818,898 | 7,471,031–12,031,111 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_128` | first_mul_dual_public | 1,044,727,614 | 1,031,637,577 | -13,090,037 | -12 | 881,668,570–1,174,384,316 | 939,578,666–1,132,578,173 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_128` | first_decrypt_dual | 3,318,451 | 3,500,042 | 181,591 | +54 | 2,744,979–5,038,969 | 2,528,569–4,537,536 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_128_deep` | try_new | 94,737,754 | 93,545,045 | -1,192,709 | -12 | 92,899,109–133,490,742 | 88,322,229–104,635,440 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_128_deep` | first_encrypt | 8,786,900 | 7,781,759 | -1,005,141 | -114 | 6,785,723–12,039,988 | 6,907,962–15,740,043 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_128_deep` | first_mul_dual_public | 981,358,825 | 795,258,263 | -186,100,562 | -189 | 850,134,977–1,112,215,209 | 750,193,898–884,819,066 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_128_deep` | first_decrypt_dual | 3,295,939 | 2,493,760 | -802,179 | -243 | 2,465,424–5,437,668 | 2,235,210–3,409,092 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_192` | try_new | 268,281,515 | 271,986,480 | 3,704,965 | +13 | 263,667,175–294,142,650 | 254,858,367–295,697,396 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_192` | first_encrypt | 23,208,516 | 22,401,757 | -806,759 | -34 | 18,095,969–30,127,495 | 18,144,549–30,934,873 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_192` | first_mul_dual_public | 2,518,879,093 | 2,583,065,166 | 64,186,073 | +25 | 2,367,977,549–2,780,036,242 | 2,276,547,310–2,851,264,545 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_192` | first_decrypt_dual | 7,076,466 | 7,191,489 | 115,023 | +16 | 6,398,487–11,030,112 | 6,044,505–12,049,330 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_256` | try_new | 306,705,778 | 303,783,004 | -2,922,774 | -9 | 291,896,516–384,909,404 | 290,164,348–337,779,585 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_256` | first_encrypt | 24,433,376 | 23,595,266 | -838,110 | -34 | 20,302,346–50,389,298 | 20,053,142–29,238,785 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_256` | first_mul_dual_public | 2,924,257,019 | 2,812,431,250 | -111,825,769 | -38 | 2,764,317,502–3,291,201,800 | 2,640,986,814–3,106,584,684 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |
| `secure_256` | first_decrypt_dual | 8,090,337 | 7,985,992 | -104,345 | -12 | 7,088,042–10,840,463 | 6,629,228–10,088,960 | encrypt_sha256 equal; mul_sha256 equal; decrypted equal |

## Issue #86: encode, validated decode and first use after decode

For a fixed corpus ciphertext (`fresh_m42`) and the `DualRNSKeySet`
(secret + public key) of each named config: JSON and bincode encode,
context-free validated decode (`from_{json,bytes}_validated`), the
context-bound decode composite described under Method, and the first
`add_dual`, `mul_dual_public` and `decrypt_dual` on (a) the in-memory
original and (b) a ciphertext and key set freshly decoded from bincode with
the context-bound path. Every decode asserted that re-encoding the decoded
value reproduces the reference bytes exactly; every first use asserted the
result ciphertext's SHA-256 equals the in-memory reference result and the
decrypted value (`84`, `1764`, `42`).

### Byte counts and encodings

The encodings are byte-identical before and after for every config and
object (also in the debug-assertion variant; manifest `output_fields`).

| config | object | encoding | before bytes | after bytes | bytes + SHA-256 | SHA-256 prefix |
|---|---|---|---|---|---|---|
| `secure_128` | ciphertext | JSON | 1,859,632 | 1,859,632 | equal | `c398570be46e90b9…` |
| `secure_128` | ciphertext | bincode | 901,175 | 901,175 | equal | `b8f5c8cca8df9ff0…` |
| `secure_128` | DualRNSKeySet | JSON | 2,297,359 | 2,297,359 | equal | `4ab28930b9a6439f…` |
| `secure_128` | DualRNSKeySet | bincode | 1,110,840 | 1,110,840 | equal | `ded1b3d533a63d5a…` |
| `secure_128_deep` | ciphertext | JSON | 1,859,459 | 1,859,459 | equal | `bf24a440a196ab71…` |
| `secure_128_deep` | ciphertext | bincode | 901,177 | 901,177 | equal | `f6243833895977af…` |
| `secure_128_deep` | DualRNSKeySet | JSON | 2,288,623 | 2,288,623 | equal | `fa333a17b728a346…` |
| `secure_128_deep` | DualRNSKeySet | bincode | 1,106,698 | 1,106,698 | equal | `9a117e325fab05e8…` |
| `secure_192` | ciphertext | JSON | 5,071,865 | 5,071,865 | equal | `de15bd4729ba6883…` |
| `secure_192` | ciphertext | bincode | 2,457,621 | 2,457,621 | equal | `9c1803f9da592427…` |
| `secure_192` | DualRNSKeySet | JSON | 6,278,130 | 6,278,130 | equal | `ce02710b26382149…` |
| `secure_192` | DualRNSKeySet | bincode | 3,033,276 | 3,033,276 | equal | `40520261f8b99f72…` |
| `secure_256` | ciphertext | JSON | 5,393,897 | 5,393,897 | equal | `fd22d4b43d0c8762…` |
| `secure_256` | ciphertext | bincode | 2,621,459 | 2,621,459 | equal | `fe40d034e786720e…` |
| `secure_256` | DualRNSKeySet | JSON | 6,678,907 | 6,678,907 | equal | `936f3f4ca1a18926…` |
| `secure_256` | DualRNSKeySet | bincode | 3,236,389 | 3,236,389 | equal | `59a9e28da64b6573…` |

### Timings

#### plain-release

| config | operation | before median ns | after median ns | Δ ns | Δ ‰ | before min–max | after min–max | output comparison |
|---|---|---|---|---|---|---|---|---|
| `secure_128` | ct_to_json | 2,147,027 | 2,107,414 | -39,613 | -18 | 2,076,388–3,861,951 | 2,066,681–2,197,086 | bytes equal; sha256 equal |
| `secure_128` | ct_to_bincode | 1,122,693 | 725,918 | -396,775 | -353 | 703,756–1,198,474 | 698,363–768,788 | bytes equal; sha256 equal |
| `secure_128` | ct_from_json_validated | 3,222,171 | 3,135,242 | -86,929 | -26 | 3,101,011–3,624,793 | 3,070,791–3,382,781 | bytes equal; sha256 equal |
| `secure_128` | ct_from_bincode_validated | 328,907 | 332,730 | 3,823 | +11 | 312,513–389,888 | 311,873–421,364 | bytes equal; sha256 equal |
| `secure_128` | ct_ctx_decode_json | 3,376,862 | 3,303,842 | -73,020 | -21 | 3,245,543–3,567,293 | 3,229,705–3,387,346 | bytes equal; sha256 equal |
| `secure_128` | ct_ctx_decode_bincode | 479,182 | 470,292 | -8,890 | -18 | 448,598–576,385 | 449,463–492,467 | bytes equal; sha256 equal |
| `secure_128` | keyset_to_json | 3,720,180 | 3,512,213 | -207,967 | -55 | 3,505,877–4,724,489 | 3,452,945–4,938,106 | bytes equal; sha256 equal |
| `secure_128` | keyset_to_bincode | 1,582,071 | 1,425,996 | -156,075 | -98 | 1,428,661–1,771,012 | 1,372,983–1,614,983 | bytes equal; sha256 equal |
| `secure_128` | keyset_from_json_validated | 5,121,785 | 5,008,297 | -113,488 | -22 | 4,778,428–6,647,518 | 4,672,909–5,888,296 | bytes equal; sha256 equal |
| `secure_128` | keyset_from_bincode_validated | 680,804 | 660,087 | -20,717 | -30 | 593,452–868,358 | 587,648–768,247 | bytes equal; sha256 equal |
| `secure_128` | first_add_dual_in_memory | 1,796,214 | 1,812,938 | 16,724 | +9 | 1,463,502–2,085,884 | 1,390,478–2,423,550 | result_sha256 equal; decrypted equal |
| `secure_128` | first_mul_dual_public_in_memory | 1,055,255,520 | 1,025,662,391 | -29,593,129 | -28 | 992,307,912–1,226,595,780 | 796,645,324–1,181,853,164 | result_sha256 equal; decrypted equal |
| `secure_128` | decrypt_dual_in_memory | 3,343,015 | 2,848,510 | -494,505 | -147 | 2,656,810–4,928,319 | 2,303,986–5,032,914 | decrypted equal |
| `secure_128` | first_add_dual_after_bincode_ctx_decode | 1,585,041 | 1,369,531 | -215,510 | -135 | 1,286,996–1,862,587 | 1,285,077–1,890,005 | result_sha256 equal; decrypted equal |
| `secure_128` | first_mul_dual_public_after_bincode_ctx_decode | 1,045,590,378 | 1,075,300,807 | 29,710,429 | +28 | 936,040,988–1,144,884,030 | 895,127,096–1,241,561,780 | result_sha256 equal; decrypted equal |
| `secure_128` | decrypt_dual_after_bincode_ctx_decode | 3,017,727 | 3,067,101 | 49,374 | +16 | 2,151,101–4,569,364 | 2,253,582–4,596,139 | decrypted equal |
| `secure_128_deep` | ct_to_json | 2,139,604 | 2,123,813 | -15,791 | -7 | 2,072,778–2,349,471 | 2,076,067–2,278,594 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_to_bincode | 732,578 | 727,631 | -4,947 | -6 | 699,075–765,786 | 706,733–812,920 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_from_json_validated | 3,229,597 | 3,189,453 | -40,144 | -12 | 3,112,459–4,923,221 | 3,118,784–3,945,679 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_from_bincode_validated | 364,748 | 329,202 | -35,546 | -97 | 315,692–553,567 | 312,320–345,387 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_ctx_decode_json | 4,031,715 | 3,287,374 | -744,341 | -184 | 3,305,279–5,015,947 | 3,236,620–3,467,673 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_ctx_decode_bincode | 486,832 | 475,465 | -11,367 | -23 | 455,346–578,384 | 449,258–548,674 | bytes equal; sha256 equal |
| `secure_128_deep` | keyset_to_json | 4,501,373 | 3,296,790 | -1,204,583 | -267 | 3,334,977–5,459,892 | 3,224,915–3,497,587 | bytes equal; sha256 equal |
| `secure_128_deep` | keyset_to_bincode | 2,061,949 | 1,437,693 | -624,256 | -302 | 1,995,046–2,138,357 | 1,371,061–1,521,521 | bytes equal; sha256 equal |
| `secure_128_deep` | keyset_from_json_validated | 7,852,495 | 4,728,790 | -3,123,705 | -397 | 6,150,484–8,148,752 | 4,637,187–5,204,115 | bytes equal; sha256 equal |
| `secure_128_deep` | keyset_from_bincode_validated | 932,494 | 663,995 | -268,499 | -287 | 849,961–1,160,891 | 546,265–738,615 | bytes equal; sha256 equal |
| `secure_128_deep` | first_add_dual_in_memory | 1,475,819 | 1,611,862 | 136,043 | +92 | 1,393,395–3,049,110 | 1,401,497–3,579,590 | result_sha256 equal; decrypted equal |
| `secure_128_deep` | first_mul_dual_public_in_memory | 946,583,119 | 1,046,291,124 | 99,708,005 | +105 | 827,973,254–1,088,910,934 | 860,566,026–1,150,923,311 | result_sha256 equal; decrypted equal |
| `secure_128_deep` | decrypt_dual_in_memory | 2,592,048 | 2,956,318 | 364,270 | +140 | 2,219,779–5,610,149 | 2,254,159–4,601,551 | decrypted equal |
| `secure_128_deep` | first_add_dual_after_bincode_ctx_decode | 1,443,489 | 1,361,100 | -82,389 | -57 | 1,289,158–1,810,092 | 1,265,095–1,792,532 | result_sha256 equal; decrypted equal |
| `secure_128_deep` | first_mul_dual_public_after_bincode_ctx_decode | 1,048,452,898 | 839,393,650 | -209,059,248 | -199 | 982,493,005–1,244,806,879 | 785,251,109–957,151,809 | result_sha256 equal; decrypted equal |
| `secure_128_deep` | decrypt_dual_after_bincode_ctx_decode | 3,423,977 | 2,404,492 | -1,019,485 | -297 | 2,231,434–4,761,870 | 2,152,496–5,596,494 | decrypted equal |
| `secure_192` | ct_to_json | 6,248,126 | 6,059,962 | -188,164 | -30 | 5,850,595–10,631,415 | 5,714,712–10,111,843 | bytes equal; sha256 equal |
| `secure_192` | ct_to_bincode | 2,006,404 | 2,014,548 | 8,144 | +4 | 1,917,419–2,358,968 | 1,979,648–2,352,587 | bytes equal; sha256 equal |
| `secure_192` | ct_from_json_validated | 8,681,818 | 8,396,084 | -285,734 | -32 | 8,273,282–8,971,581 | 8,189,501–8,885,432 | bytes equal; sha256 equal |
| `secure_192` | ct_from_bincode_validated | 909,190 | 888,827 | -20,363 | -22 | 882,568–1,343,602 | 852,600–988,410 | bytes equal; sha256 equal |
| `secure_192` | ct_ctx_decode_json | 9,550,556 | 8,802,074 | -748,482 | -78 | 8,832,965–14,543,761 | 8,523,481–10,407,803 | bytes equal; sha256 equal |
| `secure_192` | ct_ctx_decode_bincode | 1,317,141 | 1,274,872 | -42,269 | -32 | 1,256,773–2,197,612 | 1,194,870–1,773,231 | bytes equal; sha256 equal |
| `secure_192` | keyset_to_json | 9,893,391 | 8,916,319 | -977,072 | -98 | 9,629,351–15,061,488 | 8,436,817–9,695,352 | bytes equal; sha256 equal |
| `secure_192` | keyset_to_bincode | 4,397,808 | 4,091,504 | -306,304 | -69 | 4,161,692–5,669,869 | 3,865,321–4,335,041 | bytes equal; sha256 equal |
| `secure_192` | keyset_from_json_validated | 12,974,753 | 12,648,532 | -326,221 | -25 | 12,789,199–13,266,209 | 12,232,602–14,070,373 | bytes equal; sha256 equal |
| `secure_192` | keyset_from_bincode_validated | 1,949,329 | 1,836,350 | -112,979 | -57 | 1,869,699–2,031,397 | 1,761,451–2,104,512 | bytes equal; sha256 equal |
| `secure_192` | first_add_dual_in_memory | 4,089,782 | 4,098,640 | 8,858 | +2 | 3,782,240–5,504,905 | 3,821,506–5,756,439 | result_sha256 equal; decrypted equal |
| `secure_192` | first_mul_dual_public_in_memory | 2,452,777,736 | 2,433,362,590 | -19,415,146 | -7 | 2,323,727,534–2,849,533,222 | 2,314,515,512–2,885,380,894 | result_sha256 equal; decrypted equal |
| `secure_192` | decrypt_dual_in_memory | 7,307,508 | 6,740,703 | -566,805 | -77 | 6,038,860–8,426,499 | 6,176,086–8,735,941 | decrypted equal |
| `secure_192` | first_add_dual_after_bincode_ctx_decode | 3,899,184 | 3,850,820 | -48,364 | -12 | 3,517,753–4,877,639 | 3,569,166–4,899,790 | result_sha256 equal; decrypted equal |
| `secure_192` | first_mul_dual_public_after_bincode_ctx_decode | 2,564,682,676 | 2,625,873,142 | 61,190,466 | +23 | 2,337,166,245–2,831,089,170 | 2,385,657,117–3,110,495,482 | result_sha256 equal; decrypted equal |
| `secure_192` | decrypt_dual_after_bincode_ctx_decode | 7,549,471 | 7,520,788 | -28,683 | -3 | 5,948,310–11,613,307 | 6,296,892–10,445,865 | decrypted equal |
| `secure_256` | ct_to_json | 6,512,947 | 6,106,785 | -406,162 | -62 | 6,223,111–9,124,427 | 5,736,827–9,337,721 | bytes equal; sha256 equal |
| `secure_256` | ct_to_bincode | 2,411,748 | 2,109,565 | -302,183 | -125 | 2,144,160–5,170,138 | 2,002,028–2,233,925 | bytes equal; sha256 equal |
| `secure_256` | ct_from_json_validated | 10,692,267 | 9,060,959 | -1,631,308 | -152 | 9,114,854–14,011,275 | 8,586,125–11,032,025 | bytes equal; sha256 equal |
| `secure_256` | ct_from_bincode_validated | 1,123,269 | 937,883 | -185,386 | -165 | 953,304–1,571,373 | 863,428–1,630,213 | bytes equal; sha256 equal |
| `secure_256` | ct_ctx_decode_json | 9,835,107 | 9,193,029 | -642,078 | -65 | 9,424,663–15,810,162 | 8,373,568–11,245,318 | bytes equal; sha256 equal |
| `secure_256` | ct_ctx_decode_bincode | 1,420,606 | 1,285,998 | -134,608 | -94 | 1,368,362–1,701,834 | 1,177,423–1,408,674 | bytes equal; sha256 equal |
| `secure_256` | keyset_to_json | 9,893,991 | 8,907,250 | -986,741 | -99 | 9,538,501–14,798,291 | 8,269,778–9,689,951 | bytes equal; sha256 equal |
| `secure_256` | keyset_to_bincode | 4,821,615 | 4,374,498 | -447,117 | -92 | 4,452,957–6,134,332 | 4,142,961–5,010,326 | bytes equal; sha256 equal |
| `secure_256` | keyset_from_json_validated | 14,351,483 | 13,487,740 | -863,743 | -60 | 13,334,061–21,722,662 | 12,148,855–15,763,666 | bytes equal; sha256 equal |
| `secure_256` | keyset_from_bincode_validated | 2,080,265 | 1,978,656 | -101,609 | -48 | 1,958,369–2,436,065 | 1,837,889–2,138,837 | bytes equal; sha256 equal |
| `secure_256` | first_add_dual_in_memory | 5,053,144 | 4,646,867 | -406,277 | -80 | 4,356,766–6,293,308 | 4,214,885–5,954,683 | result_sha256 equal; decrypted equal |
| `secure_256` | first_mul_dual_public_in_memory | 3,503,205,104 | 3,006,336,749 | -496,868,355 | -141 | 3,109,557,271–3,967,922,818 | 2,643,396,540–3,591,513,381 | result_sha256 equal; decrypted equal |
| `secure_256` | decrypt_dual_in_memory | 9,498,003 | 8,482,171 | -1,015,832 | -106 | 7,728,276–15,220,340 | 6,261,866–10,645,007 | decrypted equal |
| `secure_256` | first_add_dual_after_bincode_ctx_decode | 4,558,788 | 4,005,304 | -553,484 | -121 | 3,777,162–5,262,150 | 3,822,093–4,609,629 | result_sha256 equal; decrypted equal |
| `secure_256` | first_mul_dual_public_after_bincode_ctx_decode | 3,377,649,098 | 2,832,161,119 | -545,487,979 | -161 | 3,086,235,357–3,680,844,839 | 2,688,164,102–3,128,564,162 | result_sha256 equal; decrypted equal |
| `secure_256` | decrypt_dual_after_bincode_ctx_decode | 8,131,677 | 7,607,310 | -524,367 | -64 | 6,714,080–12,021,883 | 6,537,230–11,651,784 | decrypted equal |

#### release+debug-assertions+allow_insecure

| config | operation | before median ns | after median ns | Δ ns | Δ ‰ | before min–max | after min–max | output comparison |
|---|---|---|---|---|---|---|---|---|
| `secure_128` | ct_to_json | 3,712,397 | 2,400,758 | -1,311,639 | -353 | 3,667,336–3,825,596 | 2,296,292–2,750,285 | bytes equal; sha256 equal |
| `secure_128` | ct_to_bincode | 1,387,874 | 813,999 | -573,875 | -413 | 1,309,897–1,467,656 | 774,231–995,270 | bytes equal; sha256 equal |
| `secure_128` | ct_from_json_validated | 5,423,458 | 3,309,595 | -2,113,863 | -389 | 5,256,177–5,672,127 | 3,215,817–3,749,403 | bytes equal; sha256 equal |
| `secure_128` | ct_from_bincode_validated | 630,939 | 281,311 | -349,628 | -554 | 603,428–675,347 | 264,575–362,058 | bytes equal; sha256 equal |
| `secure_128` | ct_ctx_decode_json | 5,578,276 | 3,667,642 | -1,910,634 | -342 | 5,428,432–5,810,233 | 3,376,652–4,516,708 | bytes equal; sha256 equal |
| `secure_128` | ct_ctx_decode_bincode | 825,070 | 417,787 | -407,283 | -493 | 782,971–857,026 | 399,924–453,977 | bytes equal; sha256 equal |
| `secure_128` | keyset_to_json | 4,001,151 | 3,854,804 | -146,347 | -36 | 3,821,137–6,968,900 | 3,816,974–4,868,620 | bytes equal; sha256 equal |
| `secure_128` | keyset_to_bincode | 1,571,583 | 1,525,735 | -45,848 | -29 | 1,487,749–1,970,257 | 1,462,509–1,643,031 | bytes equal; sha256 equal |
| `secure_128` | keyset_from_json_validated | 4,883,038 | 5,122,847 | 239,809 | +49 | 4,721,983–5,849,813 | 4,893,165–8,694,941 | bytes equal; sha256 equal |
| `secure_128` | keyset_from_bincode_validated | 816,776 | 721,155 | -95,621 | -117 | 747,586–1,144,094 | 632,629–1,069,625 | bytes equal; sha256 equal |
| `secure_128` | first_add_dual_in_memory | 1,775,226 | 1,489,875 | -285,351 | -160 | 1,409,196–2,731,156 | 1,365,269–2,359,398 | result_sha256 equal; decrypted equal |
| `secure_128` | first_mul_dual_public_in_memory | 981,354,020 | 973,255,678 | -8,098,342 | -8 | 876,426,849–1,146,280,850 | 755,967,087–1,073,510,484 | result_sha256 equal; decrypted equal |
| `secure_128` | decrypt_dual_in_memory | 2,991,262 | 2,939,123 | -52,139 | -17 | 2,402,843–4,977,044 | 2,177,757–3,983,087 | decrypted equal |
| `secure_128` | first_add_dual_after_bincode_ctx_decode | 1,447,737 | 1,317,391 | -130,346 | -90 | 1,293,718–1,917,220 | 1,252,277–1,553,261 | result_sha256 equal; decrypted equal |
| `secure_128` | first_mul_dual_public_after_bincode_ctx_decode | 987,916,411 | 791,396,493 | -196,519,918 | -198 | 842,906,776–1,140,664,099 | 737,341,816–830,359,053 | result_sha256 equal; decrypted equal |
| `secure_128` | decrypt_dual_after_bincode_ctx_decode | 3,196,395 | 2,344,832 | -851,563 | -266 | 2,443,284–4,302,754 | 2,132,066–3,817,045 | decrypted equal |
| `secure_128_deep` | ct_to_json | 2,389,573 | 2,148,757 | -240,816 | -100 | 2,214,169–3,255,209 | 1,979,044–2,323,257 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_to_bincode | 808,450 | 725,849 | -82,601 | -102 | 774,983–921,745 | 666,631–777,455 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_from_json_validated | 3,288,167 | 3,011,489 | -276,678 | -84 | 3,114,420–4,654,494 | 2,769,647–3,247,115 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_from_bincode_validated | 454,780 | 276,237 | -178,543 | -392 | 439,534–527,459 | 245,616–323,594 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_ctx_decode_json | 3,482,773 | 3,370,704 | -112,069 | -32 | 3,209,427–5,222,734 | 3,246,390–3,526,879 | bytes equal; sha256 equal |
| `secure_128_deep` | ct_ctx_decode_bincode | 604,203 | 411,425 | -192,778 | -319 | 575,426–885,398 | 375,200–484,739 | bytes equal; sha256 equal |
| `secure_128_deep` | keyset_to_json | 3,727,585 | 3,640,865 | -86,720 | -23 | 3,573,703–5,273,811 | 3,400,026–3,717,074 | bytes equal; sha256 equal |
| `secure_128_deep` | keyset_to_bincode | 1,494,344 | 1,510,504 | 16,160 | +10 | 1,429,664–1,727,018 | 1,410,493–1,679,385 | bytes equal; sha256 equal |
| `secure_128_deep` | keyset_from_json_validated | 4,831,096 | 4,610,959 | -220,137 | -45 | 4,675,625–4,938,943 | 4,239,054–4,824,872 | bytes equal; sha256 equal |
| `secure_128_deep` | keyset_from_bincode_validated | 787,272 | 639,053 | -148,219 | -188 | 744,951–856,842 | 548,498–684,846 | bytes equal; sha256 equal |
| `secure_128_deep` | first_add_dual_in_memory | 1,749,227 | 1,405,544 | -343,683 | -196 | 1,414,970–2,275,586 | 1,294,164–1,717,123 | result_sha256 equal; decrypted equal |
| `secure_128_deep` | first_mul_dual_public_in_memory | 1,041,222,694 | 767,033,709 | -274,188,985 | -263 | 948,509,028–1,178,076,213 | 727,592,805–835,940,225 | result_sha256 equal; decrypted equal |
| `secure_128_deep` | decrypt_dual_in_memory | 3,335,689 | 2,301,156 | -1,034,533 | -310 | 2,362,094–5,423,694 | 2,152,051–4,117,934 | decrypted equal |
| `secure_128_deep` | first_add_dual_after_bincode_ctx_decode | 1,555,743 | 1,369,874 | -185,869 | -119 | 1,268,838–2,852,408 | 1,251,332–1,815,730 | result_sha256 equal; decrypted equal |
| `secure_128_deep` | first_mul_dual_public_after_bincode_ctx_decode | 1,061,269,578 | 792,458,841 | -268,810,737 | -253 | 944,180,831–1,213,144,384 | 750,279,359–879,438,981 | result_sha256 equal; decrypted equal |
| `secure_128_deep` | decrypt_dual_after_bincode_ctx_decode | 3,516,059 | 2,320,394 | -1,195,665 | -340 | 2,396,585–6,406,156 | 2,103,317–4,514,229 | decrypted equal |
| `secure_192` | ct_to_json | 6,118,860 | 6,071,065 | -47,795 | -7 | 5,603,324–7,832,520 | 5,720,889–8,518,446 | bytes equal; sha256 equal |
| `secure_192` | ct_to_bincode | 2,144,296 | 2,159,871 | 15,575 | +7 | 2,069,718–3,997,933 | 1,982,622–2,608,492 | bytes equal; sha256 equal |
| `secure_192` | ct_from_json_validated | 8,729,557 | 8,900,137 | 170,580 | +19 | 7,767,272–11,839,048 | 7,990,082–9,173,605 | bytes equal; sha256 equal |
| `secure_192` | ct_from_bincode_validated | 1,197,855 | 736,838 | -461,017 | -384 | 1,142,980–1,337,666 | 692,940–898,876 | bytes equal; sha256 equal |
| `secure_192` | ct_ctx_decode_json | 8,767,371 | 9,580,450 | 813,079 | +92 | 8,194,057–9,911,038 | 8,958,981–10,956,249 | bytes equal; sha256 equal |
| `secure_192` | ct_ctx_decode_bincode | 1,589,287 | 1,178,938 | -410,349 | -258 | 1,550,808–1,677,131 | 983,917–1,598,017 | bytes equal; sha256 equal |
| `secure_192` | keyset_to_json | 9,737,183 | 9,894,610 | 157,427 | +16 | 9,503,640–10,165,976 | 9,340,841–10,990,010 | bytes equal; sha256 equal |
| `secure_192` | keyset_to_bincode | 4,379,344 | 4,457,582 | 78,238 | +17 | 4,195,018–4,827,823 | 4,250,485–4,971,017 | bytes equal; sha256 equal |
| `secure_192` | keyset_from_json_validated | 12,732,916 | 13,146,860 | 413,944 | +32 | 12,107,964–15,218,990 | 12,393,714–14,280,753 | bytes equal; sha256 equal |
| `secure_192` | keyset_from_bincode_validated | 2,315,808 | 2,007,295 | -308,513 | -133 | 2,067,703–2,617,116 | 1,865,164–2,923,692 | bytes equal; sha256 equal |
| `secure_192` | first_add_dual_in_memory | 4,146,582 | 4,026,917 | -119,665 | -28 | 3,782,854–9,410,885 | 3,872,493–7,055,021 | result_sha256 equal; decrypted equal |
| `secure_192` | first_mul_dual_public_in_memory | 2,427,496,240 | 2,416,448,977 | -11,047,263 | -4 | 2,267,904,585–2,592,838,459 | 2,237,142,508–2,508,432,566 | result_sha256 equal; decrypted equal |
| `secure_192` | decrypt_dual_in_memory | 6,946,110 | 6,594,784 | -351,326 | -50 | 6,057,269–10,616,443 | 5,865,292–8,698,391 | decrypted equal |
| `secure_192` | first_add_dual_after_bincode_ctx_decode | 3,700,491 | 3,647,732 | -52,759 | -14 | 3,339,642–3,988,940 | 3,475,355–4,189,618 | result_sha256 equal; decrypted equal |
| `secure_192` | first_mul_dual_public_after_bincode_ctx_decode | 2,427,024,754 | 2,365,438,618 | -61,586,136 | -25 | 2,311,873,030–2,610,540,587 | 2,188,034,717–2,517,140,875 | result_sha256 equal; decrypted equal |
| `secure_192` | decrypt_dual_after_bincode_ctx_decode | 6,531,384 | 6,520,965 | -10,419 | -1 | 5,948,865–10,446,296 | 5,936,816–8,362,310 | decrypted equal |
| `secure_256` | ct_to_json | 7,342,198 | 6,590,096 | -752,102 | -102 | 7,050,767–9,830,902 | 6,282,516–8,879,272 | bytes equal; sha256 equal |
| `secure_256` | ct_to_bincode | 2,497,303 | 2,333,860 | -163,443 | -65 | 2,377,274–4,233,255 | 2,237,790–2,385,010 | bytes equal; sha256 equal |
| `secure_256` | ct_from_json_validated | 9,691,886 | 9,392,490 | -299,396 | -30 | 9,439,812–10,377,288 | 8,619,433–9,687,479 | bytes equal; sha256 equal |
| `secure_256` | ct_from_bincode_validated | 1,399,443 | 807,989 | -591,454 | -422 | 1,351,222–1,510,543 | 737,498–861,856 | bytes equal; sha256 equal |
| `secure_256` | ct_ctx_decode_json | 10,248,066 | 9,714,195 | -533,871 | -52 | 9,931,324–17,076,227 | 8,878,450–11,432,006 | bytes equal; sha256 equal |
| `secure_256` | ct_ctx_decode_bincode | 1,844,249 | 1,223,298 | -620,951 | -336 | 1,748,936–2,072,010 | 1,147,975–1,361,736 | bytes equal; sha256 equal |
| `secure_256` | keyset_to_json | 11,265,667 | 10,745,914 | -519,753 | -46 | 10,814,459–12,214,788 | 10,000,632–13,033,686 | bytes equal; sha256 equal |
| `secure_256` | keyset_to_bincode | 5,076,132 | 4,568,771 | -507,361 | -99 | 4,824,741–5,650,533 | 4,486,543–5,043,757 | bytes equal; sha256 equal |
| `secure_256` | keyset_from_json_validated | 14,818,470 | 14,180,278 | -638,192 | -43 | 13,906,996–18,016,694 | 13,355,407–14,497,434 | bytes equal; sha256 equal |
| `secure_256` | keyset_from_bincode_validated | 2,867,630 | 2,159,029 | -708,601 | -247 | 2,544,206–4,731,252 | 1,908,792–2,270,971 | bytes equal; sha256 equal |
| `secure_256` | first_add_dual_in_memory | 4,484,440 | 4,400,078 | -84,362 | -18 | 4,189,850–5,793,171 | 4,085,613–6,339,362 | result_sha256 equal; decrypted equal |
| `secure_256` | first_mul_dual_public_in_memory | 2,830,741,822 | 2,761,994,419 | -68,747,403 | -24 | 2,672,786,462–3,120,335,448 | 2,650,294,701–2,933,382,507 | result_sha256 equal; decrypted equal |
| `secure_256` | decrypt_dual_in_memory | 7,407,758 | 7,670,693 | 262,935 | +35 | 6,099,712–9,161,704 | 6,465,361–9,379,751 | decrypted equal |
| `secure_256` | first_add_dual_after_bincode_ctx_decode | 4,291,222 | 4,138,765 | -152,457 | -35 | 3,865,383–5,370,427 | 3,879,648–4,973,393 | result_sha256 equal; decrypted equal |
| `secure_256` | first_mul_dual_public_after_bincode_ctx_decode | 2,895,235,880 | 2,842,974,228 | -52,261,652 | -18 | 2,671,787,660–3,400,228,449 | 2,714,832,227–3,037,425,874 | result_sha256 equal; decrypted equal |
| `secure_256` | decrypt_dual_after_bincode_ctx_decode | 8,716,435 | 7,809,549 | -906,886 | -104 | 6,617,333–11,637,770 | 6,518,581–10,262,837 | decrypted equal |

## Issue #84: diagnostic margins and `try_decrypt_dual`

### Exact margin vectors

`decrypt_dual_with_diagnostics` and `try_decrypt_dual` on all 25 corpus
entries. "half" is whether the plaintext lies in the upper half
(`m > t/2`), the branch #84 repaired. Full-level ciphertexts take the U256
route (for every named chain `Q*t` exceeds 2^128 at full level); level-3
ciphertexts take the u128 route. The vectors below are from the
plain-release runs; the debug-assertion runs produced identical vectors
(manifest `nine65.da.diagnostics_vectors`).

The last column is an independent check done by `assemble_manifest.py` with
Python arbitrary-precision integers, using only the published primes, `t`
and the two margins. In the lower half the fix must leave the margin
unchanged. In the upper half the old ideal point `Q - m*Delta` and the new
one `Q - k*Delta` (`k = t - m`) differ by exactly `g = (2m - t)*Delta`, so
with `h = floor(Delta/2)` the two margins must satisfy either
`after - before = g` (phase beyond the new ideal point) or
`after + before = 2h - g` (phase short of it). Every unsaturated upper-half
entry satisfies one of the two exactly. For `secure_192` and `secure_256` at
full level `Delta/2` exceeds `i128`, and `u256_diff_to_i128` saturates the
margin to `+-(2^127 - 1)` on both commits (behaviour #84 asked to preserve);
those entries show the sign flip only.

Before the fix, `try_decrypt_dual` refused **every** upper-half ciphertext in
the corpus (fresh, depth-1 product and level-3 alike) with `NoiseExhausted`;
after it, every corpus entry decrypts. Decoded plaintexts are identical
before and after for all entries, as #84 requires.

#### `secure_128`

| entry | level | half | decoded before | decoded after | margin before | margin after | try_decrypt_dual before | after | exact integer cross-check |
|---|---|---|---|---|---|---|---|---|---|
| `fresh_m0` | 4 | lower | 0 | 0 | `2662308721414706769365296433595` | `2662308721414706769365296433595` | ok | ok | lower-half: unchanged |
| `fresh_m1` | 4 | lower | 1 | 1 | `2662308721414706769365296433607` | `2662308721414706769365296433607` | ok | ok | lower-half: unchanged |
| `fresh_m2` | 4 | lower | 2 | 2 | `2662308721414706769365296433802` | `2662308721414706769365296433802` | ok | ok | lower-half: unchanged |
| `fresh_m3` | 4 | lower | 3 | 3 | `2662308721414706769365296433829` | `2662308721414706769365296433829` | ok | ok | lower-half: unchanged |
| `fresh_m42` | 4 | lower | 42 | 42 | `2662308721414706769365296433693` | `2662308721414706769365296433693` | ok | ok | lower-half: unchanged |
| `fresh_m32767` | 4 | lower | 32767 | 32767 | `2662308721414706769365296433796` | `2662308721414706769365296433796` | ok | ok | lower-half: unchanged |
| `fresh_m32768` | 4 | lower | 32768 | 32768 | `2662308721414706769365296433597` | `2662308721414706769365296433597` | ok | ok | lower-half: unchanged |
| `fresh_m32769` | 4 | upper | 32769 | 32769 | `-2662308721414706769365296406511` | `2662308721414706769365296406510` | err:required_mb=4547750555790270447 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `fresh_m65535` | 4 | upper | 65535 | 65535 | `-348935492572218542726862577100229337` | `2662308721414706769365296406556` | err:required_mb=-267915047654815015 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `fresh_m65536` | 4 | upper | 65536 | 65536 | `-348946141807104201553940038285964600` | `2662308721414706769365296406489` | err:required_mb=-523656898203175624 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `mul_1x2` | 4 | lower | 2 | 2 | `2662308721414706769364918169511` | `2662308721414706769364918169511` | ok | ok | lower-half: unchanged |
| `mul_42x3` | 4 | lower | 126 | 126 | `2662308721414706769365283478162` | `2662308721414706769365283478162` | ok | ok | lower-half: unchanged |
| `mul_65536x2` | 4 | upper | 65535 | 65535 | `-348935492572218542726862577190773205` | `2662308721414706769365205917240` | err:required_mb=-267915047564271147 | ok | upper-half: case A (after - before = (2m-t)*Delta) |
| `mul_65535x1` | 4 | upper | 65535 | 65535 | `-348935492572218542726862576698407440` | `2662308721414706769364894584659` | err:required_mb=-267915048056636912 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `mul_32769x1` | 4 | upper | 32769 | 32769 | `-2662308721414706769365273921745` | `2662308721414706769365273921744` | err:required_mb=4547750555767785681 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `lvl3_m0` | 3 | lower | 0 | 0 | `5667355903019545049193` | `5667355903019545049193` | ok | ok | lower-half: unchanged |
| `lvl3_m1` | 3 | lower | 1 | 1 | `5667355903019545049174` | `5667355903019545049174` | ok | ok | lower-half: unchanged |
| `lvl3_m2` | 3 | lower | 2 | 2 | `5667355903019545049193` | `5667355903019545049193` | ok | ok | lower-half: unchanged |
| `lvl3_m3` | 3 | lower | 3 | 3 | `5667355903019545049201` | `5667355903019545049201` | ok | ok | lower-half: unchanged |
| `lvl3_m42` | 3 | lower | 42 | 42 | `5667355903019545049197` | `5667355903019545049197` | ok | ok | lower-half: unchanged |
| `lvl3_m32767` | 3 | lower | 32767 | 32767 | `5667355903019545030921` | `5667355903019545030921` | ok | ok | lower-half: unchanged |
| `lvl3_m32768` | 3 | lower | 32768 | 32768 | `5667355903019545030903` | `5667355903019545030903` | ok | ok | lower-half: unchanged |
| `lvl3_m32769` | 3 | upper | 32769 | 32769 | `-5667355903019545030893` | `5667355903019545030893` | err:required_mb=4205472390712684781 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `lvl3_m65535` | 3 | upper | 65535 | 65535 | `-742792001429256671874839723` | `5667355903019545049203` | err:required_mb=1525966319029384363 | ok | upper-half: case A (after - before = (2m-t)*Delta) |
| `lvl3_m65536` | 3 | upper | 65536 | 65536 | `-742814670852868750055036557` | `5667355903019545049209` | err:required_mb=-98888191829354867 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |

#### `secure_128_deep`

| entry | level | half | decoded before | decoded after | margin before | margin after | try_decrypt_dual before | after | exact integer cross-check |
|---|---|---|---|---|---|---|---|---|---|
| `fresh_m0` | 4 | lower | 0 | 0 | `2662308721414706769365296433743` | `2662308721414706769365296433743` | ok | ok | lower-half: unchanged |
| `fresh_m1` | 4 | lower | 1 | 1 | `2662308721414706769365296433687` | `2662308721414706769365296433687` | ok | ok | lower-half: unchanged |
| `fresh_m2` | 4 | lower | 2 | 2 | `2662308721414706769365296433777` | `2662308721414706769365296433777` | ok | ok | lower-half: unchanged |
| `fresh_m3` | 4 | lower | 3 | 3 | `2662308721414706769365296433745` | `2662308721414706769365296433745` | ok | ok | lower-half: unchanged |
| `fresh_m42` | 4 | lower | 42 | 42 | `2662308721414706769365296433796` | `2662308721414706769365296433796` | ok | ok | lower-half: unchanged |
| `fresh_m32767` | 4 | lower | 32767 | 32767 | `2662308721414706769365296433766` | `2662308721414706769365296433766` | ok | ok | lower-half: unchanged |
| `fresh_m32768` | 4 | lower | 32768 | 32768 | `2662308721414706769365296433721` | `2662308721414706769365296433721` | ok | ok | lower-half: unchanged |
| `fresh_m32769` | 4 | upper | 32769 | 32769 | `-2662308721414706769365296406574` | `2662308721414706769365296406573` | err:required_mb=4547750555790270510 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `fresh_m65535` | 4 | upper | 65535 | 65535 | `-348935492572218542726862577100229111` | `2662308721414706769365296406330` | err:required_mb=-267915047654815241 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `fresh_m65536` | 4 | upper | 65536 | 65536 | `-348946141807104201553940038285964482` | `2662308721414706769365296406371` | err:required_mb=-523656898203175742 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `mul_1x2` | 4 | lower | 2 | 2 | `2662308721414706769364723937603` | `2662308721414706769364723937603` | ok | ok | lower-half: unchanged |
| `mul_42x3` | 4 | lower | 126 | 126 | `2662308721414706769365296164602` | `2662308721414706769365296164602` | ok | ok | lower-half: unchanged |
| `mul_65536x2` | 4 | upper | 65535 | 65535 | `-348935492572218542726862577218585596` | `2662308721414706769365178104849` | err:required_mb=-267915047536458756 | ok | upper-half: case A (after - before = (2m-t)*Delta) |
| `mul_65535x1` | 4 | upper | 65535 | 65535 | `-348935492572218542726862577300402161` | `2662308721414706769365096288284` | err:required_mb=-267915047454642191 | ok | upper-half: case A (after - before = (2m-t)*Delta) |
| `mul_32769x1` | 4 | upper | 32769 | 32769 | `-2662308721414706769365642153851` | `2662308721414706769364950713814` | err:required_mb=4547750556136017787 | ok | upper-half: case A (after - before = (2m-t)*Delta) |
| `lvl3_m0` | 3 | lower | 0 | 0 | `5667355903019545049170` | `5667355903019545049170` | ok | ok | lower-half: unchanged |
| `lvl3_m1` | 3 | lower | 1 | 1 | `5667355903019545049193` | `5667355903019545049193` | ok | ok | lower-half: unchanged |
| `lvl3_m2` | 3 | lower | 2 | 2 | `5667355903019545049193` | `5667355903019545049193` | ok | ok | lower-half: unchanged |
| `lvl3_m3` | 3 | lower | 3 | 3 | `5667355903019545049198` | `5667355903019545049198` | ok | ok | lower-half: unchanged |
| `lvl3_m42` | 3 | lower | 42 | 42 | `5667355903019545049172` | `5667355903019545049172` | ok | ok | lower-half: unchanged |
| `lvl3_m32767` | 3 | lower | 32767 | 32767 | `5667355903019545030869` | `5667355903019545030869` | ok | ok | lower-half: unchanged |
| `lvl3_m32768` | 3 | lower | 32768 | 32768 | `5667355903019545030909` | `5667355903019545030909` | ok | ok | lower-half: unchanged |
| `lvl3_m32769` | 3 | upper | 32769 | 32769 | `-5667355903019545030908` | `5667355903019545030908` | err:required_mb=4205472390712684796 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `lvl3_m65535` | 3 | upper | 65535 | 65535 | `-742792001429256671874839741` | `5667355903019545049185` | err:required_mb=1525966319029384381 | ok | upper-half: case A (after - before = (2m-t)*Delta) |
| `lvl3_m65536` | 3 | upper | 65536 | 65536 | `-742814670852868750055036514` | `5667355903019545049166` | err:required_mb=-98888191829354910 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |

#### `secure_192`

| entry | level | half | decoded before | decoded after | margin before | margin after | try_decrypt_dual before | after | exact integer cross-check |
|---|---|---|---|---|---|---|---|---|---|
| `fresh_m0` | 5 | lower | 0 | 0 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m1` | 5 | lower | 1 | 1 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m2` | 5 | lower | 2 | 2 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m3` | 5 | lower | 3 | 3 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m42` | 5 | lower | 42 | 42 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m32767` | 5 | lower | 32767 | 32767 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m32768` | 5 | lower | 32768 | 32768 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m32769` | 5 | upper | 32769 | 32769 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `fresh_m65535` | 5 | upper | 65535 | 65535 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `fresh_m65536` | 5 | upper | 65536 | 65536 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `mul_1x2` | 5 | lower | 2 | 2 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `mul_42x3` | 5 | lower | 126 | 126 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `mul_65536x2` | 5 | upper | 65535 | 65535 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `mul_65535x1` | 5 | upper | 65535 | 65535 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `mul_32769x1` | 5 | upper | 32769 | 32769 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `lvl3_m0` | 3 | lower | 0 | 0 | `5667355903019545049195` | `5667355903019545049195` | ok | ok | lower-half: unchanged |
| `lvl3_m1` | 3 | lower | 1 | 1 | `5667355903019545049190` | `5667355903019545049190` | ok | ok | lower-half: unchanged |
| `lvl3_m2` | 3 | lower | 2 | 2 | `5667355903019545049187` | `5667355903019545049187` | ok | ok | lower-half: unchanged |
| `lvl3_m3` | 3 | lower | 3 | 3 | `5667355903019545049159` | `5667355903019545049159` | ok | ok | lower-half: unchanged |
| `lvl3_m42` | 3 | lower | 42 | 42 | `5667355903019545049176` | `5667355903019545049176` | ok | ok | lower-half: unchanged |
| `lvl3_m32767` | 3 | lower | 32767 | 32767 | `5667355903019545030934` | `5667355903019545030934` | ok | ok | lower-half: unchanged |
| `lvl3_m32768` | 3 | lower | 32768 | 32768 | `5667355903019545030914` | `5667355903019545030914` | ok | ok | lower-half: unchanged |
| `lvl3_m32769` | 3 | upper | 32769 | 32769 | `-5667355903019545030958` | `5667355903019545030958` | err:required_mb=4205472390712684846 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `lvl3_m65535` | 3 | upper | 65535 | 65535 | `-742792001429256671874839643` | `5667355903019545049139` | err:required_mb=1525966319029384283 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `lvl3_m65536` | 3 | upper | 65536 | 65536 | `-742814670852868750055036542` | `5667355903019545049194` | err:required_mb=-98888191829354882 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |

#### `secure_256`

| entry | level | half | decoded before | decoded after | margin before | margin after | try_decrypt_dual before | after | exact integer cross-check |
|---|---|---|---|---|---|---|---|---|---|
| `fresh_m0` | 6 | lower | 0 | 0 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m1` | 6 | lower | 1 | 1 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m2` | 6 | lower | 2 | 2 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m3` | 6 | lower | 3 | 3 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m42` | 6 | lower | 42 | 42 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m32767` | 6 | lower | 32767 | 32767 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m32768` | 6 | lower | 32768 | 32768 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `fresh_m32769` | 6 | upper | 32769 | 32769 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `fresh_m65535` | 6 | upper | 65535 | 65535 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `fresh_m65536` | 6 | upper | 65536 | 65536 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `mul_1x2` | 6 | lower | 2 | 2 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `mul_42x3` | 6 | lower | 126 | 126 | `170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | ok | ok | lower-half: unchanged |
| `mul_65536x2` | 6 | upper | 65535 | 65535 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `mul_65535x1` | 6 | upper | 65535 | 65535 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `mul_32769x1` | 6 | upper | 32769 | 32769 | `-170141183460469231731687303715884105727` | `170141183460469231731687303715884105727` | err:required_mb=-1 | ok | saturated at +-(2^127-1): not checkable |
| `lvl3_m0` | 3 | lower | 0 | 0 | `5667355903019545049188` | `5667355903019545049188` | ok | ok | lower-half: unchanged |
| `lvl3_m1` | 3 | lower | 1 | 1 | `5667355903019545049145` | `5667355903019545049145` | ok | ok | lower-half: unchanged |
| `lvl3_m2` | 3 | lower | 2 | 2 | `5667355903019545049192` | `5667355903019545049192` | ok | ok | lower-half: unchanged |
| `lvl3_m3` | 3 | lower | 3 | 3 | `5667355903019545049208` | `5667355903019545049208` | ok | ok | lower-half: unchanged |
| `lvl3_m42` | 3 | lower | 42 | 42 | `5667355903019545049182` | `5667355903019545049182` | ok | ok | lower-half: unchanged |
| `lvl3_m32767` | 3 | lower | 32767 | 32767 | `5667355903019545030927` | `5667355903019545030927` | ok | ok | lower-half: unchanged |
| `lvl3_m32768` | 3 | lower | 32768 | 32768 | `5667355903019545030860` | `5667355903019545030860` | ok | ok | lower-half: unchanged |
| `lvl3_m32769` | 3 | upper | 32769 | 32769 | `-5667355903019545030948` | `5667355903019545030948` | err:required_mb=4205472390712684836 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `lvl3_m65535` | 3 | upper | 65535 | 65535 | `-742792001429256671874839707` | `5667355903019545049203` | err:required_mb=1525966319029384347 | ok | upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta) |
| `lvl3_m65536` | 3 | upper | 65536 | 65536 | `-742814670852868750055036597` | `5667355903019545049173` | err:required_mb=-98888191829354827 | ok | upper-half: case A (after - before = (2m-t)*Delta) |

### Timings

Per-call medians on four representative ciphertexts per config: lower-half
`m = 42` and upper-half `m = t - 1` at full level (U256 route) and at level
3 (u128 route). Every call asserted the exact `(decoded, margin)` pair, and
for `try_decrypt_dual` the exact `Ok` value or the exact
`required_mb = (-margin) as i64` of the refusal.

#### plain-release

| config | operation | before median ns | after median ns | Δ ns | Δ ‰ | before min–max | after min–max | output comparison |
|---|---|---|---|---|---|---|---|---|
| `secure_128` | decrypt_dual_with_diagnostics `fresh_m42` | 2,408,482 | 2,551,981 | 143,499 | +59 | 2,127,190–2,761,764 | 2,314,040–3,491,880 | decoded equal; margin equal |
| `secure_128` | try_decrypt_dual `fresh_m42` | 2,481,984 | 3,457,113 | 975,129 | +392 | 2,184,610–2,818,387 | 2,638,225–5,865,235 | outcome equal |
| `secure_128` | decrypt_dual_with_diagnostics `fresh_m65536` | 2,243,652 | 3,157,200 | 913,548 | +407 | 2,010,436–3,470,361 | 2,682,749–3,723,338 | decoded equal; margin DIFFERS |
| `secure_128` | try_decrypt_dual `fresh_m65536` | 2,736,789 | 3,507,793 | 771,004 | +281 | 2,495,625–3,314,609 | 3,149,265–6,645,590 | outcome DIFFERS |
| `secure_128` | decrypt_dual_with_diagnostics `lvl3_m42` | 2,452,390 | 2,564,291 | 111,901 | +45 | 1,919,317–6,155,139 | 2,410,691–3,391,499 | decoded equal; margin equal |
| `secure_128` | try_decrypt_dual `lvl3_m42` | 2,455,436 | 2,375,655 | -79,781 | -32 | 2,076,119–2,868,444 | 2,257,448–2,673,599 | outcome equal |
| `secure_128` | decrypt_dual_with_diagnostics `lvl3_m65536` | 2,320,390 | 2,413,239 | 92,849 | +40 | 1,995,972–3,833,524 | 2,274,149–3,378,758 | decoded equal; margin DIFFERS |
| `secure_128` | try_decrypt_dual `lvl3_m65536` | 2,587,194 | 2,422,810 | -164,384 | -63 | 2,379,832–3,583,589 | 2,291,829–4,986,922 | outcome DIFFERS |
| `secure_128_deep` | decrypt_dual_with_diagnostics `fresh_m42` | 3,422,109 | 2,208,174 | -1,213,935 | -354 | 2,764,827–6,064,764 | 2,028,990–4,347,886 | decoded equal; margin equal |
| `secure_128_deep` | try_decrypt_dual `fresh_m42` | 3,545,170 | 2,206,431 | -1,338,739 | -377 | 2,705,587–6,401,404 | 1,943,078–2,728,741 | outcome equal |
| `secure_128_deep` | decrypt_dual_with_diagnostics `fresh_m65536` | 3,646,337 | 2,179,589 | -1,466,748 | -402 | 3,423,085–4,489,351 | 2,076,714–2,748,592 | decoded equal; margin DIFFERS |
| `secure_128_deep` | try_decrypt_dual `fresh_m65536` | 3,653,418 | 2,303,370 | -1,350,048 | -369 | 3,466,897–3,755,935 | 2,125,028–2,973,970 | outcome DIFFERS |
| `secure_128_deep` | decrypt_dual_with_diagnostics `lvl3_m42` | 3,379,506 | 2,071,182 | -1,308,324 | -387 | 2,578,581–3,783,217 | 1,862,895–3,779,025 | decoded equal; margin equal |
| `secure_128_deep` | try_decrypt_dual `lvl3_m42` | 3,335,029 | 1,865,877 | -1,469,152 | -440 | 2,659,881–3,465,179 | 1,802,855–2,178,095 | outcome equal |
| `secure_128_deep` | decrypt_dual_with_diagnostics `lvl3_m65536` | 3,320,434 | 1,913,267 | -1,407,167 | -423 | 2,414,498–3,608,715 | 1,810,626–2,387,395 | decoded equal; margin DIFFERS |
| `secure_128_deep` | try_decrypt_dual `lvl3_m65536` | 2,610,782 | 1,904,324 | -706,458 | -270 | 2,352,950–3,304,590 | 1,821,543–2,928,072 | outcome DIFFERS |
| `secure_192` | decrypt_dual_with_diagnostics `fresh_m42` | 7,031,583 | 6,481,616 | -549,967 | -78 | 6,087,024–8,966,599 | 5,903,892–9,406,627 | decoded equal; margin equal |
| `secure_192` | try_decrypt_dual `fresh_m42` | 6,266,304 | 7,060,527 | 794,223 | +126 | 5,801,851–7,164,280 | 6,091,712–10,312,652 | outcome equal |
| `secure_192` | decrypt_dual_with_diagnostics `fresh_m65536` | 6,310,444 | 8,154,127 | 1,843,683 | +292 | 5,999,757–10,143,066 | 6,983,466–12,285,995 | decoded equal; margin DIFFERS |
| `secure_192` | try_decrypt_dual `fresh_m65536` | 6,395,118 | 6,666,655 | 271,537 | +42 | 5,927,627–7,765,993 | 5,955,205–8,383,986 | outcome DIFFERS |
| `secure_192` | decrypt_dual_with_diagnostics `lvl3_m42` | 5,308,893 | 5,640,132 | 331,239 | +62 | 5,073,125–5,936,196 | 5,131,908–13,067,740 | decoded equal; margin equal |
| `secure_192` | try_decrypt_dual `lvl3_m42` | 5,211,520 | 5,668,726 | 457,206 | +87 | 5,072,979–5,775,619 | 5,308,631–6,997,868 | outcome equal |
| `secure_192` | decrypt_dual_with_diagnostics `lvl3_m65536` | 5,430,706 | 5,642,722 | 212,016 | +39 | 5,193,704–8,731,762 | 5,169,584–7,216,450 | decoded equal; margin DIFFERS |
| `secure_192` | try_decrypt_dual `lvl3_m65536` | 5,390,934 | 5,337,096 | -53,838 | -9 | 5,112,197–6,040,699 | 5,052,566–7,008,348 | outcome DIFFERS |
| `secure_256` | decrypt_dual_with_diagnostics `fresh_m42` | 10,526,161 | 7,078,826 | -3,447,335 | -327 | 9,058,183–11,914,793 | 5,992,589–10,069,068 | decoded equal; margin equal |
| `secure_256` | try_decrypt_dual `fresh_m42` | 10,265,776 | 6,391,542 | -3,874,234 | -377 | 7,986,085–10,850,306 | 5,872,809–8,137,290 | outcome equal |
| `secure_256` | decrypt_dual_with_diagnostics `fresh_m65536` | 8,340,659 | 7,150,710 | -1,189,949 | -142 | 7,480,071–9,037,501 | 6,188,961–9,160,101 | decoded equal; margin DIFFERS |
| `secure_256` | try_decrypt_dual `fresh_m65536` | 9,128,549 | 6,949,387 | -2,179,162 | -238 | 6,954,820–11,114,513 | 6,152,428–7,894,309 | outcome DIFFERS |
| `secure_256` | decrypt_dual_with_diagnostics `lvl3_m42` | 7,571,774 | 5,389,347 | -2,182,427 | -288 | 6,422,896–8,238,981 | 5,250,204–6,144,655 | decoded equal; margin equal |
| `secure_256` | try_decrypt_dual `lvl3_m42` | 7,972,179 | 5,444,572 | -2,527,607 | -317 | 6,567,529–11,897,464 | 5,046,869–6,482,587 | outcome equal |
| `secure_256` | decrypt_dual_with_diagnostics `lvl3_m65536` | 7,501,449 | 5,608,731 | -1,892,718 | -252 | 5,982,151–9,031,104 | 5,289,158–8,190,094 | decoded equal; margin DIFFERS |
| `secure_256` | try_decrypt_dual `lvl3_m65536` | 6,590,458 | 5,419,497 | -1,170,961 | -177 | 5,911,315–8,696,512 | 4,989,911–6,826,200 | outcome DIFFERS |

#### release+debug-assertions+allow_insecure

| config | operation | before median ns | after median ns | Δ ns | Δ ‰ | before min–max | after min–max | output comparison |
|---|---|---|---|---|---|---|---|---|
| `secure_128` | decrypt_dual_with_diagnostics `fresh_m42` | 3,405,627 | 2,338,103 | -1,067,524 | -313 | 2,729,028–3,720,374 | 2,031,269–3,800,592 | decoded equal; margin equal |
| `secure_128` | try_decrypt_dual `fresh_m42` | 3,475,956 | 2,095,698 | -1,380,258 | -397 | 2,916,936–4,478,511 | 1,963,256–2,606,435 | outcome equal |
| `secure_128` | decrypt_dual_with_diagnostics `fresh_m65536` | 3,622,923 | 2,122,143 | -1,500,780 | -414 | 2,294,828–3,882,908 | 1,944,137–3,309,585 | decoded equal; margin DIFFERS |
| `secure_128` | try_decrypt_dual `fresh_m65536` | 2,662,614 | 2,069,440 | -593,174 | -222 | 2,119,054–3,613,763 | 1,881,223–2,585,624 | outcome DIFFERS |
| `secure_128` | decrypt_dual_with_diagnostics `lvl3_m42` | 2,460,852 | 1,962,315 | -498,537 | -202 | 1,943,035–3,083,375 | 1,799,236–2,451,046 | decoded equal; margin equal |
| `secure_128` | try_decrypt_dual `lvl3_m42` | 2,374,613 | 1,909,486 | -465,127 | -195 | 1,900,869–2,702,643 | 1,787,895–3,608,381 | outcome equal |
| `secure_128` | decrypt_dual_with_diagnostics `lvl3_m65536` | 2,551,700 | 1,956,010 | -595,690 | -233 | 2,352,508–3,509,858 | 1,812,656–2,651,255 | decoded equal; margin DIFFERS |
| `secure_128` | try_decrypt_dual `lvl3_m65536` | 3,135,446 | 2,121,873 | -1,013,573 | -323 | 1,973,917–3,561,113 | 1,827,126–2,509,088 | outcome DIFFERS |
| `secure_128_deep` | decrypt_dual_with_diagnostics `fresh_m42` | 2,724,304 | 2,014,106 | -710,198 | -260 | 2,269,909–5,987,892 | 1,842,833–2,334,394 | decoded equal; margin equal |
| `secure_128_deep` | try_decrypt_dual `fresh_m42` | 2,726,260 | 2,015,298 | -710,962 | -260 | 2,369,622–3,438,514 | 1,813,811–4,106,007 | outcome equal |
| `secure_128_deep` | decrypt_dual_with_diagnostics `fresh_m65536` | 2,600,383 | 2,164,768 | -435,615 | -167 | 2,164,549–5,123,859 | 2,000,735–3,101,475 | decoded equal; margin DIFFERS |
| `secure_128_deep` | try_decrypt_dual `fresh_m65536` | 2,496,779 | 2,126,624 | -370,155 | -148 | 2,110,604–3,403,352 | 2,014,571–2,458,826 | outcome DIFFERS |
| `secure_128_deep` | decrypt_dual_with_diagnostics `lvl3_m42` | 2,354,187 | 1,979,371 | -374,816 | -159 | 1,899,896–4,740,600 | 1,837,654–3,305,791 | decoded equal; margin equal |
| `secure_128_deep` | try_decrypt_dual `lvl3_m42` | 2,164,559 | 1,878,439 | -286,120 | -132 | 1,864,501–2,377,067 | 1,782,194–2,060,248 | outcome equal |
| `secure_128_deep` | decrypt_dual_with_diagnostics `lvl3_m65536` | 2,584,040 | 1,934,105 | -649,935 | -251 | 2,207,638–3,305,804 | 1,796,139–2,691,376 | decoded equal; margin DIFFERS |
| `secure_128_deep` | try_decrypt_dual `lvl3_m65536` | 2,466,650 | 1,901,905 | -564,745 | -228 | 2,096,921–2,964,010 | 1,750,460–2,184,199 | outcome DIFFERS |
| `secure_192` | decrypt_dual_with_diagnostics `fresh_m42` | 6,691,536 | 6,347,661 | -343,875 | -51 | 6,188,981–10,395,006 | 6,083,287–7,228,905 | decoded equal; margin equal |
| `secure_192` | try_decrypt_dual `fresh_m42` | 6,416,063 | 6,199,246 | -216,817 | -33 | 5,829,335–7,923,259 | 5,897,317–7,151,111 | outcome equal |
| `secure_192` | decrypt_dual_with_diagnostics `fresh_m65536` | 6,640,896 | 6,251,294 | -389,602 | -58 | 6,004,480–8,513,160 | 5,722,766–6,901,093 | decoded equal; margin DIFFERS |
| `secure_192` | try_decrypt_dual `fresh_m65536` | 6,565,054 | 6,208,847 | -356,207 | -54 | 5,928,581–9,787,324 | 5,654,375–9,037,768 | outcome DIFFERS |
| `secure_192` | decrypt_dual_with_diagnostics `lvl3_m42` | 5,395,609 | 5,256,719 | -138,890 | -25 | 5,018,471–6,036,021 | 5,139,197–6,174,436 | decoded equal; margin equal |
| `secure_192` | try_decrypt_dual `lvl3_m42` | 5,359,902 | 5,426,844 | 66,942 | +12 | 5,047,341–7,331,778 | 5,053,614–9,567,043 | outcome equal |
| `secure_192` | decrypt_dual_with_diagnostics `lvl3_m65536` | 5,829,085 | 5,320,562 | -508,523 | -87 | 5,293,011–7,933,882 | 5,134,092–5,651,171 | decoded equal; margin DIFFERS |
| `secure_192` | try_decrypt_dual `lvl3_m65536` | 5,506,960 | 5,294,417 | -212,543 | -38 | 5,241,499–6,874,206 | 5,050,874–7,142,567 | outcome DIFFERS |
| `secure_256` | decrypt_dual_with_diagnostics `fresh_m42` | 7,005,907 | 6,269,094 | -736,813 | -105 | 6,409,279–8,137,036 | 5,755,708–7,933,654 | decoded equal; margin equal |
| `secure_256` | try_decrypt_dual `fresh_m42` | 6,523,660 | 6,826,342 | 302,682 | +46 | 5,748,104–7,652,176 | 5,956,763–8,197,001 | outcome equal |
| `secure_256` | decrypt_dual_with_diagnostics `fresh_m65536` | 6,688,969 | 7,242,310 | 553,341 | +82 | 6,128,547–8,326,712 | 6,163,045–7,999,676 | decoded equal; margin DIFFERS |
| `secure_256` | try_decrypt_dual `fresh_m65536` | 6,780,258 | 6,930,532 | 150,274 | +22 | 5,721,635–7,566,805 | 5,990,789–7,913,555 | outcome DIFFERS |
| `secure_256` | decrypt_dual_with_diagnostics `lvl3_m42` | 5,052,940 | 5,591,387 | 538,447 | +106 | 4,667,743–5,507,208 | 4,818,544–7,127,625 | decoded equal; margin equal |
| `secure_256` | try_decrypt_dual `lvl3_m42` | 5,180,569 | 5,298,602 | 118,033 | +22 | 4,945,686–6,482,163 | 5,064,586–6,397,742 | outcome equal |
| `secure_256` | decrypt_dual_with_diagnostics `lvl3_m65536` | 5,095,481 | 5,272,398 | 176,917 | +34 | 4,828,382–5,328,749 | 4,914,274–6,686,015 | decoded equal; margin DIFFERS |
| `secure_256` | try_decrypt_dual `lvl3_m65536` | 5,276,588 | 6,278,114 | 1,001,526 | +189 | 4,979,761–7,460,447 | 4,955,144–7,021,567 | outcome DIFFERS |

## Issue #89: canonical op suite

`crates/nine65/tests/op_timings.rs` (`measure_core_op_timings`, identical
on both commits) was run unmodified in the debug-assertion variant (it
needs `allow_insecure`), seven times per side, interleaved before/after.
It runs a fixed 5 rounds for `secure_128` / `secure_128_deep` and 3 rounds
for `secure_192` / `secure_256` per invocation and asserts exact add, public
multiply and symmetric multiply results each round; the per-invocation raw
samples (written through `NINE65_BENCH_JSON_OUT`) are pooled below, giving
35 samples per operation per side for the 128-bit configs and 21 for the
others. Raw per-invocation captures and the load average at each
invocation's start and end are in manifest `op_timings`.

| config | operation | samples per side | before median ns | after median ns | Δ ns | Δ ‰ | before min–max | after min–max |
|---|---|---|---|---|---|---|---|---|
| `secure_128` | encrypt | 35 | 7,029,243 | 7,782,526 | 753,283 | +107 | 5,992,308–10,069,465 | 6,099,042–13,406,899 |
| `secure_128` | add | 35 | 1,956,924 | 1,984,125 | 27,201 | +13 | 1,668,771–2,831,535 | 1,751,105–3,436,431 |
| `secure_128` | public_mul | 35 | 863,047,559 | 894,110,998 | 31,063,439 | +35 | 748,933,762–1,024,123,655 | 733,755,366–1,148,318,766 |
| `secure_128` | symmetric_mul | 35 | 151,987,562 | 154,535,778 | 2,548,216 | +16 | 136,034,884–210,025,604 | 134,689,796–211,131,819 |
| `secure_128` | decrypt | 35 | 2,734,227 | 2,740,874 | 6,647 | +2 | 2,131,175–3,859,200 | 2,257,763–4,268,186 |
| `secure_128_deep` | encrypt | 35 | 7,121,266 | 7,238,755 | 117,489 | +16 | 5,901,442–8,762,663 | 6,174,383–11,017,648 |
| `secure_128_deep` | add | 35 | 1,900,560 | 1,916,459 | 15,899 | +8 | 1,703,511–2,403,950 | 1,740,881–3,852,104 |
| `secure_128_deep` | public_mul | 35 | 812,661,485 | 869,776,824 | 57,115,339 | +70 | 768,479,677–1,007,815,802 | 754,810,581–1,124,878,918 |
| `secure_128_deep` | symmetric_mul | 35 | 146,532,490 | 164,593,957 | 18,061,467 | +123 | 132,403,586–185,082,494 | 134,419,805–215,752,024 |
| `secure_128_deep` | decrypt | 35 | 2,668,357 | 2,668,032 | -325 | +0 | 2,096,121–4,873,273 | 2,206,405–3,879,629 |
| `secure_192` | encrypt | 21 | 18,627,587 | 20,631,099 | 2,003,512 | +107 | 16,558,492–25,857,986 | 16,983,373–25,461,597 |
| `secure_192` | add | 21 | 5,287,600 | 5,380,600 | 93,000 | +17 | 4,823,451–5,753,973 | 4,935,859–6,836,886 |
| `secure_192` | public_mul | 21 | 2,513,910,647 | 2,580,142,958 | 66,232,311 | +26 | 2,331,099,723–3,208,189,305 | 2,367,880,477–2,907,581,454 |
| `secure_192` | symmetric_mul | 21 | 388,091,128 | 405,118,930 | 17,027,802 | +43 | 361,950,143–469,035,138 | 351,970,143–546,506,496 |
| `secure_192` | decrypt | 21 | 6,931,908 | 7,180,520 | 248,612 | +35 | 6,284,304–8,272,747 | 6,444,242–10,124,134 |
| `secure_256` | encrypt | 21 | 23,156,495 | 23,276,291 | 119,796 | +5 | 20,317,344–27,638,700 | 19,067,305–28,469,168 |
| `secure_256` | add | 21 | 5,926,954 | 5,769,365 | -157,589 | -26 | 5,392,213–9,298,586 | 5,412,167–7,118,513 |
| `secure_256` | public_mul | 21 | 2,921,034,233 | 3,056,124,798 | 135,090,565 | +46 | 2,768,751,399–3,750,979,152 | 2,739,394,396–3,349,135,491 |
| `secure_256` | symmetric_mul | 21 | 416,410,285 | 431,170,849 | 14,760,564 | +35 | 391,536,784–552,904,491 | 382,265,469–513,610,987 |
| `secure_256` | decrypt | 21 | 7,733,937 | 7,814,753 | 80,816 | +10 | 6,574,099–12,593,918 | 6,616,195–10,898,567 |

## Issue #94: HTTP framing

### Parser level

`fhe-service` is a binary crate with no library target, so
`crates/fhe-service/tests/wr8_http_perf.rs` compiles each commit's own
`src/http.rs` into the test with `#[path]` and calls
`read_http_request` and `write_http_response_with_request` on a fresh
loopback TCP connection per round. Requests carry the authentication headers
the service requires (`x-fhe-tenant-id`, `x-fhe-api-token`, plus
`x-fhe-decrypt-token` for decrypt) and have a 0-byte body (GET session
info), a small JSON body (`{"values":[42]}` to `/encrypt`) and a maximum
normal ciphertext body (`{"ciphertexts":["…"]}` to `/decrypt` with one
deterministic base64 field of exactly 4,194,304 characters, the wire layer's
`MAX_CIPHERTEXT_FIELD_LEN`, identical on both commits). The timer starts
after `peek` reports the first request byte, so it measures the parser, not
client scheduling; for the 4 MiB body it necessarily includes the loopback
copy the parser's own `read` loop performs. A thread-local counting global
allocator records allocation calls and requested bytes on the parsing thread
only. Every parse asserted the exact method, path, header map and body; the
harness then wrote one fixed `200` JSON response through
`write_http_response_with_request` (the "write" timing and the status column
below), and the client compared every response byte for byte with the first
round's.

The harness ran five times per side, alternating which side went first; the
21 samples of each run are pooled (105 per request per side). Allocation
counts were identical in all 105 rounds on each side.

| request | request bytes | rounds | parse before ns | parse after ns | Δ ‰ | allocs before (calls / bytes) | allocs after | write before ns | write after ns | status before / after | response bytes | Connection header |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `zero_byte_get_session` | 191 | 105 | 3,984 | 3,543 | -110 | 15 / 4,873 | 16 / 4,937 | 17,453 | 15,502 | 200 / 200 | equal | `Connection: close` → `Connection: close` |
| `small_json_encrypt` | 267 | 105 | 4,638 | 4,207 | -92 | 20 / 4,941 | 21 / 5,005 | 17,134 | 15,232 | 200 / 200 | equal | `Connection: close` → `Connection: close` |
| `max_ciphertext_decrypt` | 4,194,621 | 105 | 2,878,722 | 2,757,885 | -41 | 34 / 20,969,115 | 35 / 20,969,179 | 35,035 | 33,228 | 200 / 200 | equal | `Connection: close` → `Connection: close` |
| `zero_byte_get_session_keepalive_requested` | 215 | 5 | 6,177 | 6,536 | +58 | 17 / 4,893 | 18 / 4,957 | 20,629 | 22,630 | 200 / 200 | DIFFERS | `Connection: keep-alive` → `Connection: close` |

The after parser makes exactly one more allocation (64 bytes) per request:
`parse_request_head` now collects the request-line tokens into a `Vec<&str>`
to require exactly three tokens and a supported HTTP version (#94 item 6).
**Keep-alive sequential throughput: not applicable — keep-alive was removed
(fail-closed framing).** #115 makes `should_keep_alive` return `false`
unconditionally, so every response is `Connection: close`; the one-shot
`…_keepalive_requested` row records that deliberate change (before answers
`Connection: keep-alive`, after `Connection: close`). No keep-alive
throughput number is reported for either commit.

### End to end through the service binary

The same test starts the real `fhe-service` binary of each commit
(`CARGO_BIN_EXE_fhe-service`) with tenant credentials
(`FHE_TENANT_TOKENS`, `FHE_API_TOKEN`, `FHE_ENABLE_DECRYPT=1`,
`FHE_DECRYPT_TOKEN`) and a rate limit high enough not to interfere, and times
each request from the first request byte written to the last response byte
read (fresh connection per request). The first three rows are authenticated
requests for an absent session (framing, authentication, routing and, for
decrypt, JSON body parsing and wire validation, then 404). The session rows
use a real `secure_256` session. On both measured commits the WIRE-Q
fail-closed gate (`docs/WIRE_Q_FAIL_CLOSED_2026-09-02.md`) refuses
dual-RNS ciphertext export and import, so encrypt and the maximum-payload
decrypt return their typed 400 refusal on both; no issued ciphertext exists
to decrypt on either commit, and that row is recorded as not applicable. Status
codes and response bytes are identical before and after for every
deterministic response; responses that carry a fresh session id are compared
by status and length.

| request | request bytes | rounds | round trip before ns | round trip after ns | Δ ‰ | status before / after | response bytes before / after | response SHA-256 | Connection header |
|---|---|---|---|---|---|---|---|---|---|
| `zero_byte_get_session` | 191 | 105 | 100,985 | 106,101 | +50 | 404 / 404 | 170 / 170 | equal | `Connection: close` → `Connection: close` |
| `small_json_encrypt` | 267 | 105 | 83,214 | 75,836 | -88 | 404 / 404 | 170 / 170 | equal | `Connection: close` → `Connection: close` |
| `max_ciphertext_decrypt` | 4,194,621 | 105 | 4,213,180 | 4,422,496 | +49 | 404 / 404 | 170 / 170 | equal | `Connection: close` → `Connection: close` |
| `zero_byte_get_session_keepalive_requested` | 215 | 5 | 267,204 | 347,857 | +301 | 404 / 404 | 175 / 170 | DIFFERS | `Connection: keep-alive` → `Connection: close` |
| `create_session_secure_256` | 234 | 5 | 1,452,965,835 | 1,462,313,057 | +6 | 201 / 201 | 276 / 276 | not byte-comparable (fresh session id / randomness) | `Connection: close` → `Connection: close` |
| `real_session_zero_byte_get` | 196 | 105 | 122,233 | 150,126 | +228 | 200 / 200 | 252 / 252 | not byte-comparable (fresh session id / randomness) | `Connection: close` → `Connection: close` |
| `real_session_small_json_encrypt` | 272 | 105 | 117,484,795 | 118,835,761 | +11 | 400 / 400 | 163 / 163 | equal | `Connection: close` → `Connection: close` |
| `real_session_max_ciphertext_decrypt_synthetic_field` | 4,194,626 | 105 | 4,533,357 | 4,832,216 | +65 | 400 / 400 | 163 / 163 | equal | `Connection: close` → `Connection: close` |

## Exact commands

Worktrees (created once, clean, reused):

```sh
git -C <repo> worktree add --detach <scratch>/wt_wr8_before 09edef24c458cc4f93f0140f2614f561f502f118
git -C <repo> worktree add --detach <scratch>/wt_wr8_after  a79288b1bf2a3d07e992fc7eeedf7f2cbabe8b4b
# in each: copy the two harness files, append the [[test]] stanza (see Method)
```

Builds (per side `S` in `before`, `after`, from that side's worktree):

```sh
CARGO_TARGET_DIR=<scratch>/target_wr8_$S cargo test -p nine65 --release --features serde \
  --test wr8_perf_evidence --no-run
CARGO_TARGET_DIR=<scratch>/target_wr8_$S cargo test -p fhe-service --release \
  --test wr8_http_perf --no-run
RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" \
CARGO_TARGET_DIR=<scratch>/target_wr8_${S}_da cargo test -p nine65 --release \
  --features allow_insecure,serde --test wr8_perf_evidence --test op_timings --no-run
```

Seeded corpus (per side):

```sh
RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" \
CARGO_TARGET_DIR=<scratch>/target_wr8_${S}_da WR8_OUT_DIR=<results>/gen_$S \
cargo test -p nine65 --release --features allow_insecure,serde --test wr8_perf_evidence \
  -- --ignored --nocapture --test-threads=1 wr8_00_generate_seeded_corpus
```

Measurement, per chunk `C` with configs `L` (c1 = `secure_128,secure_128_deep`,
c2 = `secure_192`, c3 = `secure_256`), in the order
before/plain, after/plain, before/debug-assertions, after/debug-assertions:

```sh
# plain release
CARGO_TARGET_DIR=<scratch>/target_wr8_$S WR8_OUT_DIR=<results> \
WR8_CORPUS_DIR=<results>/gen_before/corpus WR8_CONFIGS=$L WR8_RUN_LABEL=${S}_release_$C \
cargo test -p nine65 --release --features serde --test wr8_perf_evidence \
  -- --ignored --nocapture --test-threads=1 wr8_10_measure
# release + debug assertions + allow_insecure
RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" \
CARGO_TARGET_DIR=<scratch>/target_wr8_${S}_da WR8_OUT_DIR=<results> \
WR8_CORPUS_DIR=<results>/gen_before/corpus WR8_CONFIGS=$L WR8_RUN_LABEL=${S}_da_$C \
cargo test -p nine65 --release --features allow_insecure,serde --test wr8_perf_evidence \
  -- --ignored --nocapture --test-threads=1 wr8_10_measure
```

Canonical op suite, seven interleaved pairs (`k` = 1..7, before then after):

```sh
RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" \
CARGO_TARGET_DIR=<scratch>/target_wr8_${S}_da \
NINE65_BENCH_JSON_OUT=<results>/optimings/op_timings_${S}_r$k.json \
cargo test -p nine65 --test op_timings --release --features allow_insecure,serde \
  -- --ignored --nocapture --test-threads=1 measure_core_op_timings
```

(`serde` is included only so the already-built debug-assertion target
directory is reused; `op_timings.rs` does not use it.)

HTTP, five invocations per side, alternating order:

```sh
CARGO_TARGET_DIR=<scratch>/target_wr8_$S WR8_OUT_DIR=<results> WR8_RUN_LABEL=$S[_r2..5] \
cargo test -p fhe-service --release --test wr8_http_perf \
  -- --ignored --nocapture --test-threads=1 wr8_http_measure
```

Manifest:

```sh
python3 -I artifacts/execution/2026-12-08/wr8-perf-evidence/assemble_manifest.py \
  <results> <meta.json> artifacts/execution/2026-12-08/wr8-perf-evidence/manifest.json
```

## Order-effect check

Chunk 1 (`secure_128`, `secure_128_deep`) was run a second time with the
order reversed (after/plain, before/plain, after/debug-assertions,
before/debug-assertions; run labels `*_pass2c1`, raw data in manifest
`supplementary_runs`). The table compares the before→after per-mille
change of the main pass with that of the reversed pass, and the same
before binary against itself across the two passes.

**plain-release**: 56 operations, sign of the before→after change flips between passes in 29; same-binary (before pass 1 vs before pass 2) change ranges -414‰ to +471‰, median +1‰

| config | operation | Δ‰ pass 1 (before ran first) | Δ‰ pass 2 (after ran first) | before pass 2 vs before pass 1 ‰ |
|---|---|---|---|---|
| `secure_128` | try_new | -44 | +10 | -77 |
| `secure_128` | first_encrypt | -21 | +25 | -40 |
| `secure_128` | first_mul_dual_public | -48 | +13 | -148 |
| `secure_128` | first_decrypt_dual | -121 | +77 | -167 |
| `secure_128` | ct_to_json | -18 | -36 | +11 |
| `secure_128` | ct_to_bincode | -353 | -99 | -261 |
| `secure_128` | ct_from_json_validated | -26 | -24 | -9 |
| `secure_128` | ct_from_bincode_validated | +11 | -11 | -19 |
| `secure_128` | ct_ctx_decode_json | -21 | -354 | +471 |
| `secure_128` | ct_ctx_decode_bincode | -18 | -307 | +409 |
| `secure_128` | keyset_to_json | -55 | -276 | +284 |
| `secure_128` | keyset_to_bincode | -98 | -113 | +1 |
| `secure_128` | keyset_from_json_validated | -22 | -54 | -31 |
| `secure_128` | keyset_from_bincode_validated | -30 | -45 | -14 |
| `secure_128` | first_add_dual_in_memory | +9 | +29 | -151 |
| `secure_128` | first_mul_dual_public_in_memory | -28 | -140 | -88 |
| `secure_128` | decrypt_dual_in_memory | -147 | -91 | -169 |
| `secure_128` | first_add_dual_after_bincode_ctx_decode | -135 | -98 | -73 |
| `secure_128` | first_mul_dual_public_after_bincode_ctx_decode | +28 | -237 | +26 |
| `secure_128` | decrypt_dual_after_bincode_ctx_decode | +16 | -280 | +118 |
| `secure_128` | decrypt_dual_with_diagnostics `fresh_m42` | +59 | -277 | +237 |
| `secure_128` | try_decrypt_dual `fresh_m42` | +392 | -121 | +169 |
| `secure_128` | decrypt_dual_with_diagnostics `fresh_m65536` | +407 | -112 | +287 |
| `secure_128` | try_decrypt_dual `fresh_m65536` | +281 | -237 | +263 |
| `secure_128` | decrypt_dual_with_diagnostics `lvl3_m42` | +45 | -310 | +285 |
| `secure_128` | try_decrypt_dual `lvl3_m42` | -32 | -342 | +243 |
| `secure_128` | decrypt_dual_with_diagnostics `lvl3_m65536` | +40 | -99 | +66 |
| `secure_128` | try_decrypt_dual `lvl3_m65536` | -63 | -102 | -113 |
| `secure_128_deep` | try_new | +212 | -116 | +86 |
| `secure_128_deep` | first_encrypt | +200 | -33 | +10 |
| `secure_128_deep` | first_mul_dual_public | +31 | -204 | +48 |
| `secure_128_deep` | first_decrypt_dual | +297 | -244 | +104 |
| `secure_128_deep` | ct_to_json | -7 | -95 | +90 |
| `secure_128_deep` | ct_to_bincode | -6 | -68 | +66 |
| `secure_128_deep` | ct_from_json_validated | -12 | -55 | +34 |
| `secure_128_deep` | ct_from_bincode_validated | -97 | +56 | -135 |
| `secure_128_deep` | ct_ctx_decode_json | -184 | -39 | -157 |
| `secure_128_deep` | ct_ctx_decode_bincode | -23 | -146 | +144 |
| `secure_128_deep` | keyset_to_json | -267 | -87 | -197 |
| `secure_128_deep` | keyset_to_bincode | -302 | -56 | -271 |
| `secure_128_deep` | keyset_from_json_validated | -397 | +24 | -414 |
| `secure_128_deep` | keyset_from_bincode_validated | -287 | +50 | -332 |
| `secure_128_deep` | first_add_dual_in_memory | +92 | -138 | +208 |
| `secure_128_deep` | first_mul_dual_public_in_memory | +105 | -145 | +155 |
| `secure_128_deep` | decrypt_dual_in_memory | +140 | -165 | +324 |
| `secure_128_deep` | first_add_dual_after_bincode_ctx_decode | -57 | -165 | +124 |
| `secure_128_deep` | first_mul_dual_public_after_bincode_ctx_decode | -199 | -164 | +52 |
| `secure_128_deep` | decrypt_dual_after_bincode_ctx_decode | -297 | -172 | -18 |
| `secure_128_deep` | decrypt_dual_with_diagnostics `fresh_m42` | -354 | +275 | -150 |
| `secure_128_deep` | try_decrypt_dual `fresh_m42` | -377 | +235 | -201 |
| `secure_128_deep` | decrypt_dual_with_diagnostics `fresh_m65536` | -402 | +43 | -80 |
| `secure_128_deep` | try_decrypt_dual `fresh_m65536` | -369 | -17 | -249 |
| `secure_128_deep` | decrypt_dual_with_diagnostics `lvl3_m42` | -387 | +89 | -287 |
| `secure_128_deep` | try_decrypt_dual `lvl3_m42` | -440 | +254 | -231 |
| `secure_128_deep` | decrypt_dual_with_diagnostics `lvl3_m65536` | -423 | +47 | -203 |
| `secure_128_deep` | try_decrypt_dual `lvl3_m65536` | -270 | -114 | +213 |

**release+debug-assertions+allow_insecure**: 56 operations, sign of the before→after change flips between passes in 32; same-binary (before pass 1 vs before pass 2) change ranges -412‰ to +235‰, median -69‰

| config | operation | Δ‰ pass 1 (before ran first) | Δ‰ pass 2 (after ran first) | before pass 2 vs before pass 1 ‰ |
|---|---|---|---|---|
| `secure_128` | try_new | +1 | +156 | -113 |
| `secure_128` | first_encrypt | -5 | +60 | -52 |
| `secure_128` | first_mul_dual_public | -12 | +89 | -64 |
| `secure_128` | first_decrypt_dual | +54 | -19 | +51 |
| `secure_128` | ct_to_json | -353 | -184 | -198 |
| `secure_128` | ct_to_bincode | -413 | -10 | -411 |
| `secure_128` | ct_from_json_validated | -389 | +45 | -412 |
| `secure_128` | ct_from_bincode_validated | -554 | -340 | -278 |
| `secure_128` | ct_ctx_decode_json | -342 | +49 | -407 |
| `secure_128` | ct_ctx_decode_bincode | -493 | -245 | -279 |
| `secure_128` | keyset_to_json | -36 | +4 | -27 |
| `secure_128` | keyset_to_bincode | -29 | -10 | -22 |
| `secure_128` | keyset_from_json_validated | +49 | +13 | -12 |
| `secure_128` | keyset_from_bincode_validated | -117 | -138 | -17 |
| `secure_128` | first_add_dual_in_memory | -160 | +196 | -165 |
| `secure_128` | first_mul_dual_public_in_memory | -8 | +223 | -121 |
| `secure_128` | decrypt_dual_in_memory | -17 | +226 | -108 |
| `secure_128` | first_add_dual_after_bincode_ctx_decode | -90 | +30 | -48 |
| `secure_128` | first_mul_dual_public_after_bincode_ctx_decode | -198 | +94 | -108 |
| `secure_128` | decrypt_dual_after_bincode_ctx_decode | -266 | +108 | -169 |
| `secure_128` | decrypt_dual_with_diagnostics `fresh_m42` | -313 | -135 | -253 |
| `secure_128` | try_decrypt_dual `fresh_m42` | -397 | -149 | -243 |
| `secure_128` | decrypt_dual_with_diagnostics `fresh_m65536` | -414 | +42 | -380 |
| `secure_128` | try_decrypt_dual `fresh_m65536` | -222 | +30 | -162 |
| `secure_128` | decrypt_dual_with_diagnostics `lvl3_m42` | -202 | -32 | -180 |
| `secure_128` | try_decrypt_dual `lvl3_m42` | -195 | -65 | -156 |
| `secure_128` | decrypt_dual_with_diagnostics `lvl3_m65536` | -233 | -114 | -213 |
| `secure_128` | try_decrypt_dual `lvl3_m65536` | -323 | -35 | -390 |
| `secure_128_deep` | try_new | -12 | +31 | -3 |
| `secure_128_deep` | first_encrypt | -114 | -11 | -8 |
| `secure_128_deep` | first_mul_dual_public | -189 | -1 | -116 |
| `secure_128_deep` | first_decrypt_dual | -243 | +86 | -184 |
| `secure_128_deep` | ct_to_json | -100 | +170 | -15 |
| `secure_128_deep` | ct_to_bincode | -102 | +13 | -9 |
| `secure_128_deep` | ct_from_json_validated | -84 | +23 | -8 |
| `secure_128_deep` | ct_from_bincode_validated | -392 | -331 | +3 |
| `secure_128_deep` | ct_ctx_decode_json | -32 | +26 | -34 |
| `secure_128_deep` | ct_ctx_decode_bincode | -319 | -318 | +11 |
| `secure_128_deep` | keyset_to_json | -23 | +307 | +6 |
| `secure_128_deep` | keyset_to_bincode | +10 | -3 | -8 |
| `secure_128_deep` | keyset_from_json_validated | -45 | +20 | -2 |
| `secure_128_deep` | keyset_from_bincode_validated | -188 | -160 | +4 |
| `secure_128_deep` | first_add_dual_in_memory | -196 | -91 | -71 |
| `secure_128_deep` | first_mul_dual_public_in_memory | -263 | -93 | -16 |
| `secure_128_deep` | decrypt_dual_in_memory | -310 | -200 | +12 |
| `secure_128_deep` | first_add_dual_after_bincode_ctx_decode | -119 | +30 | -137 |
| `secure_128_deep` | first_mul_dual_public_after_bincode_ctx_decode | -253 | +21 | -69 |
| `secure_128_deep` | decrypt_dual_after_bincode_ctx_decode | -340 | +106 | -212 |
| `secure_128_deep` | decrypt_dual_with_diagnostics `fresh_m42` | -260 | +447 | -71 |
| `secure_128_deep` | try_decrypt_dual `fresh_m42` | -260 | +300 | -43 |
| `secure_128_deep` | decrypt_dual_with_diagnostics `fresh_m65536` | -167 | -57 | +235 |
| `secure_128_deep` | try_decrypt_dual `fresh_m65536` | -148 | +0 | +29 |
| `secure_128_deep` | decrypt_dual_with_diagnostics `lvl3_m42` | -159 | +194 | -104 |
| `secure_128_deep` | try_decrypt_dual `lvl3_m42` | -132 | +9 | +151 |
| `secure_128_deep` | decrypt_dual_with_diagnostics `lvl3_m65536` | -251 | +334 | -42 |
| `secure_128_deep` | try_decrypt_dual `lvl3_m65536` | -228 | +375 | -177 |

## Reproducing on current main

The committed copies are
[`crates/nine65/tests/wr8_perf_evidence.rs`](../../../crates/nine65/tests/wr8_perf_evidence.rs)
(a `[[test]]` target with `required-features = ["serde"]`, every test
`#[ignore]`d) and
[`crates/fhe-service/tests/wr8_http_perf.rs`](../../../crates/fhe-service/tests/wr8_http_perf.rs)
(`#[ignore]`d). Both are `rustfmt`-formatted. Because the fhe-service
harness compiles `src/http.rs` as a module, that file's own unit tests (28 on
`main`) are compiled into the harness binary too and run, passing in 0.03 s,
in an ordinary `cargo test -p fhe-service`; only `wr8_http_measure` is
`#[ignore]`d. The nine65 copy is the
measured file plus the two context-bound decode entry points #115 added
(`ct_decode_dual_ciphertext_{json,bytes}_api` records) and an updated module
header; the fhe-service copy is the measured file after `rustfmt` and
nothing else (checked by formatting the measured copy and comparing bytes). `required-features` is `serde`, not
`allow_insecure`, on purpose: with `allow_insecure` the production screen in
`try_new` is compiled out, so #85's construction timing would no longer
measure it; the seeded-corpus generator inside the file is compiled only when
`allow_insecure` is also enabled.

Both copies, byte-for-byte as committed here (SHA-256
`6c13c54f43b48c48993a3db702fc9669fe68379ed2e88b671e0bf0680a2c1b15` for the
nine65 file, `7d5ca29dae2ae8d28ee0c04fa541a15ffe2b076be16a192e030b784f3da12fa6`
for the fhe-service file), were rebuilt (sources touched, so cargo recompiled
them) and run on `main` at `dc76788` on 2026-12-13
(`CARGO_TARGET_DIR=<scratch>/target_wr8fin`, plain release):

```sh
cargo test -p nine65 --release --features serde --test wr8_perf_evidence --no-run
cargo test -p nine65 --features allow_insecure,serde --test wr8_perf_evidence --no-run   # generator compiles (debug profile)
cargo test -p fhe-service --release --test wr8_http_perf --no-run
WR8_OUT_DIR=<results>/main WR8_CORPUS_DIR=<results>/gen_before/corpus WR8_CONFIGS=secure_128 \
  cargo test -p nine65 --release --features serde --test wr8_perf_evidence \
  -- --ignored --nocapture --test-threads=1 wr8_10_measure
WR8_OUT_DIR=<results>/main cargo test -p fhe-service --release --test wr8_http_perf \
  -- --ignored --nocapture --test-threads=1 wr8_http_measure
# seeded corpus regenerated on main, release + debug assertions + allow_insecure
RUSTFLAGS="-C debug-assertions=on -C overflow-checks=off" CARGO_TARGET_DIR=<scratch>/target_wr8fin_da \
WR8_OUT_DIR=<results>/gen_main cargo test -p nine65 --release --features allow_insecure,serde \
  --test wr8_perf_evidence -- --ignored --nocapture --test-threads=1 wr8_00_generate_seeded_corpus
```

Both passed every assertion (`test result: ok`). Load average at the start
and end of the runs, copied from the run files: nine65 2.20 0.89 0.33 1/155 2346 / 2.11 0.89 0.34 1/152 5794;
fhe-service 1.94 0.87 0.34 1/152 5809 / 1.86 0.88 0.34 1/152 6025 (the one-minute value includes
the cargo build and the multi-threaded run just before each measurement).
The seeded corpus regenerated on `main` with the same seeds (generator run
above, manifest `reproducibility_check_on_main` key
`corpus_comparison_main_dc76788.json`) has key sets byte-identical to those
generated on both #115 commits for all four configs (same sizes, same
SHA-256), and the ten fresh-encryption entries of each corpus are
byte-identical too; the product entries are not: the corpus files differ in
size by -28, +10, +30 and -44 bytes (`secure_128`, `secure_128_deep`,
`secure_192`, `secure_256`) and the first differing byte is 13 bytes after the
`mul_1x2` label in all four. So `main` encodes the seeded `mul_dual_public`
output differently from #115 (cause not investigated; outside this
comparison), and the measurement run on `main` loads the corpus generated on
`09edef2`, exactly as the before/after runs did; the `secure_128` run
asserted every decrypt and re-encoding against it. On `main` the context-bound entry points measured
`ct_decode_dual_ciphertext_json_api` 2,543,930 ns and
`ct_decode_dual_ciphertext_bytes_api` 471,941 ns
against 2,518,127 ns and 443,673 ns for the
composite in the same run (`secure_128`). Because the WIRE-Q main-Q wire type
has since been integrated, the service run on `main` also exercised the
real-ciphertext decrypt (status 200, value 42 asserted,
2,097,586-byte request). These `main` numbers are a smoke
check, not part of the comparison: the roughly 170 commits after #115 (not
examined here) moved costs by about an order of magnitude (for example `secure_128` `try_new` 6,941,109 ns and
first public multiply 18,872,706 ns on `main`, against roughly
100,000,000 ns and 1,000,000,000 ns on both #115 commits). Raw files are in
manifest `reproducibility_check_on_main`; the cargo output of both runs is
`logs/main_nine65.log` and `logs/main_http.log` next to it. This is one run
of each harness, so it carries no spread estimate.

## Limitations

* **Noise floor.** Wall-clock medians on a shared 4-vCPU VM with a
  multi-threaded workload. The canonical op suite measures code #115 did not
  change and still moves by several per cent between the two commits, and the
  reversed-order repeat changes the sign of many small differences. A
  difference inside that band is not attributable to #115. No cost increase
  outside it reproduced; the one difference that reproduced in both passes
  (bincode validated decode in the debug-assertion variant) is a decrease
  with no source-level mechanism. No confidence intervals are claimed;
  min/max and every raw sample are in the manifest.
* **Two build variants, neither is "the" production binary.** The
  debug-assertion variant compiles `debug_assert!` checks into every crate and
  selects the debug variant of `decrypt_dual_with_diagnostics`; it is used only
  where seeding or `allow_insecure` is required. The plain-release variant
  runs inside `cargo test` harness binaries (same `[profile.release]`, fat
  LTO), not a shipped service binary — except the fhe-service end-to-end rows,
  which use the real binary.
* **Seeded key material in plain-release runs.** The plain-release runs load
  keys and ciphertexts that were generated with the test-only seeded RNG
  (generation itself ran in the debug-assertion variant). They are ordinary
  key and ciphertext values; only the plain-release first encrypt uses OS
  randomness, so its ciphertext digest is not comparable across commits
  (its plaintext is).
* **"First" operation.** Each round constructs a fresh context, so first
  encrypt/multiply/decrypt are first on that context; process-wide state
  (allocator, page cache, any global caches) is warm after round 1, and the
  key material is reused across rounds.
* **#84 saturation.** For `secure_192` and `secure_256` at full level the
  margin saturates to `+-(2^127 - 1)` on both commits, so those numeric
  margins are not comparable and the integer cross-check cannot be applied;
  the level-3 (u128 route) entries of the same configs are exact.
* **#94 scope.** Parser timings compile each commit's `src/http.rs` into a
  test crate (same source, separate inlining context from the service
  binary) and use loopback TCP only. Allocation figures count allocator calls
  and requested bytes on the parsing thread, not resident memory. On the
  before commit, `fhe-service`'s dev-dependency enabled
  `nine65/allow_insecure`, and cargo's feature unification in
  `cargo test -p fhe-service` therefore built the before-side service binary
  against `nine65` with `allow_insecure` (#115 removed that dev-dependency
  feature); this affects session creation (production screen and RNG gate
  compiled out on the before side) and is why `create_session_secure_256` is
  reported but not interpreted. Encrypt and decrypt on a real session are
  WIRE-Q typed refusals on both commits, so no real-ciphertext decrypt is
  measured before/after.
* **Canonical op suite rounds.** `op_timings.rs` was run unmodified (fixed
  5/3 rounds per invocation); the pooled sample counts come from repeated
  invocations, so the samples are not all from one process.
* **Not covered here.** Correctness corpora the issues also require
  (malformed-input corpora for #86, release-mode invalid-config corpus for
  #85/#89, adversarial framing tests for #94, the Python oracle for #84) are
  correctness evidence, not performance evidence, and are outside this
  record. `before_release_pass1` in the manifest's supplementary runs is an
  earlier full before-side run made with a pre-final harness revision (no
  `WR8_CONFIGS` filter, otherwise identical measurement code); it is kept as
  raw data only.

## Observations outside WR-8's measured scope

* `try_decrypt_dual` builds its refusal as
  `NoiseExhausted { required_mb: (-margin) as i64, .. }`, a wrapping cast of
  an `i128`. Every before-commit refusal in the #84 vectors had a margin
  magnitude above `i64::MAX` and therefore reports a wrapped value: for
  example `required_mb=-1` for the saturated margin `-(2^127 - 1)`, and
  `required_mb=4547750555790270447` for the `secure_128` margin
  `-2662308721414706769365296406511`. After #115 ordinary upper-half
  ciphertexts no longer reach this path, but a genuinely exhausted ciphertext
  whose margin magnitude exceeds `i64::MAX` would still report a wrapped
  value. The same expression is on `main` (`dc76788`) at two sites in
  `ops/rns_fhe.rs`. Not changed by this record, which only measures.
* The canonical op suite's documented command
  (`cargo test -p nine65 --test op_timings --release --features allow_insecure`,
  in `op_timings.rs`'s header, `scripts/run_tests_slow.sh` [2/3] and
  `scripts/check_benchmark_regression.py`) no longer compiles from
  `a79288b` onward: #115 re-enabled the `allow_insecure`-in-release
  `compile_error!`. The same gate is on `main`. This record used the
  repository's documented debug-assertion route instead.
