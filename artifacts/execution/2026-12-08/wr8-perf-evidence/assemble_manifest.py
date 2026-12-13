#!/usr/bin/env python3
"""Assemble the WR-8 (PR #115) before/after evidence manifest.

Reads the raw per-run JSON files written by
`crates/nine65/tests/wr8_perf_evidence.rs`, `crates/fhe-service/tests/
wr8_http_perf.rs` and `crates/nine65/tests/op_timings.rs`, and writes one
manifest with every raw sample plus integer before/after comparisons.
Integer arithmetic only: medians, minima, maxima and signed nanosecond
deltas; relative change is reported in integer per-mille (truncated toward
zero), never as a float.

Usage: assemble_manifest.py <results-dir> <meta.json> <out-manifest.json>
"""

from __future__ import annotations

import json
import pathlib
import sys


def per_mille(delta: int, base: int) -> int:
    if base == 0:
        return 0
    q = abs(delta) * 1000 // base
    return q if delta >= 0 else -q


def stats(samples: list[int]) -> dict:
    s = sorted(samples)
    return {
        "median_ns": s[len(s) // 2],
        "min_ns": s[0],
        "max_ns": s[-1],
        "samples_ns": samples,
    }


EQUALITY_FIELDS = [
    "bytes",
    "sha256",
    "encrypt_sha256",
    "mul_sha256",
    "result_sha256",
    "decrypted",
    "decoded",
    "margin",
    "outcome",
    "level",
]


def record_key(r: dict) -> tuple:
    return (r["config"], r["op"], r.get("label", ""))


def compare_records(before: list[dict], after: list[dict]) -> list[dict]:
    bmap = {record_key(r): r for r in before if "median_ns" in r}
    out = []
    for a in after:
        if "median_ns" not in a:
            continue
        k = record_key(a)
        b = bmap[k]
        bs, as_ = stats(b["samples_ns"]), stats(a["samples_ns"])
        delta = as_["median_ns"] - bs["median_ns"]
        eq = {}
        for f in EQUALITY_FIELDS:
            if f in a or f in b:
                eq[f] = {
                    "before": b.get(f),
                    "after": a.get(f),
                    "equal": b.get(f) == a.get(f),
                }
        out.append(
            {
                "config": k[0],
                "op": k[1],
                "label": k[2],
                "issue": a.get("issue"),
                "before": bs,
                "after": as_,
                "median_delta_ns": delta,
                "median_delta_per_mille": per_mille(delta, bs["median_ns"]),
                "sample_ranges_overlap": not (
                    as_["min_ns"] > bs["max_ns"] or bs["min_ns"] > as_["max_ns"]
                ),
                "output_fields": eq,
            }
        )
    return out


I128_MAX = (1 << 127) - 1


def margin_shift_check(primes: list[int], t: int, e: dict) -> str:
    """Independent arbitrary-precision check of the before/after margin pair.

    Lower half: the fix must leave the margin unchanged. Upper half, with
    k = t - m, the old ideal point was Q - m*Delta and the new one is
    Q - k*Delta, which differ by g = (2m - t)*Delta. With h = floor(Delta/2)
    and the phase on the far side of the new ideal point (case A) the
    margins satisfy after - before = g; on the near side (case B)
    after + before = 2h - g. Saturated i128 margins cannot be checked.
    """
    mb, ma = e["margin_before"], e["margin_after"]
    if not e["upper_half"]:
        return "lower-half: unchanged" if mb == ma else "lower-half: CHANGED"
    if abs(mb) == I128_MAX or abs(ma) == I128_MAX:
        return "saturated at +-(2^127-1): not checkable"
    q = 1
    for p in primes[: e["level"]]:
        q *= p
    delta = q // t
    g = (2 * e["decoded_after"] - t) * delta
    if ma - mb == g:
        return "upper-half: case A (after - before = (2m-t)*Delta)"
    if ma + mb == 2 * (delta // 2) - g:
        return "upper-half: case B (after + before = 2*floor(Delta/2) - (2m-t)*Delta)"
    return "upper-half: NO IDENTITY HOLDS"


def diag_vectors(before: list[dict], after: list[dict], corpus: list[dict]) -> list[dict]:
    tuples = {c["config"]: (c["primes"], c["t"]) for c in corpus}
    bmap = {r["config"]: r for r in before if r["op"] == "diagnostics_vector"}
    out = []
    for a in after:
        if a["op"] != "diagnostics_vector":
            continue
        b = bmap[a["config"]]
        rows = []
        for eb, ea in zip(b["entries"], a["entries"]):
            assert eb["label"] == ea["label"]
            rows.append(
                {
                    "label": ea["label"],
                    "level": ea["level"],
                    "expected": ea["expected"],
                    "upper_half": ea["upper_half"],
                    "decoded_before": eb["decoded"],
                    "decoded_after": ea["decoded"],
                    "margin_before": eb["margin"],
                    "margin_after": ea["margin"],
                    "try_decrypt_dual_before": eb["try_decrypt_dual"],
                    "try_decrypt_dual_after": ea["try_decrypt_dual"],
                }
            )
            primes, t = tuples[a["config"]]
            rows[-1]["margin_shift_check"] = margin_shift_check(primes, t, rows[-1])
        out.append({"config": a["config"], "entries": rows})
    return out


def load(path: pathlib.Path) -> dict:
    with path.open() as f:
        return json.load(f)


def merge_chunks(results: pathlib.Path, prefix: str) -> dict:
    """Merge chunked nine65 runs `nine65_<prefix>_c*.json`."""
    runs = sorted(results.glob(f"nine65_{prefix}_c*.json"))
    merged = {"runs": [], "records": [], "corpus": []}
    for p in runs:
        d = load(p)
        merged["runs"].append(
            {
                "file": p.name,
                "run_label": d["run_label"],
                "build_mode": d["build_mode"],
                "rounds": d["rounds"],
                "loadavg_start": d["loadavg_start"],
                "loadavg_end": d["loadavg_end"],
                "configs": [c["config"] for c in d["corpus"]],
            }
        )
        merged["records"].extend(d["records"])
        merged["corpus"].extend(d["corpus"])
    return merged


def op_timings_compare(before: dict, after: dict) -> list[dict]:
    out = []
    bmap = {c["config"]: c for c in before["configs"]}
    for ca in after["configs"]:
        cb = bmap[ca["config"]]
        assert cb["primes"] == ca["primes"] and cb["n"] == ca["n"] and cb["t"] == ca["t"]
        for op, va in ca["operations"].items():
            vb = cb["operations"][op]
            bs, as_ = stats(vb["samples_ns"]), stats(va["samples_ns"])
            delta = as_["median_ns"] - bs["median_ns"]
            out.append(
                {
                    "config": ca["config"],
                    "op": op,
                    "rounds": ca["rounds"],
                    "before": bs,
                    "after": as_,
                    "median_delta_ns": delta,
                    "median_delta_per_mille": per_mille(delta, bs["median_ns"]),
                    "sample_ranges_overlap": not (
                        as_["min_ns"] > bs["max_ns"] or bs["min_ns"] > as_["max_ns"]
                    ),
                }
            )
    return out


def http_compare(before: dict, after: dict) -> list[dict]:
    bmap = {(r["layer"], r["request"]): r for r in before["records"]}
    out = []
    for a in after["records"]:
        b = bmap.get((a["layer"], a["request"]))
        row = {"layer": a["layer"], "request": a["request"], "before": b, "after": a}
        if b is not None:
            for key in ("parse_median_ns", "write_median_ns", "roundtrip_median_ns"):
                if key in a and key in b:
                    d = a[key] - b[key]
                    row[key.replace("median_ns", "median_delta_ns")] = d
                    row[key.replace("median_ns", "median_delta_per_mille")] = per_mille(
                        d, b[key]
                    )
            for key in (
                "response_status",
                "response_bytes",
                "response_sha256",
                "response_connection_header",
                "parse_alloc_calls_median",
                "parse_alloc_bytes_median",
            ):
                if key in a or key in b:
                    row.setdefault("equal", {})[key] = b.get(key) == a.get(key)
        out.append(row)
    return out


def main() -> int:
    results = pathlib.Path(sys.argv[1])
    meta = load(pathlib.Path(sys.argv[2]))
    out_path = pathlib.Path(sys.argv[3])

    manifest = dict(meta)
    corpus_b = load(results / "gen_before" / "corpus" / "corpus_digests.json")
    corpus_a = load(results / "gen_after" / "corpus" / "corpus_digests.json")
    manifest["seeded_corpus"] = {
        "generated_on_before": corpus_b,
        "generated_on_after": corpus_a,
        "byte_identical": corpus_b["configs"] == corpus_a["configs"],
        "measured_corpus": "generated_on_before (loaded by every measurement run)",
    }

    nine65 = {}
    for mode in ("release", "da"):
        b = merge_chunks(results, f"before_{mode}")
        a = merge_chunks(results, f"after_{mode}")
        nine65[mode] = {
            "build_mode": b["runs"][0]["build_mode"],
            "runs_before": b["runs"],
            "runs_after": a["runs"],
            "corpus_before": b["corpus"],
            "corpus_after": a["corpus"],
            "comparisons": compare_records(b["records"], a["records"]),
            "diagnostics_vectors": diag_vectors(b["records"], a["records"], a["corpus"]),
        }
    manifest["nine65"] = nine65

    supp = sorted(results.glob("nine65_*_pass*.json"))
    manifest["supplementary_runs"] = [
        {"file": p.name, "data": load(p)} for p in supp
    ]

    # The canonical op suite runs a fixed 5 (secure_128*) or 3 (secure_192,
    # secure_256) rounds per invocation; it was invoked several times per side,
    # interleaved, and the per-invocation samples are pooled here.
    ot = {}
    for side in ("before", "after"):
        files = sorted(
            (results / "optimings").glob(f"op_timings_{side}_r*.json"),
            key=lambda p: int(p.stem.rsplit("_r", 1)[1]),
        )
        runs = []
        pooled = None
        for p in files:
            d = load(p)
            lp = p.with_name(p.stem + "_load.txt")
            runs.append(
                {
                    "file": p.name,
                    "loadavg_start_end": lp.read_text().strip().split("\n")
                    if lp.exists()
                    else None,
                    "raw": d,
                }
            )
            if pooled is None:
                pooled = json.loads(json.dumps(d))
                for c in pooled["configs"]:
                    for v in c["operations"].values():
                        v.pop("median_ns", None)
            else:
                for cp, cd in zip(pooled["configs"], d["configs"]):
                    assert cp["config"] == cd["config"] and cp["primes"] == cd["primes"]
                    cp["rounds"] += cd["rounds"]
                    for op, v in cd["operations"].items():
                        cp["operations"][op]["samples_ns"].extend(v["samples_ns"])
        ot[side] = {"invocations": runs, "pooled": pooled}
    manifest["op_timings"] = {
        "before": ot["before"],
        "after": ot["after"],
        "comparisons_pooled": op_timings_compare(ot["before"]["pooled"], ot["after"]["pooled"])
        if ot["before"]["pooled"] and ot["after"]["pooled"]
        else [],
    }

    # The HTTP harness ran five times per side, alternating which side went
    # first; per-request samples are pooled across the five invocations and
    # every deterministic output field is required to agree across them.
    http = {}
    for side in ("before", "after"):
        files = [results / f"http_{side}.json"] + sorted(results.glob(f"http_{side}_r*.json"))
        invocations = [load(p) for p in files]
        pooled = {}
        order = []
        for inv in invocations:
            for r in inv["records"]:
                k = (r["layer"], r["request"])
                if k not in pooled:
                    pooled[k] = json.loads(json.dumps(r))
                    pooled[k]["response_sha256_stable_across_invocations"] = r.get(
                        "response_sha256"
                    ) is not None
                    order.append(k)
                    continue
                p = pooled[k]
                for f in ("response_status", "response_bytes", "parse_result",
                          "request_bytes", "body_bytes", "response_connection_header"):
                    assert p.get(f) == r.get(f), (k, f)
                if p.get("response_sha256") != r.get("response_sha256"):
                    # e.g. a real session's GET carries a fresh session id
                    # and creation time per invocation.
                    p["response_sha256_stable_across_invocations"] = False
                for f in ("parse_samples_ns", "write_samples_ns", "roundtrip_samples_ns",
                          "parse_alloc_calls", "parse_alloc_bytes"):
                    if f in r:
                        p[f].extend(r[f])
                if "rounds" in r:
                    p["rounds"] += r["rounds"]
        records = []
        for k in order:
            r = pooled[k]
            for f in ("parse", "write", "roundtrip"):
                if f + "_samples_ns" in r:
                    st = stats(r[f + "_samples_ns"])
                    r[f + "_median_ns"] = st["median_ns"]
                    r[f + "_min_ns"] = st["min_ns"]
                    r[f + "_max_ns"] = st["max_ns"]
            for f in ("parse_alloc_calls", "parse_alloc_bytes"):
                if f in r:
                    assert len(set(r[f])) == 1, (k, f, "allocation count varied")
                    r[f + "_median"] = sorted(r[f])[len(r[f]) // 2]
            records.append(r)
        http[side] = {
            "invocations": [
                {"file": p.name, "loadavg_start": inv["loadavg_start"],
                 "loadavg_end": inv["loadavg_end"], "build_mode": inv["build_mode"]}
                for p, inv in zip(files, invocations)
            ],
            "pooled": {"records": records},
            "raw": invocations,
        }
    manifest["http"] = {
        "before": http["before"],
        "after": http["after"],
        "comparisons_pooled": http_compare(http["before"]["pooled"], http["after"]["pooled"]),
    }
    main_dir = results / "main"
    if main_dir.is_dir():
        manifest["reproducibility_check_on_main"] = {
            p.name: load(p) for p in sorted(main_dir.glob("*.json"))
        }

    out_path.write_text(json.dumps(manifest, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
