"""Generate a source-checked index from the maintained NINE65 proof receipts."""

import hashlib
import json
from pathlib import Path
import re
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
PIN = "46243f8017a45627d8e62008227b9c6ab4d888ae"
BASE = f"https://github.com/Skyelabz210/NINE65_v7/blob/{PIN}/"
UNIVERSAL = Path("lean4/CRAMUniversal")
GEOMETRY = Path("lean4/FoliatedCoprimeGeometry")
UNIVERSAL_RECEIPT = Path(
    "docs/proofs/cram/collection/CRAM Core Lock 2026-11-17/evidence/integrated-audit/verification.json"
)
GEOMETRY_RECEIPT = GEOMETRY / "evidence/runs/20261128T214234Z-i5us5ovf/verification.json"


def source_url(path, line=None):
    return BASE + quote(path.as_posix(), safe="/") + (f"#L{line}" if line else "")


def verify_bytes(path, expected):
    data = (ROOT / path).read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Proof receipt does not match {path}")
    return data


def declaration_url(path, source, name):
    short = re.escape(name.rsplit(".", 1)[-1])
    pattern = rf"(?m)^[ \t]*(?:(?:private|protected|noncomputable)\s+)*(?:theorem|lemma)\s+{short}(?=\s|:|\{{)"
    text = source.decode()
    matches = list(re.finditer(pattern, text))
    # A receipt establishes the name. When the textual location is ambiguous,
    # link to the whole verified source file instead of guessing a line number.
    line = text.count("\n", 0, matches[0].start()) + 1 if len(matches) == 1 else None
    return source_url(path, line)


def index(package, receipt_path, finite=False):
    receipt = json.loads((ROOT / receipt_path).read_text())
    if receipt["status"] != "PASS":
        raise ValueError(f"Receipt does not report PASS: {receipt_path}")
    if finite:
        hashes = receipt["source_sha256"]
        audited = [d for d in receipt["declarations"] if d["kind"] in ("theorem", "lemma")]
        locations = {d["name"]: d["file"] for d in audited}
        expected_count = receipt["authored_theorems"]
    else:
        hashes = {f["file"]: f["sha256"] for f in receipt["files"]}
        locations = {name: f["file"] for f in receipt["files"] for name in f["names"]}
        audited = receipt["theorems"]
        expected_count = receipt["theorem_declarations"]
        verify_bytes(package / "lake-manifest.json", receipt["lake_manifest_sha256"])
    sources = {f: verify_bytes(package / f, digest) for f, digest in hashes.items()}
    names = {d["name"] for d in audited}
    if len(audited) != expected_count or len(names) != expected_count or names != locations.keys():
        raise ValueError(f"Inconsistent named inventory in {receipt_path}")
    allowed = set(receipt["allowed_foundational_axioms"])
    rows = []
    for decl in sorted(audited, key=lambda d: d["name"]):
        name = decl["name"]
        if not set(decl["axioms"]) <= allowed:
            raise ValueError(f"Unexpected axiom in {name}")
        file = locations[name]
        path = package / file
        rows.append({
            "name": name,
            "path": path.as_posix(),
            "url": declaration_url(path, sources[file], name),
            "recorded_axioms": decl["axioms"],
        })
    return {
        "package": package.as_posix(),
        "receipt": source_url(receipt_path),
        "receipt_sha256": hashlib.sha256((ROOT / receipt_path).read_bytes()).hexdigest(),
        "evidence": "Reproduced pinned finite build on record" if finite else "Historical audit matched to current source bytes",
        "toolchain": receipt["toolchain"],
        "source_files": hashes,
        "theorems": rows,
    }


def main():
    register = {
        "repository": "Skyelabz210/NINE65_v7",
        "source_commit": PIN,
        "scope": "Maintained universal and finite-geometry theorem receipts",
        "verification": "SHA-256 and named inventory comparison. No new compilation or proof dependency extraction.",
        "packages": [index(UNIVERSAL, UNIVERSAL_RECEIPT), index(GEOMETRY, GEOMETRY_RECEIPT, finite=True)],
    }
    print(json.dumps(register, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
