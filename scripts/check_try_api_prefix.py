#!/usr/bin/env python3
"""Local regression gate for issue #85: no panic in the caller-validation
prefix of a fallible ``try_*`` API.

Issue #85 asks for "a source/API regression gate preventing
``assert!``/``unwrap``/``expect`` in the caller-validation prefix of ``try_*``
APIs". This is that gate. It is a LOCAL script: it is not wired into any
hosted workflow (hosted CI is retired by the owner directive of
28 November 2026). Run it from the repository root:

    python3 scripts/check_try_api_prefix.py              # gate, exit 1 on a violation
    python3 scripts/check_try_api_prefix.py --list       # also print every scanned function
    python3 scripts/check_try_api_prefix.py --self-test  # prove the gate can fail

Scope
-----
Every function whose name starts with ``try_``, of any visibility, defined in
a ``*.rs`` file under ``crates/nine65/src`` or ``crates/fhe-service/src``,
except

* files named ``*_tests.rs`` and anything under a ``bin/`` directory (the
  same exemptions ``scripts/check_no_panics.sh`` applies), and
* items gated by ``#[cfg(test)]``, ``#[cfg(all(test, ...))]`` or ``#[test]``
  (delimited by brace depth, so a ``#[cfg(test)] mod tests { ... }`` block of
  any length is skipped as a whole).

Declarations without a body (trait method signatures) are skipped.

Definitions
-----------
All matching is done on a *stripped* copy of the source in which line
comments, block comments (nested), string literals (plain, byte and raw) and
character literals are replaced by spaces. Offsets and line numbers are
preserved, and nothing inside a comment or a literal can match.

*Body*: the text between the first ``{`` that follows the function signature
at parenthesis/bracket depth zero and its matching ``}``. Compile-time
``const { ... }`` blocks inside the body are blanked before matching (a
``const { assert!(..) }`` is evaluated by the compiler, never at run time).

*Refusal point*: any of these tokens in the stripped body --

* the ``?`` operator,
* ``Err(``,
* the path ``None`` (as a whole word),
* a call to another fallible primitive, ``try_<identifier>(``.

*Caller-validation prefix*: the body text from its opening brace through the
end of the LAST refusal point. If the body contains no refusal point at all,
the prefix is the whole body.

The rationale for that boundary: up to its last refusal point a function is
still able to decline the caller's input, so nothing in that span may abort
the process instead of declining. After the last refusal point the function
is committed to producing a value; a panic there can only be an
internal-invariant assertion, which the audit table
(``docs/execution/2026-12-08/TRY_API_AUDIT.md``) justifies one by one and
which ``scripts/check_no_panics.sh ratchet`` counts.

*Violation*: any of these tokens inside the prefix --

    assert!   assert_eq!   assert_ne!   panic!   unreachable!
    unimplemented!   todo!   .unwrap()   .unwrap_err()   .expect(
    .expect_err(

``debug_assert!``, ``debug_assert_eq!`` and ``debug_assert_ne!`` are NOT
violations (they are compiled out of release builds; issue #85 item 5 keeps
them for internal invariants), and neither are the non-panicking
``unwrap_or``, ``unwrap_or_else`` and ``unwrap_or_default``.

Limits (stated so the gate is not over-read)
--------------------------------------------
The gate is textual and intra-procedural. It does not follow calls, so a
prefix that calls an infallible helper which itself panics is not detected
here; that class is what the per-function audit table covers. It does not
see indexing, arithmetic overflow or division by zero. It is a regression
guard for the specific pattern issue #85 names, not a proof of panic freedom.

The script uses integer arithmetic only.
"""

import argparse
import os
import re
import sys

SCAN_ROOTS = ("crates/nine65/src", "crates/fhe-service/src")

FN_RE = re.compile(r"\bfn\s+(try_[A-Za-z0-9_]*)")
VISIBILITY_RE = re.compile(r"(pub(?:\s*\([^)]*\))?)\s+(?:(?:const|async|unsafe)\s+)*$")
TEST_ATTR_RE = re.compile(r"#\s*\[\s*(?:cfg\s*\(\s*test\s*\)|cfg\s*\(\s*all\s*\(\s*test\b|test\s*\])")
REFUSAL_RE = re.compile(r"\?|\bErr\s*\(|\bNone\b|\btry_[A-Za-z0-9_]*\s*\(")
VIOLATION_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:assert|assert_eq|assert_ne|panic|unreachable|unimplemented|todo)\s*!"
    r"|\.\s*unwrap\s*\(\s*\)"
    r"|\.\s*unwrap_err\s*\(\s*\)"
    r"|\.\s*expect\s*\("
    r"|\.\s*expect_err\s*\("
)
CONST_BLOCK_RE = re.compile(r"\bconst\s*\{")


def strip_comments_and_literals(text):
    """Replace comments and string/char literals by spaces, keeping offsets."""
    out = list(text)
    length = len(text)
    i = 0

    def blank(start, end):
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    while i < length:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < length else ""
        if ch == "/" and nxt == "/":
            end = text.find("\n", i)
            if end < 0:
                end = length
            blank(i, end)
            i = end
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            j = i + 2
            while j < length and depth > 0:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
            continue
        # Raw strings: r"..", r#".."#, br#".."#
        raw = re.match(r"b?r(#*)\"", text[i:i + 40])
        if raw and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            hashes = raw.group(1)
            closer = "\"" + hashes
            start_body = i + raw.end()
            end = text.find(closer, start_body)
            end = length if end < 0 else end + len(closer)
            blank(i, end)
            i = end
            continue
        if ch == "\"":
            j = i + 1
            while j < length:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == "\"":
                    j += 1
                    break
                j += 1
            blank(i, j)
            i = j
            continue
        if ch == "'":
            # Character literal ('x', '\n', '\u{1F600}') versus lifetime ('a).
            literal = re.match(r"'(?:\\(?:u\{[0-9A-Fa-f_]+\}|x[0-9A-Fa-f]{2}|.)|[^\\'\n])'", text[i:i + 16])
            if literal:
                blank(i, i + literal.end())
                i += literal.end()
                continue
        i += 1
    return "".join(out)


def matching_brace(stripped, open_index):
    """Index just past the brace that closes stripped[open_index] == '{'."""
    depth = 0
    for k in range(open_index, len(stripped)):
        c = stripped[k]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return k + 1
    return len(stripped)


def test_gated_regions(stripped):
    """(start, end) spans of items behind #[cfg(test)] / #[test]."""
    regions = []
    for attr in TEST_ATTR_RE.finditer(stripped):
        k = attr.start()
        # Close this attribute, then skip any further attributes.
        while True:
            close = stripped.find("]", k)
            if close < 0:
                k = len(stripped)
                break
            k = close + 1
            rest = stripped[k:]
            lead = len(rest) - len(rest.lstrip())
            if rest.lstrip().startswith("#"):
                k += lead
                continue
            break
        # The gated item ends at the first of: the brace matching its body;
        # a ';' (bodiless item or statement); a ',' outside parentheses,
        # brackets and angle brackets (a struct field, enum variant, match
        # arm or struct-literal field); or the '}' that closes the enclosing
        # block. Without the last two a gated struct FIELD would swallow the
        # following impl block.
        depth_paren = 0
        depth_angle = 0
        end = len(stripped)
        j = k
        while j < len(stripped):
            c = stripped[j]
            if c in "([":
                depth_paren += 1
            elif c in ")]":
                depth_paren -= 1
            elif c == "<":
                depth_angle += 1
            elif c == ">":
                # Ignore the '>' of '->' and '=>'.
                if stripped[j - 1] not in "-=" and depth_angle > 0:
                    depth_angle -= 1
            elif c == ";" and depth_paren == 0:
                end = j + 1
                break
            elif c == "," and depth_paren == 0 and depth_angle == 0:
                end = j + 1
                break
            elif c == "}" and depth_paren == 0:
                end = j
                break
            elif c == "{" and depth_paren == 0:
                end = matching_brace(stripped, j)
                break
            j += 1
        regions.append((attr.start(), end))
    return regions


def blank_const_blocks(body):
    out = body
    for found in list(CONST_BLOCK_RE.finditer(body)):
        open_index = found.end() - 1
        end = matching_brace(out, open_index)
        out = out[:found.start()] + "".join(
            "\n" if c == "\n" else " " for c in out[found.start():end]
        ) + out[end:]
    return out


def line_of(text, offset):
    return text.count("\n", 0, offset) + 1


def scan_text(path, text):
    """Return (functions, violations) for one source text.

    functions: list of dicts {path, line, name, visibility, prefix_end_line,
               refusal_points}
    violations: list of dicts {path, line, name, fn_line, token}
    """
    stripped = strip_comments_and_literals(text)
    gated = test_gated_regions(stripped)
    functions = []
    violations = []
    for found in FN_RE.finditer(stripped):
        start = found.start()
        if any(lo <= start < hi for lo, hi in gated):
            continue
        # Locate the body: first '{' at paren/bracket depth zero; a ';' first
        # means a bodiless declaration.
        depth = 0
        j = found.end()
        open_index = -1
        while j < len(stripped):
            c = stripped[j]
            if c in "([":
                depth += 1
            elif c in ")]":
                depth -= 1
            elif c == ";" and depth == 0:
                break
            elif c == "{" and depth == 0:
                open_index = j
                break
            j += 1
        if open_index < 0:
            continue
        close_index = matching_brace(stripped, open_index)
        body = blank_const_blocks(stripped[open_index:close_index])
        refusals = list(REFUSAL_RE.finditer(body))
        prefix_end = refusals[-1].end() if refusals else len(body)
        prefix = body[:prefix_end]
        line_start = stripped.rfind("\n", 0, start) + 1
        visibility = VISIBILITY_RE.search(stripped[line_start:start])
        fn_line = line_of(stripped, start)
        functions.append({
            "path": path,
            "line": fn_line,
            "name": found.group(1),
            "visibility": visibility.group(1) if visibility else "private",
            "prefix_end_line": line_of(stripped, open_index + prefix_end),
            "refusal_points": len(refusals),
        })
        for bad in VIOLATION_RE.finditer(prefix):
            violations.append({
                "path": path,
                "line": line_of(stripped, open_index + bad.start()),
                "name": found.group(1),
                "fn_line": fn_line,
                "token": " ".join(bad.group(0).split()),
            })
    return functions, violations


def iter_sources(repo_root):
    for root in SCAN_ROOTS:
        base = os.path.join(repo_root, root)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames.sort()
            if "bin" in dirpath.replace("\\", "/").split("/"):
                continue
            for name in sorted(filenames):
                if not name.endswith(".rs") or name.endswith("_tests.rs"):
                    continue
                full = os.path.join(dirpath, name)
                yield os.path.relpath(full, repo_root).replace("\\", "/"), full


def scan_tree(repo_root):
    functions = []
    violations = []
    files = 0
    for relative, full in iter_sources(repo_root):
        with open(full, "r", encoding="utf-8") as handle:
            text = handle.read()
        found, bad = scan_text(relative, text)
        if found:
            files += 1
        functions.extend(found)
        violations.extend(bad)
    return functions, violations, files


def report(functions, violations, files, show_list):
    if show_list:
        for fn in functions:
            print("{path}:{line}: {visibility} fn {name} "
                  "(prefix ends line {prefix_end_line}, {refusal_points} refusal point(s))"
                  .format(**fn))
    for bad in violations:
        print("VIOLATION {path}:{line}: `{token}` in the caller-validation prefix of "
              "`{name}` (defined at line {fn_line})".format(**bad))
    print("check_try_api_prefix: scanned {} try_* function(s) in {} file(s); {} violation(s)"
          .format(len(functions), files, len(violations)))


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

SYNTHETIC_CLEAN = '''
pub struct Ctx {
    primes: Vec<u64>,
    #[cfg(test)]
    probe: std::collections::BTreeMap<u64, Vec<u64>>,
}
impl Ctx {
    /// Doc comment mentioning assert!(x) and .unwrap() must not match.
    pub fn try_level(&self, rns: &[u64], level: usize) -> Option<u128> {
        // assert!(level <= self.primes.len()); -- a comment, not code
        let label = "panic!(\\"not code\\") .expect(";
        debug_assert!(label.len() > 0);
        const { assert!(usize::BITS <= u64::BITS) };
        if level > self.primes.len() || rns.len() != level {
            return None;
        }
        let fallback = rns.first().copied().unwrap_or(0);
        let value = self.partial(level)?;
        // After the last refusal point: internal invariant only.
        assert!(value >= fallback as u128);
        Some(value)
    }
    pub(crate) fn try_delegate(&self) -> Result<u64, ()> {
        Self::try_other(7)
    }
    fn partial(&self, _level: usize) -> Option<u128> { Some(1) }
    fn try_other(v: u64) -> Result<u64, ()> { Ok(v) }
}
#[cfg(test)]
mod tests {
    pub fn try_in_tests() -> Option<u8> {
        assert!(true);
        None
    }
}
'''

SYNTHETIC_INJECTIONS = (
    ("assert!", "        if level > self.primes.len() || rns.len() != level {",
     "        assert!(level <= self.primes.len());\n"
     "        if level > self.primes.len() || rns.len() != level {"),
    ("assert_eq!", "        if level > self.primes.len() || rns.len() != level {",
     "        assert_eq!(rns.len(), level, \"len\");\n"
     "        if level > self.primes.len() || rns.len() != level {"),
    (".unwrap()", "rns.first().copied().unwrap_or(0);",
     "rns.first().copied().unwrap();"),
    (".expect(", "rns.first().copied().unwrap_or(0);",
     "rns.first().copied().expect(\"nonempty\");"),
    ("panic!", "            return None;",
     "            panic!(\"bad level\");"),
    ("unreachable!", "        Self::try_other(7)",
     "        if false { unreachable!() }\n        Self::try_other(7)"),
)


def self_test(repo_root):
    failures = []

    def expect(condition, message):
        if not condition:
            failures.append(message)

    functions, violations = scan_text("synthetic.rs", SYNTHETIC_CLEAN)
    names = sorted(fn["name"] for fn in functions)
    expect(names == ["try_delegate", "try_level", "try_other"],
           "synthetic: expected try_delegate, try_level, try_other outside test code, got {}".format(names))
    expect(not violations,
           "synthetic clean source must pass, got {}".format(violations))

    for token, old, new in SYNTHETIC_INJECTIONS:
        expect(SYNTHETIC_CLEAN.count(old) >= 1, "synthetic anchor missing for {}".format(token))
        mutated = SYNTHETIC_CLEAN.replace(old, new, 1)
        _, bad = scan_text("synthetic.rs", mutated)
        hit = [b for b in bad if b["token"].replace(" ", "").startswith(token.replace(" ", ""))]
        expect(len(hit) >= 1,
               "synthetic injection of `{}` was not detected (violations: {})".format(token, bad))

    # A try_* function with no refusal point at all: the whole body is prefix.
    no_refusal = "pub fn try_total(x: u64) -> u64 { assert!(x > 0); x }\n"
    _, bad = scan_text("synthetic.rs", no_refusal)
    expect(len(bad) == 1, "assert in a refusal-free try_* body must be a violation")

    # Real tree: the unmodified tree must pass, and re-injecting the exact
    # pattern issue #85's audit found (an assert on the caller-supplied level
    # at the top of RNSContext::try_to_int_level) must be detected.
    target = os.path.join(repo_root, "crates/nine65/src/arithmetic/rns.rs")
    marker = "    pub fn try_to_int_level(&self, rns: &[u64], level: usize) -> Option<u128> {\n"
    if not os.path.isfile(target):
        failures.append("real-tree injection: {} not found".format(target))
    else:
        with open(target, "r", encoding="utf-8") as handle:
            original = handle.read()
        expect(original.count(marker) == 1,
               "real-tree injection: expected exactly one try_to_int_level signature")
        _, clean = scan_text("crates/nine65/src/arithmetic/rns.rs", original)
        clean_here = [b for b in clean if b["name"] == "try_to_int_level"]
        expect(not clean_here,
               "real tree: try_to_int_level must be clean before injection, got {}".format(clean_here))
        injected = original.replace(
            marker,
            marker + "        assert!(\n            level <= self.primes.len(),\n"
            "            \"Level cannot exceed number of primes\"\n        );\n",
            1,
        )
        _, bad = scan_text("crates/nine65/src/arithmetic/rns.rs", injected)
        hit = [b for b in bad if b["name"] == "try_to_int_level" and b["token"].startswith("assert")]
        expect(len(hit) == 1,
               "real-tree injection into try_to_int_level was not detected (got {})".format(bad))

    if failures:
        for message in failures:
            print("SELF-TEST FAILURE: " + message)
        print("check_try_api_prefix --self-test: FAILED ({} failure(s))".format(len(failures)))
        return 1
    print("check_try_api_prefix --self-test: OK "
          "({} synthetic injections and 1 real-tree injection detected; clean inputs pass)"
          .format(len(SYNTHETIC_INJECTIONS) + 1))
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo-root", default=None,
                        help="repository root (default: the parent of this script's directory)")
    parser.add_argument("--list", action="store_true",
                        help="print every scanned try_* function and where its prefix ends")
    parser.add_argument("--self-test", action="store_true",
                        help="inject violations and require the gate to detect them")
    args = parser.parse_args(argv)
    repo_root = args.repo_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    if args.self_test:
        return self_test(repo_root)

    functions, violations, files = scan_tree(repo_root)
    report(functions, violations, files, args.list)
    if not functions:
        print("check_try_api_prefix: no try_* functions found -- refusing to pass on an empty scan")
        return 1
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
