#!/usr/bin/env python3
"""Filesystem/runner controls. Mocked Lean output is never proof evidence.

Run with python3 -m unittest discover -s scripts -p 'test_check_proofs.py' -v.
The full package must separately pass the real pinned Lean build and audit.
"""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("check_proofs.py")
SPEC = importlib.util.spec_from_file_location("check_proofs", SCRIPT)
AUDIT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUDIT)


class EvidenceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="foliated-audit-control-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "package"
        self.root.mkdir()
        (self.root / "lean-toolchain").write_text("leanprover/lean4:v4.27.0-rc1\n")
        (self.root / "lakefile.toml").write_text('name = "fixture"\n')
        (self.root / "lake-manifest.json").write_text('{"packages": []}\n')
        self.source = self.root / "FoliatedCoprimeGeometry.lean"
        self.source.write_text("namespace FoliatedCoprimeGeometry\ntheorem fixture : True := trivial\nend FoliatedCoprimeGeometry\n")
        # Include the running verifier in the fixture snapshot, as in a real package.
        scripts = self.root / "scripts"
        scripts.mkdir()
        self.verifier = scripts / "check_proofs.py"
        self.verifier.write_bytes(SCRIPT.read_bytes())
        self.output = self.root / "evidence"
        self.output.mkdir()
        (self.output / "verification.json").write_text('{"status":"PASS","historical":true}\n')
        (self.output / "verification.log").write_text("historical compiler evidence\n")
        self.history = self.files(self.output)
        self.mode = "success"

    @staticmethod
    def files(directory):
        return {p.relative_to(directory).as_posix(): p.read_bytes()
                for p in directory.rglob("*") if p.is_file()}

    def run_command(self, command, **kwargs):
        log = kwargs["stdout"]
        if "--version" in command:
            version = "4.26.0" if self.mode == "wrong-version" else "4.27.0-rc1"
            log.write("Lean (version " + version + ", control fixture)\n")
        elif command[-1] == "Audit.lean":
            if self.mode == "inventory-mismatch":
                log.write("'FoliatedCoprimeGeometry.other' does not depend on any axioms\n")
            else:
                axioms = "[unapprovedFixture]" if self.mode == "bad-axiom" else "[propext]"
                log.write("'FoliatedCoprimeGeometry.fixture' depends on axioms: " + axioms + "\n")
            if self.mode == "changed-source":
                self.source.write_text(self.source.read_text() + "-- changed during audit\n")
        else:
            log.write("compiler output retained\n")
            if self.mode == "interrupted":
                raise KeyboardInterrupt()
            if self.mode == "warning":
                log.write("warning: injected warning\n")
            if self.mode == "compile-failure":
                log.write("error: injected compiler failure\n")
                return subprocess.CompletedProcess(command, 1)
        return subprocess.CompletedProcess(command, 0)

    def invoke(self, lean=None):
        before = set((self.output / "runs").iterdir()) if (self.output / "runs").exists() else set()
        with patch.object(AUDIT, "ROOT", self.root), \
             patch.object(AUDIT, "__file__", str(self.verifier)), \
             patch.object(AUDIT, "source_commit", return_value="a" * 40), \
             patch.object(AUDIT.subprocess, "run", side_effect=self.run_command), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            status = AUDIT.main(["--lean", lean or sys.executable,
                                 "--output-dir", str(self.output)])
        created = set((self.output / "runs").iterdir()) - before
        self.assertEqual(len(created), 1)
        run = created.pop()
        for name, content in self.history.items():
            self.assertEqual((self.output / name).read_bytes(), content)
        return status, run

    def assert_failure(self, message):
        status, run = self.invoke()
        self.assertNotEqual(status, 0)
        self.assertFalse((run / "verification.json").exists())
        failure = json.loads((run / "failure.json").read_text())
        self.assertIn(message, failure["error"])
        self.assertEqual(failure["verification_log_sha256"],
                         hashlib.sha256((run / "verification.log").read_bytes()).hexdigest())
        return run

    def test_success_publishes_bound_receipt_and_preserves_history(self):
        status, run = self.invoke()
        self.assertEqual(status, 0)
        self.assertFalse((run / "failure.json").exists())
        receipt = json.loads((run / "verification.json").read_text())
        self.assertEqual(receipt["status"], "PASS")
        self.assertEqual(receipt["authored_theorems"], 1)
        self.assertEqual(receipt["source_git_commit"], "a" * 40)
        self.assertEqual(receipt["verification_log_sha256"],
                         hashlib.sha256((run / "verification.log").read_bytes()).hexdigest())
        self.assertEqual(receipt["source_sha256"][self.source.name], AUDIT.digest(self.source))

    def test_repeated_attempts_preserve_previous_success_and_failure(self):
        _, first = self.invoke()
        first_bytes = self.files(first)
        self.mode = "compile-failure"
        second = self.assert_failure("Lean check failed")
        second_bytes = self.files(second)
        self.mode = "success"
        status, third = self.invoke()
        self.assertEqual(status, 0)
        self.assertNotEqual(first, third)
        self.assertEqual(self.files(first), first_bytes)
        self.assertEqual(self.files(second), second_bytes)

    def test_failed_receipt_publication_cannot_leave_a_partial_pass(self):
        original = Path.replace

        def replace(path, target):
            if path.name == "verification.json.tmp":
                raise OSError("injected publication failure")
            return original(path, target)

        with patch.object(Path, "replace", replace):
            self.assert_failure("injected publication failure")

    def test_absent_historical_evidence_does_not_block_success(self):
        for name in self.history:
            (self.output / name).unlink()
        self.history = {}
        status, _ = self.invoke()
        self.assertEqual(status, 0)

    def test_missing_executable_preserves_history_and_records_failure(self):
        status, run = self.invoke(str(self.root / "missing-lean"))
        self.assertEqual(status, 1)
        self.assertFalse((run / "verification.json").exists())
        self.assertIn("Pinned Lean executable", (run / "failure.json").read_text())

    def test_forbidden_source_preserves_history(self):
        self.source.write_text(self.source.read_text() + "\naxiom forbidden : False\n")
        self.assert_failure("Unapproved admission")

    def test_zero_declaration_audit_is_refused(self):
        self.source.write_text("-- No declarations\n")
        self.assert_failure("No authored declarations")

    def test_wrong_toolchain_cannot_reuse_historical_pass(self):
        self.mode = "wrong-version"
        self.assert_failure("Wrong toolchain")

    def test_compiler_failure_retains_attempt_output(self):
        self.mode = "compile-failure"
        run = self.assert_failure("Lean check failed")
        self.assertIn("error: injected compiler failure", (run / "verification.log").read_text())

    def test_warning_is_still_fatal(self):
        self.mode = "warning"
        self.assert_failure("Lean check failed")

    def test_unapproved_axiom_is_still_fatal(self):
        self.mode = "bad-axiom"
        self.assert_failure("Unapproved axioms")

    def test_incomplete_inventory_is_still_fatal(self):
        self.mode = "inventory-mismatch"
        self.assert_failure("Axiom output does not match")

    def test_source_changed_after_snapshot_is_still_fatal(self):
        self.mode = "changed-source"
        self.assert_failure("Sources changed during verification")

    def test_interrupt_retains_partial_log_and_has_no_pass(self):
        self.mode = "interrupted"
        status, run = self.invoke()
        self.assertEqual(status, 130)
        self.assertFalse((run / "verification.json").exists())
        self.assertEqual(json.loads((run / "failure.json").read_text())["status"], "INTERRUPTED")
        self.assertIn("compiler output retained", (run / "verification.log").read_text())


if __name__ == "__main__":
    unittest.main()
