"""The Semgrep gate (scripts/semgrep_gate.py) on scan errors and new findings.

Run: python3 -m unittest discover -s scripts/ci/tests -v
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from semgrep_gate import Baseline, Gate, Report  # noqa: E402


class SemgrepGate(unittest.TestCase):
    def passed(self, errors=(), results=(), accepted=()):
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.json"
            report.write_text(json.dumps({"errors": list(errors), "results": list(results)}), encoding="utf-8")
            baseline = Baseline(rules={}, errors=list(accepted))
            return Gate(baseline, Report.load(report)).evaluate().passed()

    def test_a_memory_error_fails_the_gate(self):
        self.assertFalse(self.passed([{"type": "Out of memory", "path": "a.rs"}]))

    def test_partial_parsing_in_list_form_passes(self):
        error = {"type": ["PartialParsing", [{"path": "a.rs"}]], "rule_id": None, "path": "a.rs"}
        self.assertTrue(self.passed([error]))

    def test_an_accepted_error_passes(self):
        error = {"type": "Syntax error", "path": "./a.rs"}
        entry = {"type": "Syntax error", "path": "a.rs", "reason": "test"}
        self.assertTrue(self.passed([error], accepted=[entry]))
        self.assertFalse(self.passed([{**error, "path": "b.rs"}], accepted=[entry]))

    def test_a_timeout_cannot_be_accepted(self):
        entry = {"type": "Timeout", "path": "a.rs", "reason": "test"}
        self.assertFalse(self.passed([{"type": "Timeout", "rule_id": "x.y", "path": "a.rs"}], accepted=[entry]))

    def test_new_findings_still_fail(self):
        self.assertFalse(self.passed(results=[{"check_id": "x.rule", "path": "a.rs"}]))


if __name__ == "__main__":
    unittest.main()
