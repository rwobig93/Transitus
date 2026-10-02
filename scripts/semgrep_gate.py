#!/usr/bin/env python3
"""Fails when a Semgrep JSON report holds a finding that the triaged baseline does not cover.

Used by scripts/semgrep.sh (and so by ci/semgrep.yml). The baseline is ci/semgrep-baseline.json,
described in ci/semgrep-baseline.md. A finding is keyed by rule name (the last dotted segment of
the Semgrep check id, so the key does not depend on where the rules were checked out) and file
path, never by line, so edits that only move code do not disturb it.
"""

# region Imports

# Python native packages
import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Self

# endregion


# region Classes


@dataclass
class Baseline:
	"""Accepted findings: per rule an optional informational flag and the accepted count per file."""

	rules: dict[str, dict] = field(default_factory=dict)

	@classmethod
	def load(cls, path: Path) -> Self:
		data = json.loads(path.read_text(encoding="utf-8"))
		return cls(rules=data["rules"])

	def is_informational(self, rule: str) -> bool:
		return bool(self.rules.get(rule, {}).get("informational", False))

	def accepted(self, rule: str, path: str) -> int:
		return int(self.rules.get(rule, {}).get("files", {}).get(path, 0))

	def entries(self) -> list[tuple[str, str, int]]:
		return [(rule, path, count) for rule, entry in self.rules.items() for path, count in entry.get("files", {}).items()]


@dataclass
class Report:
	"""Findings of one Semgrep run, counted per rule name and file path."""

	findings: Counter[tuple[str, str]] = field(default_factory=Counter)
	errors: list[tuple[str, str, str]] = field(default_factory=list)

	@classmethod
	def load(cls, path: Path) -> Self:
		data = json.loads(path.read_text(encoding="utf-8"))
		report = cls(errors=[(error.get("type", ""), error.get("rule_id", "").rsplit(".", 1)[-1], error.get("path", "")) for error in data.get("errors", [])])
		for result in data.get("results", []):
			report.findings[(result["check_id"].rsplit(".", 1)[-1], result["path"].removeprefix("./"))] += 1
		return report


@dataclass
class Gate:
	"""Compares a Report against a Baseline."""

	baseline: Baseline
	report: Report
	new: list[tuple[str, str, int, int]] = field(default_factory=list)
	informational: list[tuple[str, str, int, int]] = field(default_factory=list)
	stale: list[tuple[str, str, int, int]] = field(default_factory=list)

	def evaluate(self) -> Self:
		for (rule, path), found in sorted(self.report.findings.items()):
			accepted = self.baseline.accepted(rule, path)
			if found <= accepted:
				continue
			target = self.informational if self.baseline.is_informational(rule) else self.new
			target.append((rule, path, found, accepted))
		for rule, path, accepted in self.baseline.entries():
			found = self.report.findings.get((rule, path), 0)
			if found < accepted:
				self.stale.append((rule, path, found, accepted))
		return self

	def timeouts(self) -> list[tuple[str, str, str]]:
		"""A rule that timed out on a file may have hidden a finding, so a timeout is a failure, not partial coverage."""
		return [error for error in self.report.errors if error[0] == "Timeout"]

	def passed(self) -> bool:
		return not self.new and not self.timeouts()

	def print_summary(self) -> None:
		total = sum(self.report.findings.values())
		print(f"semgrep: {total} findings in {len(self.report.findings)} (rule, file) pairs, {len(self.report.errors)} scan errors")
		for error_type, rule, path in self.report.errors:
			print(f"{'TIMEOUT (a finding may be hidden, re-run)' if error_type == 'Timeout' else 'note (partial coverage)'}: {error_type} {rule} {path}")
		for rule, path, found, accepted in self.informational:
			print(f"note (informational rule): {rule} {path}: {found} found, {accepted} in the baseline - check every new block carries a SAFETY comment")
		for rule, path, found, accepted in self.stale:
			print(f"note (stale baseline entry): {rule} {path}: {found} found, {accepted} in the baseline - lower or remove the entry")
		for rule, path, found, accepted in self.new:
			print(f"NEW FINDING: {rule} {path}: {found} found, {accepted} in the baseline")
		if self.new:
			print("Fix the code, or triage it and add it to ci/semgrep-baseline.json and ci/semgrep-baseline.md (see docs/dev/ci-security.md).")
			entries: dict[str, dict] = {}
			for rule, path, found, _ in self.new + self.informational:
				entries.setdefault(rule, {"files": {}})["files"][path] = found
			print("Entries for ci/semgrep-baseline.json after triage: " + json.dumps(entries, indent=1, sort_keys=True))


# endregion


# region Functions


def main() -> int:
	parser = argparse.ArgumentParser(description="Fail on Semgrep findings that are not in the baseline.")
	parser.add_argument("--report", type=Path, required=True)
	parser.add_argument("--baseline", type=Path, required=True)
	arguments = parser.parse_args()
	gate = Gate(Baseline.load(arguments.baseline), Report.load(arguments.report)).evaluate()
	gate.print_summary()
	return 0 if gate.passed() else 1


# endregion


if __name__ == "__main__":
	sys.exit(main())
