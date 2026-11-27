"""What the read-only report scripts share: findings, the report of one section, the section base, the optional probe of a tool that may be
missing, and the one question whether to use root for a fuller report."""

# region Imports

# Python native packages
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Generic, TypeVar

# Local packages
from .command import NOT_FOUND, Command
from .errors import RefusedError
from .formatting import Table
from .output import tail
from .protocols import CommandResult
from .task import TaskContext
from .validators import TerminalText

# endregion

# region Globals

MAX_TEXT_CHARS = 400
Settings = TypeVar("Settings")
Report = TypeVar("Report", bound="SectionReport")

# endregion

__all__ = [
	"MAX_TEXT_CHARS",
	"Finding",
	"Probe",
	"RootChoice",
	"RootQuestion",
	"RootText",
	"Section",
	"SectionReport",
	"Severity",
]


# region Enums


class Severity(Enum):
	"""How serious a finding is: WARN is worth a look, FAIL needs action."""

	WARN = "WARN"
	FAIL = "FAIL"

	@classmethod
	def _missing_(cls, value: object) -> "Severity":
		return cls.WARN

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


@dataclass(frozen=True)
class Finding:
	"""One warning or failure of the summary; `due` is the date a dated finding (a certificate) falls due, which a report may sort by."""

	severity: Severity
	section: str
	text: str
	due: datetime | None = None

	def line(self) -> str:
		return f"{self.severity} [{self.section}] {self.text}"


class SectionReport:
	"""What one section found: text blocks for the run log and the saved file, plus its findings."""

	ALL_CLEAR = "all clear, nothing to report"

	def __init__(self, key: str, title: str) -> None:
		self.key = key
		self.title = title
		self.blocks: list[str] = []
		self.findings: list[Finding] = []

	def table(self, table: Table) -> None:
		self.blocks.append(table.render())

	def text(self, text: str) -> None:
		self.blocks.append(TerminalText.clean(text, MAX_TEXT_CHARS))

	def note(self, text: str) -> None:
		self.blocks.append(f"Note: {TerminalText.clean(text, MAX_TEXT_CHARS)}")

	def warn(self, text: str) -> None:
		self.findings.append(Finding(Severity.WARN, self.key, text))

	def fail(self, text: str) -> None:
		self.findings.append(Finding(Severity.FAIL, self.key, text))

	def render(self) -> str:
		return "\n".join([f"== {self.title} ==", *self.blocks])

	@staticmethod
	def headline(findings: Sequence[Finding]) -> str:
		"""One line of counts by severity, the most serious first and zero counts left out (`3 critical, 2 warnings`); `ALL_CLEAR` without findings."""
		critical = sum(1 for finding in findings if finding.severity is Severity.FAIL)
		warnings = sum(1 for finding in findings if finding.severity is Severity.WARN)
		parts = [f"{critical} critical"] if critical else []
		if warnings:
			parts.append(f"{warnings} warning" if warnings == 1 else f"{warnings} warnings")
		return ", ".join(parts) or SectionReport.ALL_CLEAR


class Section(ABC, Generic[Settings, Report]):
	"""One part of a report. `collect` runs the section's read-only commands with the run's settings and returns what they showed (a `Report`, the base
	`SectionReport` or a subclass of it with more fields). `start` makes a base report."""

	key: str = ""
	title: str = ""
	# Whether root gives a fuller picture (the journal, process names of sockets, unreadable folders).
	needs_root: bool = False

	@abstractmethod
	def collect(self, ctx: TaskContext, settings: Settings) -> Report: ...

	def start(self) -> SectionReport:
		return SectionReport(self.key, self.title)


class Probe:
	"""Runs the commands of a section; a tool that is missing or fails degrades to a note instead of ending the run."""

	@classmethod
	def optional(cls, ctx: TaskContext, report: SectionReport, command: Command, what: str) -> CommandResult | None:
		"""The result of a command that worked; a note and None when the tool is missing or failed."""
		result = ctx.run(command)
		if result.exit_code == NOT_FOUND:
			report.note(f"{what} is not available on this host ({command.head} is not installed)")
			return None
		if not result.ok:
			report.note(f"{what} failed (exit {result.exit_code}): {tail(result.output, 2, 200, strip=True)}")
			return None
		if result.truncated:
			report.note(f"{what}: the output was cut at {command.max_output_bytes} bytes")
		return result


@dataclass(frozen=True)
class RootChoice:
	"""The answer to the root question: whether root is used, and the note to record when it is not."""

	use_root: bool
	note: str | None = None


class RootText:
	"""The wording every report script uses for the root question and its two notes."""

	DECLINED = "root was not used; some output shows less"
	REFUSED = "root was not used"

	@staticmethod
	def question(subject: str, affected: Sequence[str]) -> str:
		"""The question to use sudo for a fuller `subject` (`report`), naming what it affects."""
		return f"Use sudo for a fuller {subject}? It affects: {', '.join(affected)}. Without root these show less."


class RootQuestion:
	"""Asks once whether to use sudo for a fuller report. `declined` is the note recorded when the user says no, `refused` the start of the note
	recorded when sudo is not available or not accepted (the reason follows); both default to the shared `RootText`. A login as root asks nothing."""

	def __init__(self, title: str, question: str, *, declined: str = RootText.DECLINED, refused: str = RootText.REFUSED) -> None:
		self.__title = title
		self.__question = question
		self.__declined = declined
		self.__refused = refused

	def ask(self, ctx: TaskContext) -> RootChoice:
		try:
			if not ctx.facts.is_root and not ctx.ui.confirm(self.__question, title=self.__title):
				return RootChoice(False, self.__declined)
			ctx.privilege.ensure(ctx.remote, ctx.ui)
		except RefusedError as error:
			note = f"{self.__refused}: {error}"
			ctx.out(f"Note: {note}")
			return RootChoice(False, note)
		return RootChoice(True)


# endregion
