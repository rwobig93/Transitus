"""What the helper needs from Transitus: a `Remote` that runs commands on the bound tab and a `Ui` that asks the user.
`_binding.py` implements both over the SDK client; tests use small stubs."""

# region Imports

# Python native packages
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Any, NoReturn, Protocol, Self, SupportsIndex

# Local packages
from .command import Command, PrivilegeMode

if TYPE_CHECKING:
	from collections.abc import Sequence

	from .facts import TabFacts

# endregion

# region Globals

PLACEHOLDER = "<secret>"
CUT_MARKER = " [cut]"
_LINE_BREAKS = re.compile(r"[\r\n\t]+")

# endregion


# region Classes


@dataclass(frozen=True)
class CommandResult:
	"""What a command printed and how it ended. `exit_code` is None when the command did not end by itself."""

	exit_code: int | None
	output: str
	timed_out: bool = False
	truncated: bool = False

	@property
	def ok(self) -> bool:
		return self.exit_code == 0 and not self.timed_out


@dataclass(frozen=True)
class Choice:
	"""One entry of `Ui.select` or `Ui.checklist`. A label or description over 200 characters is clipped with a trailing `...` before it is sent;
	a value over 200 characters is refused, because it comes back as the answer. A `disabled` entry is shown, greyed out and never pickable;
	give its reason as the description."""

	value: str
	label: str | None = None
	description: str | None = None
	checked: bool = False
	disabled: bool = False


class SecretRef:
	"""Stands for a secret the user typed for this run. It holds nothing: the binding that made it knows which host handle it
	means. It prints as `<secret>` and cannot be pickled or encoded as JSON."""

	__slots__ = ("__weakref__",)

	def __repr__(self) -> str:
		return PLACEHOLDER

	def __str__(self) -> str:
		return PLACEHOLDER

	def __format__(self, spec: str) -> str:
		return format(PLACEHOLDER, spec)

	def __reduce__(self) -> NoReturn:
		raise TypeError("a secret reference cannot be pickled")

	def __reduce_ex__(self, protocol: SupportsIndex) -> NoReturn:
		raise TypeError("a secret reference cannot be pickled")

	def __copy__(self) -> Self:
		return self

	def __deepcopy__(self, memo: dict[int, Any]) -> Self:
		return self


class _Budget:
	"""The characters of one result still allowed; every text is cut to what is left."""

	def __init__(self, left: int) -> None:
		self.__left = left

	def fit(self, text: str, limit: int, *, multiline: bool = False) -> str:
		if not multiline:
			text = _LINE_BREAKS.sub(" ", text)
		allowed = max(0, min(limit, self.__left))
		if len(text) > allowed:
			text = text[:allowed] if allowed <= len(CUT_MARKER) else text[: allowed - len(CUT_MARKER)] + CUT_MARKER
		self.__left -= len(text)
		return text


@dataclass(frozen=True)
class ResultLimits:
	"""What Transitus accepts in `run.set_progress` and `run.set_result` (API 1.3); anything longer is refused, so `RunResult.to_params` cuts first."""

	progress_message: int = 200
	summary: int = 4000
	rows: int = 40
	row_label: int = 80
	row_value: int = 1000
	sections: int = 16
	section_title: int = 120
	section_text: int = 65_536
	total: int = 262_144
	# Characters kept free for the `More` entries added after the budget is used up.
	reserve: int = 64

	def progress_line(self, message: str) -> str:
		"""A progress message on one line, cut to what Transitus accepts."""
		return _Budget(self.progress_message).fit(message, self.progress_message)


RESULT_LIMITS = ResultLimits()


@dataclass(frozen=True)
class DialogLimits:
	"""What Transitus accepts in a select, checklist, confirm or input dialog (`MAX_TITLE`, `MAX_MESSAGE`, `MAX_OPTIONS` and `MAX_LABEL` in
	crates/transitus-script/src/api/ui.rs); a dialog over a limit is refused with `invalid_request`."""

	title: int = 120
	message: int = 4000
	min_options: int = 1
	max_options: int = 200
	# The longest option value, label and description.
	option_text: int = 200

	def clip(self, text: str) -> str:
		"""An option label or description cut to the limit with a trailing `...`."""
		return text if len(text) <= self.option_text else text[: self.option_text - 3] + "..."


DIALOG_LIMITS = DialogLimits()


class ResultStatus(StrEnum):
	"""How a run went, as the result window shows it."""

	SUCCESS = "success"
	WARNING = "warning"
	ERROR = "error"
	INFO = "info"


@dataclass(frozen=True)
class ResultRow:
	label: str
	value: str

	def mapped(self, change: Callable[[str], str]) -> "ResultRow":
		return ResultRow(change(self.label), change(self.value))


@dataclass(frozen=True)
class ResultSection:
	"""A titled block of a result: free text, rows or both; `monospace` shows the text in a fixed-width font (command output, tables)."""

	title: str
	text: str | None = None
	rows: tuple[ResultRow, ...] = ()
	monospace: bool = False

	def mapped(self, change: Callable[[str], str]) -> "ResultSection":
		return replace(self, title=change(self.title), text=None if self.text is None else change(self.text), rows=tuple(row.mapped(change) for row in self.rows))


@dataclass(frozen=True)
class RunResult:
	"""What the run found, shown by Transitus next to the run. Every field is optional; a missing status follows the run's outcome."""

	status: ResultStatus | None = None
	summary: str | None = None
	rows: tuple[ResultRow, ...] = ()
	sections: tuple[ResultSection, ...] = ()

	def mapped(self, change: Callable[[str], str]) -> "RunResult":
		"""The same result with `change` applied to every text."""
		return replace(
			self,
			summary=None if self.summary is None else change(self.summary),
			rows=tuple(row.mapped(change) for row in self.rows),
			sections=tuple(section.mapped(change) for section in self.sections),
		)

	def texts(self) -> list[str]:
		"""Every text of the result, for a check that a secret is in none of them."""
		found = [] if self.summary is None else [self.summary]
		for row in self.rows:
			found += [row.label, row.value]
		for section in self.sections:
			found.append(section.title)
			if section.text is not None:
				found.append(section.text)
			for row in section.rows:
				found += [row.label, row.value]
		return found

	def to_params(self, limits: ResultLimits = RESULT_LIMITS) -> dict[str, Any]:
		"""The parameters of `run.set_result`, only the fields that are set. Texts longer than a limit end in ` [cut]`, rows and sections past
		their counts become one `More` entry that says how many are not shown, and nothing exceeds the total."""
		budget = _Budget(limits.total - limits.reserve)
		params: dict[str, Any] = {}
		if self.status is not None:
			params["status"] = str(self.status)
		if self.summary is not None:
			params["summary"] = budget.fit(self.summary, limits.summary, multiline=True)
		if self.rows:
			params["rows"] = self.__rows(self.rows, limits, budget)
		if self.sections:
			params["sections"] = self.__sections(limits, budget)
		return params

	@staticmethod
	def __rows(rows: tuple[ResultRow, ...], limits: ResultLimits, budget: _Budget) -> list[dict[str, str]]:
		shown = rows if len(rows) <= limits.rows else rows[: limits.rows - 1]
		entries = [{"label": budget.fit(row.label, limits.row_label), "value": budget.fit(row.value, limits.row_value)} for row in shown]
		if len(shown) < len(rows):
			entries.append({"label": "More", "value": f"{len(rows) - len(shown)} not shown"})
		return entries

	def __sections(self, limits: ResultLimits, budget: _Budget) -> list[dict[str, Any]]:
		shown = self.sections if len(self.sections) <= limits.sections else self.sections[: limits.sections - 1]
		entries: list[dict[str, Any]] = []
		for section in shown:
			entry: dict[str, Any] = {"title": budget.fit(section.title, limits.section_title)}
			if section.text is not None:
				entry["text"] = budget.fit(section.text, limits.section_text, multiline=True)
			if section.rows:
				entry["rows"] = self.__rows(section.rows, limits, budget)
			if section.monospace:
				entry["monospace"] = True
			entries.append(entry)
		if len(shown) < len(self.sections):
			entries.append({"title": "More", "text": f"{len(self.sections) - len(shown)} not shown"})
		return entries


class Remote(Protocol):
	"""The bound terminal tab of the run."""

	def run(self, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE, secret: SecretRef | None = None, secret_prompt: str | None = None) -> CommandResult:
		"""Runs `command` in the tab's shell, rendered for privilege `mode`. With `secret`, the host types that secret once
		when the last output line matches the regex `secret_prompt`. A command past its timeout returns `timed_out`."""
		...

	def interrupt(self) -> bool:
		"""Sends Ctrl-C to the tab; False when that was not possible."""
		...

	def tab_facts(self) -> "TabFacts":
		"""What the tab is right now: kind, connection state and the protocol of its saved session."""
		...


class Ui(Protocol):
	"""Dialogs. A dismissed dialog returns None (or False for `confirm`); the runner treats it as cancel."""

	def confirm(self, text: str, *, title: str | None = None, danger: bool = False) -> bool: ...

	def select(self, text: str, options: "Sequence[Choice]", *, title: str | None = None, default: str | None = None) -> str | None: ...

	def checklist(self, text: str, options: "Sequence[Choice]", *, title: str | None = None, minimum: int | None = None, maximum: int | None = None) -> list[str] | None: ...

	def text(self, text: str, *, title: str | None = None, pattern: str | None = None, default: str | None = None) -> str | None: ...

	def secret(self, text: str, *, title: str | None = None) -> SecretRef | None: ...


class Reporter(Protocol):
	"""Tells Transitus how far the run is and what it found. Neither call ever raises: progress is dropped when it cannot be sent."""

	def progress(self, fraction: float | None, message: str | None) -> None: ...

	def result(self, result: RunResult) -> str | None:
		"""Sends the result; returns a note for the log when it could not be delivered."""
		...


class NullReporter:
	"""A `Reporter` that shows nothing, for a run with no Transitus to tell."""

	def progress(self, fraction: float | None, message: str | None) -> None:
		return None

	def result(self, result: RunResult) -> str | None:
		return None


# endregion
