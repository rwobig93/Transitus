"""Steps and plans: what a task would change, checked and previewed before anything is applied."""

# region Imports

# Python native packages
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

# Local packages
from .formatting import Table
from .validators import TerminalText

if TYPE_CHECKING:
	from .command import Command
	from .task import TaskContext

# endregion

# region Globals

DIALOG_LIMIT = 3500

# endregion


# region Enums


class StepStatus(Enum):
	"""How a step ended."""

	APPLIED = "applied"
	SKIPPED = "skipped"
	FAILED = "failed"
	NOT_RUN = "not run"
	DECLINED = "declined"

	@classmethod
	def _missing_(cls, value: object) -> "StepStatus | None":
		if isinstance(value, str):
			for status in cls:
				if status.value == value.strip().lower().replace("_", " "):
					return status
		return None

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


class Step(ABC):
	"""One change. `check` returns True when the host already has it (the step is skipped); `preview` gives read-only
	commands that show what would change (run in the dry run); `apply` gives the commands that change the host (every one
	`mutates`); `verify` checks the result afterwards.

	Set `destructive` for changes that lose data (the plan dialog asks for `confirm_phrase` to be typed),
	`separate_confirm` for a step that needs its own yes (package installs; for the first pending step the question joins the
	plan dialog), and `needs_root` False for a step whose commands run as the login user."""

	title: str = ""
	destructive: bool = False
	undo_hint: str = "not reversible"
	separate_confirm: str | None = None
	needs_root: bool = True

	def check(self, ctx: "TaskContext") -> bool:
		return False

	def preview(self, ctx: "TaskContext") -> "list[Command]":
		return []

	@abstractmethod
	def apply(self, ctx: "TaskContext") -> "list[Command]": ...

	def verify(self, ctx: "TaskContext") -> bool:
		return True

	def expected(self, ctx: "TaskContext") -> str:
		"""The state after the step, for the plan table, such as `/ grows from 20.0 GiB to 30.0 GiB`."""
		return ""

	def confirm_phrase(self, ctx: "TaskContext") -> str:
		"""What the user types to confirm a destructive step, such as the disk path `/dev/sdb`."""
		return ""


@dataclass(frozen=True)
class StepResult:
	title: str
	status: StepStatus
	detail: str = ""
	seconds: float = 0.0


@dataclass(frozen=True)
class PlannedStep:
	"""A step as the dry run found it."""

	step: Step
	satisfied: bool
	expected: str
	preview: tuple[str, ...] = field(default_factory=tuple)


class Plan:
	"""The ordered steps of a task and, after the dry run, what each would do."""

	def __init__(self, steps: Sequence[Step], *, notes: Sequence[str] = ()) -> None:
		self.__steps = tuple(steps)
		self.__notes = list(notes)
		self.__planned: list[PlannedStep] = []

	@property
	def steps(self) -> tuple[Step, ...]:
		return self.__steps

	@property
	def notes(self) -> list[str]:
		return list(self.__notes)

	@property
	def planned(self) -> tuple[PlannedStep, ...]:
		return tuple(self.__planned)

	@property
	def pending(self) -> tuple[PlannedStep, ...]:
		"""The steps the dry run found still to do."""
		return tuple(planned for planned in self.__planned if not planned.satisfied)

	@property
	def destructive(self) -> bool:
		return any(planned.step.destructive for planned in self.pending)

	def note(self, text: str) -> None:
		self.__notes.append(text)

	def record(self, planned: PlannedStep) -> None:
		self.__planned.append(planned)

	def table(self) -> str:
		"""The plan as a table for the run log."""
		table = Table(["#", "Step", "Now", "After", "Undo"])
		for number, planned in enumerate(self.__planned, 1):
			now = "already done" if planned.satisfied else ("WILL CHANGE (destructive)" if planned.step.destructive else "will change")
			table.add(number, planned.step.title, now, planned.expected, "" if planned.satisfied else planned.step.undo_hint)
		return table.render()

	def dialog_text(self) -> str:
		"""The pending steps for the confirmation dialog: a heading line, one `N. ` line per step and one `Note: ` line per note. The undo
		hints and the dry-run output stay in the run log."""
		lines = ["Planned changes:"]
		for number, planned in enumerate(self.pending, 1):
			flag = " [destructive]" if planned.step.destructive else ""
			after = f" -> {planned.expected}" if planned.expected else ""
			lines.append(f"{number}. {planned.step.title}{after}{flag}")
		lines += [f"Note: {note}" for note in self.__notes]
		return TerminalText.clean("\n".join(lines), DIALOG_LIMIT)


# endregion
