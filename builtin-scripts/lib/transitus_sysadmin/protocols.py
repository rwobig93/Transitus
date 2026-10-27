"""What the helper needs from Transitus: a `Remote` that runs commands on the bound tab and a `Ui` that asks the user.
`_binding.py` implements both over the SDK client; tests use small stubs."""

# region Imports

# Python native packages
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, NoReturn, Protocol, Self, SupportsIndex

# Local packages
from .command import Command, PrivilegeMode

if TYPE_CHECKING:
	from collections.abc import Sequence

	from .facts import TabFacts

# endregion

# region Globals

PLACEHOLDER = "<secret>"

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
	"""One entry of `Ui.select` or `Ui.checklist`. A `disabled` entry is shown, greyed out and never pickable; give its reason as the description."""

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


# endregion
