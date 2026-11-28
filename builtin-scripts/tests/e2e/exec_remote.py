"""A `Remote` and a `Ui` for the e2e lanes: commands run with `docker exec <container> sh -c <line>` as the container's root user, dialogs
are answered from a script."""

# region Imports

# Python native packages
import re
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, TypeVar

# Local packages
from transitus_sysadmin import Choice, Command, CommandResult, NullReporter, PrivilegeMode, SecretRef, TabFacts
from transitus_sysadmin.formatting import Redactor

# endregion

# region Globals

# The bound tab as the API lists it for a connected terminal opened from a saved SSH session.
EXEC_TAB = TabFacts(1, True, "terminal", "connected", "e2e", "Ssh")
# `^` and `$` around a phrase whose regex metacharacters are escaped with a backslash (see `SysadminRunner`).
_ESCAPED = re.compile(r"\\(.)")

_Answer = TypeVar("_Answer")
Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]

# endregion


# region Classes


class Docker:
	"""The `docker` client. `runner` is `subprocess.run`; tests pass a stub."""

	def __init__(self, binary: str = "docker", runner: Runner = subprocess.run) -> None:
		self.binary = binary
		self.__runner = runner

	def run(self, *args: str, timeout_s: float | None = None, check: bool = False) -> CommandResult:
		"""`docker <args>`, stdout and stderr merged. A command past `timeout_s` returns `timed_out`; `check` raises on a failure."""
		try:
			completed = self.__runner([self.binary, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout_s, check=False)
		except subprocess.TimeoutExpired as error:
			return CommandResult(None, self.__text(error.stdout), timed_out=True)
		result = CommandResult(completed.returncode, self.__text(completed.stdout))
		if check and not result.ok:
			raise RuntimeError(f"`docker {' '.join(args[:3])}` failed (exit {result.exit_code}): {result.output.strip()[-400:]}")
		return result

	@staticmethod
	def __text(data: Any) -> str:
		if data is None:
			return ""
		return bytes(data).decode("utf-8", errors="replace") if not isinstance(data, str) else data


@dataclass
class ExecRemote:
	"""Runs each `Command` as `docker exec <container> sh -c <line>`. The container user is root, so the run's privilege mode is ROOT and
	the line has no `sudo`. `history` keeps every command and its result, so a lane can assert that a read-only task changed nothing."""

	container: str
	docker: Docker = field(default_factory=Docker)
	tab: TabFacts = EXEC_TAB
	history: list[tuple[Command, CommandResult]] = field(default_factory=list)

	def run(self, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE, secret: SecretRef | None = None, secret_prompt: str | None = None) -> CommandResult:
		del secret, secret_prompt
		line = command.render(mode)
		# A trailing `exit $?` keeps a shell as the parent of the command (a bare `sh -c <command>` execs it), as the probe of the tab's shell expects.
		result = self.docker.run("exec", self.container, "sh", "-c", f"{line}; exit $?", timeout_s=command.timeout_s)
		limit = command.max_output_bytes
		encoded = result.output.encode("utf-8")
		if len(encoded) > limit:
			result = CommandResult(result.exit_code, encoded[:limit].decode("utf-8", errors="ignore"), result.timed_out, truncated=True)
		self.history.append((command, result))
		return result

	def interrupt(self) -> bool:
		return False

	def tab_facts(self) -> TabFacts:
		return self.tab

	@property
	def mutating(self) -> list[Command]:
		"""The commands that changed (or could change) the host."""
		return [command for command, _ in self.history if command.mutates]

	def displays(self) -> list[str]:
		return [command.display() for command, _ in self.history]


@dataclass
class Dialog:
	"""One question the task asked, the values it offered (selects and checklists) and what the script answered."""

	kind: str
	text: str
	answer: Any
	options: tuple[str, ...] = ()


@dataclass
class ExecUi:
	"""Answers dialogs from a script. Every `confirm` is accepted unless `accept` is False; a typed confirmation is answered with the phrase
	its pattern asks for. `selects`, `checklists` and `texts` are consumed in order; without one, a select takes its default (else the first
	option), a checklist takes the options named in `tick` (else the ones marked checked) and a text takes its default (else None, which
	cancels)."""

	accept: bool = True
	selects: list[str] = field(default_factory=list)
	checklists: list[list[str]] = field(default_factory=list)
	texts: list[str] = field(default_factory=list)
	tick: frozenset[str] | None = None
	dialogs: list[Dialog] = field(default_factory=list)

	def confirm(self, text: str, *, title: str | None = None, danger: bool = False) -> bool:
		del title, danger
		return self.__note("confirm", text, self.accept)

	def select(self, text: str, options: Sequence[Choice], *, title: str | None = None, default: str | None = None) -> str | None:
		del title
		answer = self.selects.pop(0) if self.selects else (default if default is not None else next((option.value for option in options if not option.disabled), None))
		return self.__note("select", text, answer, tuple(option.value for option in options))

	def checklist(self, text: str, options: Sequence[Choice], *, title: str | None = None, minimum: int | None = None, maximum: int | None = None) -> list[str] | None:
		del title, minimum, maximum
		if self.checklists:
			answer = self.checklists.pop(0)
		elif self.tick is not None:
			answer = [option.value for option in options if option.value in self.tick and not option.disabled]
		else:
			answer = [option.value for option in options if option.checked and not option.disabled]
		return self.__note("checklist", text, answer, tuple(option.value for option in options))

	def text(self, text: str, *, title: str | None = None, pattern: str | None = None, default: str | None = None) -> str | None:
		del title
		if self.texts:
			answer: str | None = self.texts.pop(0)
		elif pattern is not None and pattern.startswith("^") and pattern.endswith("$"):
			answer = _ESCAPED.sub(r"\1", pattern[1:-1])
		else:
			answer = default
		return self.__note("text", text, answer)

	def secret(self, text: str, *, title: str | None = None) -> SecretRef | None:
		del title
		return self.__note("secret", text, None)

	def asked(self, kind: str) -> list[Dialog]:
		return [dialog for dialog in self.dialogs if dialog.kind == kind]

	def __note(self, kind: str, text: str, answer: _Answer, options: tuple[str, ...] = ()) -> _Answer:
		self.dialogs.append(Dialog(kind, text, answer, options))
		return answer


@dataclass
class ExecBinding:
	"""The `Binding` a `SysadminRunner` runs over: the exec remote, the scripted dialogs and an empty redactor."""

	remote: ExecRemote
	ui: ExecUi
	redactor: Redactor = field(default_factory=Redactor)
	reporter: NullReporter = field(default_factory=NullReporter)
	closed: bool = False

	def close(self) -> None:
		self.closed = True


# endregion
