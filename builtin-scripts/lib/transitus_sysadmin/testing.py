"""Test doubles for the built-in sysadmin scripts: a bound tab (`FakeRemote`), dialogs (`FakeUi`), the SDK client
(`FakeTransitusClient`), per-distro command fixtures, a state simulator for LVM hosts and a loader for script files, so a task
is tested without SSH, a GUI or the real SDK. Tests import this module; it is not part of the installed helper.

The fakes match commands, they never run a shell: `Command.sh` is matched by its text, and quoting, pipes and redirections are
covered by the real-shell tests of the helper and by the e2e lane."""

# region Imports

# Python native packages
import dataclasses
import importlib.util
import json
import re
import secrets
import shlex
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any, ClassVar, Self

# Non-native packages
from transitus import RpcError, SecretHandle

# Local packages
from .batch import TOOL_SCRIPT, BatchRead
from .command import ENV_PREFIX, SBIN_PATH_WORD, Command, PrivilegeMode
from .errors import RefusedError
from .facts import HostProbe, TabFacts
from .formatting import Redactor, SizeParser
from .protocols import DIALOG_LIMITS, RESULT_LIMITS, Choice, CommandResult, DialogLimits, ResultLimits, RunResult, SecretRef
from .task import ConfirmPhrase, ExitCode, SysadminRunner, SysadminTask

# endregion

# region Globals

SENTINEL = "S3NT1NEL-pa$$word"
SSH_TAB = TabFacts(7, True, "terminal", "connected", "s-1", "Ssh")
SUDO_PROMPT_TEXT = "[transitus-sudo] password: "
DISTROS = ("rhel9", "fedora41", "debian12", "ubuntu2404", "sles15")
ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ROOT = ROOT / "tests" / "fixtures"
SCRIPT_ROOT = ROOT / "linux"

# What the SDK API answers with: the shared error codes of -32003 (not_found), -32004 (timeout) and -32014 (tab_out_of_scope).
CODE_NOT_FOUND = -32003
CODE_TIMEOUT = -32004
CODE_TAB_OUT_OF_SCOPE = -32014

MIB = 1024**2
GIB = 1024**3
SECTOR = 512
EXTENT = 4 * MIB
PV_METADATA = MIB
GPT_TAIL = MIB
FIRST_START = MIB
# What a filesystem keeps for itself: `df` reports the filesystem size minus this.
FS_OVERHEAD = 64 * MIB
LVM_TOOLS = frozenset(
	{
		"growpart",
		"partprobe",
		"pvresize",
		"pvcreate",
		"vgextend",
		"vgcfgbackup",
		"lvextend",
		"pvs",
		"vgs",
		"lvs",
		"lsblk",
		"findmnt",
		"wipefs",
		"blkid",
		"resize2fs",
		"xfs_growfs",
		"btrfs",
		"df",
	}
)
EXT_TYPES = frozenset({"ext2", "ext3", "ext4"})

# endregion


# region Errors


class HarnessError(AssertionError):
	"""A test broke a rule of the harness; unittest reports it as a failure."""


class UnexpectedCommand(HarnessError):
	"""A strict command table has no rule for a command."""


class UnscriptedPrompt(HarnessError):
	"""A dialog was asked that the test did not script an answer for."""


class InvalidAnswer(HarnessError):
	"""A scripted answer is one the real dialog would not accept."""


class DialogLimitError(HarnessError):
	"""A dialog broke a limit the host enforces (see `DialogLimits`); Transitus would refuse it with `invalid_request`."""


class SecretLeak(HarnessError):
	"""A secret sentinel showed up where only a handle may travel."""


class FixtureError(ValueError):
	"""A fixture file or a script file is missing or malformed."""


# endregion


# region Event log


@dataclass(frozen=True)
class Event:
	"""One step of a run: a command or a dialog (`kind` is `run`, `prompt` or `interrupt`). `mutates` is None when the harness
	cannot tell (a command through the fake SDK client whose table rule does not say)."""

	position: int
	kind: str
	text: str = ""
	mutates: bool | None = None
	refresh: bool = False
	dialog: str = ""
	accepted: bool = False
	# A text dialog whose field accepts only one exact phrase: the typed confirmation of a plan.
	typed_confirm: bool = False


class EventLog:
	"""Every command and every dialog of a run in order, shared by `FakeRemote` and `FakeUi` so a test can assert ordering."""

	def __init__(self) -> None:
		self.__events: list[Event] = []

	@property
	def events(self) -> tuple[Event, ...]:
		return tuple(self.__events)

	def runs(self) -> list[Event]:
		return [event for event in self.__events if event.kind == "run"]

	def prompts(self, dialog: str | None = None) -> list[Event]:
		return [event for event in self.__events if event.kind == "prompt" and dialog in (None, event.dialog)]

	def add_run(self, display: str, mutates: bool | None, refresh: bool) -> Event:
		return self.__add(Event(len(self.__events), "run", display, mutates, refresh))

	def add_prompt(self, dialog: str, text: str, accepted: bool, *, typed_confirm: bool = False) -> Event:
		return self.__add(Event(len(self.__events), "prompt", text, dialog=dialog, accepted=accepted, typed_confirm=typed_confirm))

	def add_interrupt(self) -> Event:
		return self.__add(Event(len(self.__events), "interrupt"))

	def assert_pure_before_confirm(self) -> None:
		"""Before the first accepted confirm (or typed confirmation) only read-only commands (and metadata refreshes) ran; without one,
		nothing else ran at all."""
		for event in self.__events:
			if event.kind == "prompt" and (event.dialog == "confirm" or event.typed_confirm) and event.accepted:
				return
			if event.kind == "run" and (event.mutates is None or (event.mutates and not event.refresh)):
				kind = "an unclassified" if event.mutates is None else "a mutating"
				raise HarnessError(f"{kind} command ran before a confirm was accepted: {event.text}")

	def assert_nothing_applied_after_decline(self) -> None:
		"""After a declined confirm (or a dismissed typed confirmation) no mutating command ran; the log must hold a decline."""
		declined = False
		for event in self.__events:
			if event.kind == "prompt" and event.dialog in ("confirm", "text") and not event.accepted:
				declined = True
			elif declined and event.kind == "run" and (event.mutates is None or event.mutates):
				raise HarnessError(f"a command that may change the host ran after a decline: {event.text}")
		if not declined:
			raise HarnessError("the log holds no declined confirm, so there is nothing to check")

	def __add(self, event: Event) -> Event:
		self.__events.append(event)
		return event


def assert_pure_before_confirm(log: EventLog) -> None:
	log.assert_pure_before_confirm()


def assert_nothing_applied_after_decline(log: EventLog) -> None:
	log.assert_nothing_applied_after_decline()


# endregion


# region Secrets


class SecretVault:
	"""The secrets behind the `SecretRef`s of a run. The helper only ever holds a reference; the vault knows the text, so a test
	can prove the text never shows up in a command, a log line or a dialog."""

	def __init__(self) -> None:
		self.__values: dict[SecretRef, str] = {}

	@property
	def sentinels(self) -> frozenset[str]:
		return frozenset(self.__values.values())

	def issue(self, sentinel: str = SENTINEL) -> SecretRef:
		reference = SecretRef()
		self.__values[reference] = sentinel
		return reference

	def knows(self, reference: SecretRef) -> bool:
		return reference in self.__values

	def assert_absent(self, text: str, where: str) -> None:
		for sentinel in self.sentinels:
			if sentinel in text:
				raise SecretLeak(f"a secret sentinel appears in {where}")


# endregion


# region Command table


@dataclass(frozen=True)
class Invocation:
	"""A command as the table sees it: the display text (no `command env ...`, no `sudo -n`), its words and the privilege it ran with."""

	display: str
	words: tuple[str, ...]
	mode: PrivilegeMode | None = None
	match: "re.Match[str] | None" = None


@dataclass(frozen=True)
class Answer:
	"""What a table rule or handler gives back. `mutates` says whether the command changes the host (None: not declared); a
	declared value must agree with the script's `Command.mutates`. `prompt` is the text the command waits at for a secret."""

	result: CommandResult
	mutates: bool | None = None
	prompt: str | None = None


Reply = CommandResult | Answer | Callable[[Invocation], CommandResult | Answer]
Handler = Callable[[Invocation], Answer | None]


@dataclass(frozen=True)
class Rule:
	pattern: "re.Pattern[str]"
	reply: Reply
	mutates: bool | None = None
	prompt: str | None = None

	def answer(self, invocation: Invocation) -> Answer | None:
		match = self.pattern.search(invocation.display)
		if match is None:
			return None
		reply = self.reply
		if callable(reply):
			reply = reply(dataclasses.replace(invocation, match=match))
		answer = reply if isinstance(reply, Answer) else Answer(reply)
		return dataclasses.replace(
			answer,
			mutates=self.mutates if answer.mutates is None else answer.mutates,
			prompt=self.prompt if answer.prompt is None else answer.prompt,
		)


class CommandTable:
	"""Ordered rules `(pattern, result | callable(invocation))` matched against `Command.display()`; the first rule or handler that
	answers wins. In strict mode (the default) a command nothing answers raises `UnexpectedCommand`; otherwise it succeeds silently."""

	def __init__(self, *, strict: bool = True) -> None:
		self.__entries: list[Rule | Handler] = []
		self.__strict = strict

	@property
	def strict(self) -> bool:
		return self.__strict

	@staticmethod
	def exact(display: str) -> "re.Pattern[str]":
		return re.compile(f"^{re.escape(display)}$")

	def add(self, pattern: "str | re.Pattern[str]", reply: Reply, *, mutates: bool | None = None, prompt: str | None = None) -> Self:
		"""A rule: `pattern` is searched in the display text (a string is a regex)."""
		self.__entries.append(Rule(re.compile(pattern), reply, mutates, prompt))
		return self

	def add_exact(self, display: str, reply: Reply, *, mutates: bool | None = None, prompt: str | None = None) -> Self:
		self.__entries.append(Rule(self.exact(display), reply, mutates, prompt))
		return self

	def add_handler(self, handler: Handler) -> Self:
		"""A handler such as `SimulatedLvmHost` answers the commands it knows (None for the others)."""
		self.__entries.append(handler)
		return self

	def with_sudo_password(self) -> Self:
		"""`sudo` needs the password once: `sudo -n true` fails, `sudo -v -p ...` asks at the prompt the helper types the secret for."""
		return (
			self.add_exact("sudo -n true", CommandResult(1, "sudo: a password is required"), mutates=False)
			.add_exact(f"sudo -v -p {shlex.quote(SUDO_PROMPT_TEXT)}", CommandResult(0, ""), mutates=False, prompt=SUDO_PROMPT_TEXT)
			.add_exact("sudo -k", CommandResult(0, ""), mutates=False)
		)

	def with_sudo_cached(self) -> Self:
		"""`sudo` already works without a password."""
		return self.add_exact("sudo -n true", CommandResult(0, ""), mutates=False)

	def answer(self, invocation: Invocation) -> Answer:
		for entry in self.__entries:
			answer = entry.answer(invocation) if isinstance(entry, Rule) else entry(invocation)
			if answer is not None:
				return answer
		if self.__strict:
			raise UnexpectedCommand(f"no rule for the command: {invocation.display}")
		return Answer(CommandResult(0, ""))


@dataclass(frozen=True)
class Call:
	"""One command a fake ran, with the `EventLog` position it got."""

	position: int
	display: str
	line: str
	mode: PrivilegeMode | None
	mutates: bool | None
	refresh: bool
	secret_fed: bool
	result: CommandResult


class LineParser:
	"""Turns the line `Command.render` types into a tab back into the display text the table matches (the inverse of `render`)."""

	@staticmethod
	def split(line: str) -> tuple[str, PrivilegeMode | None]:
		words = shlex.split(line)
		if words[:1] == ["command"]:
			words = words[1:]
		mode = None
		if words[:2] == ["sudo", "-n"]:
			words, mode = words[2:], PrivilegeMode.SUDO_CACHED
		if tuple(words[: len(ENV_PREFIX)]) != ENV_PREFIX:
			raise HarnessError(f"the typed line does not start with the standard environment prefix: {line[:80]}")
		words = words[len(ENV_PREFIX) :]
		if mode is None and words[:1] == [SBIN_PATH_WORD]:
			words = words[1:]
		return shlex.join(Command.unwrap(words)), mode


# endregion


# region Host facts


@dataclass(frozen=True)
class ProbeOutput:
	"""What the host probe prints for a distribution (os-release text authored from the distributions' documentation)."""

	distro: str = "rhel9"
	uid: int = 1000
	user: str = "alice"
	shell: str = "bash"

	RELEASES: ClassVar[dict[str, tuple[str, tuple[str, ...], str, str]]] = {
		"rhel9": (
			'NAME="Rocky Linux"\nVERSION="9.4 (Blue Onyx)"\nID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.4"\nPRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"',
			("sudo", "dnf", "systemctl"),
			"4.14.0",
			"5.14.0-427.el9.x86_64",
		),
		"fedora41": (
			'NAME="Fedora Linux"\nVERSION="41 (Server Edition)"\nID=fedora\nVERSION_ID=41\nPRETTY_NAME="Fedora Linux 41 (Server Edition)"',
			("sudo", "dnf5", "dnf", "systemctl"),
			"dnf5 version 5.2.8.1",
			"6.11.4-301.fc41.x86_64",
		),
		"debian12": (
			'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian',
			("sudo", "apt-get", "systemctl"),
			"",
			"6.1.0-18-amd64",
		),
		"ubuntu2404": (
			'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian',
			("sudo", "apt-get", "systemctl"),
			"",
			"6.8.0-45-generic",
		),
		"sles15": (
			'NAME="SLES"\nVERSION_ID="15.6"\nPRETTY_NAME="SUSE Linux Enterprise Server 15 SP6"\nID="sles"\nID_LIKE="suse"',
			("sudo", "zypper", "systemctl"),
			"",
			"6.4.0-150600.23.25-default",
		),
	}

	def text(self) -> str:
		if self.distro not in self.RELEASES:
			raise HarnessError(f"unknown distro `{self.distro}`; use one of {', '.join(DISTROS)}")
		release, tools, dnf, kernel = self.RELEASES[self.distro]
		parts = [
			"@@os-release",
			release,
			"",
			"@@uid",
			str(self.uid),
			"@@user",
			self.user,
			"@@tools",
			*tools,
			"@@dnf",
			dnf,
			"@@kernel",
			kernel,
			"@@arch",
			"x86_64",
			"@@shell",
			self.shell,
			"@@end",
		]
		return "\n".join(parts) + "\n"


# endregion


# region Remote


class FakeTerminal:
	"""What `FakeRemote` and `FakeTransitusClient` share: answer a command from the table, record it, and keep a secret out of it."""

	def __init__(self, table: CommandTable, log: EventLog, vault: SecretVault, probe: ProbeOutput) -> None:
		self.table = table
		self.log = log
		self.vault = vault
		self.probe = probe
		self.calls: list[Call] = []
		self.interrupts = 0

	def execute(self, display: str, line: str, *, mode: PrivilegeMode | None, mutates: bool | None, refresh: bool, secret_given: bool, secret_prompt: str | None) -> CommandResult:
		self.vault.assert_absent(line, "a command line typed into the tab")
		invocation = Invocation(display, tuple(shlex.split(display)), mode)
		# A batch that runs as a user: each of its parts is answered as a command of that user.
		user = invocation.words[:4] if invocation.words[:2] == ("runuser", "-u") else ()
		parts = BatchRead.split(invocation.words[len(user) :])
		if display == HostProbe.command().display():
			answer = Answer(CommandResult(0, self.probe.text()), mutates=False)
		elif parts is not None:
			answer = self.__batch([(name, (*user, *words)) for name, words in parts], mode)
		else:
			answer = self.table.answer(invocation)
		if mutates is not None and answer.mutates is not None and mutates != answer.mutates:
			raise HarnessError(f"the table says mutates={answer.mutates} for `{display}`, the command says mutates={mutates}")
		known = mutates if mutates is not None else answer.mutates
		event = self.log.add_run(display, known, refresh)
		result, fed = answer.result, False
		if answer.prompt is not None:
			if secret_given and secret_prompt and re.search(secret_prompt, answer.prompt):
				fed = True
			else:
				# Nothing types the secret, so the command waits at its prompt until the timeout.
				result = CommandResult(None, "", timed_out=True)
		self.calls.append(Call(event.position, display, line, mode, known, refresh, fed, result))
		return result

	def interrupt(self) -> bool:
		self.interrupts += 1
		self.log.add_interrupt()
		return True

	def __batch(self, parts: list[tuple[str, tuple[str, ...]]], mode: PrivilegeMode | None) -> Answer:
		"""A `BatchRead` command answered part by part from the table, in the sectioned form the real batch script prints, so the
		fixtures of single commands also answer a batch of them. A part that would wait for its timeout makes the whole batch wait."""
		lines: list[str] = []
		for name, words in parts:
			display = shlex.join(words)
			answer = self.table.answer(Invocation(display, words, mode))
			if answer.mutates:
				raise HarnessError(f"the table says `{display}` mutates, but it ran in a batched read")
			if answer.result.timed_out or answer.prompt is not None:
				return Answer(CommandResult(None, "", timed_out=True), mutates=False)
			code = answer.result.exit_code if answer.result.exit_code is not None else 1
			lines += [f"@@{name}", answer.result.output, f"@@={code}"]
		return Answer(CommandResult(0, "\n".join([*lines, "@@end"]) + "\n"), mutates=False)


class FakeRemote:
	"""The bound tab: answers commands from a `CommandTable`, runs the host probe from `ProbeOutput`, reports a fixed `tab` and
	records every call. `tab` may be reassigned between steps to model a tab that changed under the run."""

	def __init__(
		self, table: CommandTable | None = None, *, tab: TabFacts = SSH_TAB, probe: ProbeOutput | None = None, log: EventLog | None = None, vault: SecretVault | None = None
	) -> None:
		self.__terminal = FakeTerminal(table or CommandTable(), log or EventLog(), vault or SecretVault(), probe or ProbeOutput())
		self.tab = tab
		self.refused: list[str] = []

	@property
	def table(self) -> CommandTable:
		return self.__terminal.table

	@property
	def log(self) -> EventLog:
		return self.__terminal.log

	@property
	def vault(self) -> SecretVault:
		return self.__terminal.vault

	@property
	def calls(self) -> list[Call]:
		return self.__terminal.calls

	@property
	def interrupts(self) -> int:
		return self.__terminal.interrupts

	@property
	def secret_feeds(self) -> int:
		return sum(1 for call in self.calls if call.secret_fed)

	def lines(self) -> list[str]:
		return [call.line for call in self.calls]

	def run(self, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE, secret: SecretRef | None = None, secret_prompt: str | None = None) -> CommandResult:
		if secret is not None:
			if not self.vault.knows(secret):
				raise RefusedError("this secret was not typed in this run")
			if not secret_prompt:
				raise ValueError("a secret needs the prompt it answers")
		return self.__terminal.execute(
			command.display(), command.render(mode), mode=mode, mutates=command.mutates, refresh=command.refresh, secret_given=secret is not None, secret_prompt=secret_prompt
		)

	def run_on(self, tab: int, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE) -> CommandResult:
		"""Runs `command` on tab `tab`: any tab but the bound one is refused, as the app refuses it (`tab_out_of_scope`)."""
		if tab != self.tab.tab:
			self.refused.append(command.display())
			raise RefusedError(f"`{command.head}`: this run is bound to tab {self.tab.tab}, not tab {tab} (tab_out_of_scope)")
		return self.run(command, mode=mode)

	def interrupt(self) -> bool:
		return self.__terminal.interrupt()

	def tab_facts(self) -> TabFacts:
		return self.tab


# endregion


# region Dialogs


@dataclass(frozen=True)
class Prompt:
	"""One dialog a script asked."""

	dialog: str
	text: str
	title: str | None = None
	danger: bool = False
	pattern: str | None = None
	default: str | None = None
	options: tuple[Choice, ...] = ()


@dataclass
class _Scripted:
	dialog: str
	value: Any
	matching: str | None


class FakeUi:
	"""Dialogs with scripted answers per kind (`confirm`, `select`, `checklist`, `text`, `secret`), first in first out; an answer
	with `matching` only serves a prompt whose text it matches. A dialog nobody scripted raises `UnscriptedPrompt`. `None`
	(`False` for a confirm) is a dismissed dialog. A `text` answer must satisfy the prompt's `pattern`, like the real field."""

	limits: ClassVar[DialogLimits] = DIALOG_LIMITS

	def __init__(self, *, log: EventLog | None = None, vault: SecretVault | None = None) -> None:
		self.log = log or EventLog()
		self.vault = vault or SecretVault()
		self.prompts: list[Prompt] = []
		self.__scripted: list[_Scripted] = []

	@property
	def unused(self) -> list[tuple[str, Any]]:
		"""The scripted answers no dialog consumed."""
		return [(scripted.dialog, scripted.value) for scripted in self.__scripted]

	def answer(self, dialog: str, *values: Any, matching: str | None = None) -> Self:
		"""Scripts the next answers of one kind; a secret answer is True (the default sentinel), a sentinel text or None."""
		self.__scripted += [_Scripted(dialog, value, matching) for value in values]
		return self

	def assert_all_used(self) -> None:
		if self.__scripted:
			raise HarnessError(f"scripted answers were never asked for: {self.unused}")

	def texts(self, dialog: str | None = None) -> list[str]:
		return [prompt.text for prompt in self.prompts if dialog in (None, prompt.dialog)]

	def confirm(self, text: str, *, title: str | None = None, danger: bool = False) -> bool:
		answer = self.__next(Prompt("confirm", text, title, danger))
		if not isinstance(answer, bool):
			raise InvalidAnswer(f"a confirm is answered with True or False, not {answer!r}")
		self.log.add_prompt("confirm", text, answer)
		return answer

	def select(self, text: str, options: "Sequence[Choice]", *, title: str | None = None, default: str | None = None) -> str | None:
		answer: str | None = self.__next(Prompt("select", text, title, default=default, options=tuple(options)))
		if answer is not None and answer not in {option.value for option in options if not option.disabled}:
			raise InvalidAnswer(f"`{answer}` is not an enabled option of the select dialog")
		self.log.add_prompt("select", text, answer is not None)
		return answer

	def checklist(self, text: str, options: "Sequence[Choice]", *, title: str | None = None, minimum: int | None = None, maximum: int | None = None) -> list[str] | None:
		answer: list[str] | None = self.__next(Prompt("checklist", text, title, options=tuple(options)))
		if answer is not None:
			known = {option.value for option in options if not option.disabled}
			if not set(answer) <= known or (minimum is not None and len(answer) < minimum) or (maximum is not None and len(answer) > maximum):
				raise InvalidAnswer(f"{answer!r} is not a valid answer of the checklist dialog")
		self.log.add_prompt("checklist", text, answer is not None)
		return answer

	def text(self, text: str, *, title: str | None = None, pattern: str | None = None, default: str | None = None) -> str | None:
		answer: str | None = self.__next(Prompt("text", text, title, pattern=pattern, default=default))
		if answer is not None and pattern is not None and re.search(pattern, answer) is None:
			raise InvalidAnswer(f"the dialog would refuse {answer!r} for the pattern {pattern!r}")
		typed_confirm = answer is not None and pattern == ConfirmPhrase.pattern(answer)
		self.log.add_prompt("text", text, answer is not None, typed_confirm=typed_confirm)
		return answer

	def secret(self, text: str, *, title: str | None = None) -> SecretRef | None:
		given = self.__next(Prompt("secret", text, title))
		reference = None if given is None or given is False else self.vault.issue(SENTINEL if given is True else str(given))
		self.log.add_prompt("secret", text, reference is not None)
		return reference

	def __check(self, prompt: Prompt) -> None:
		"""Refuses what the host would: text over a limit and a number of options outside 1 to 200."""
		limits = self.limits
		if prompt.title is not None and len(prompt.title) > limits.title:
			raise DialogLimitError(f"the title is longer than {limits.title} characters")
		if len(prompt.text) > limits.message:
			raise DialogLimitError(f"the message is longer than {limits.message} characters")
		if prompt.dialog not in ("select", "checklist"):
			return
		if not limits.min_options <= len(prompt.options) <= limits.max_options:
			raise DialogLimitError(f"expected {limits.min_options} to {limits.max_options} options, got {len(prompt.options)}")
		for option in prompt.options:
			for what, text in (("an option value", option.value), ("an option label", option.label), ("an option description", option.description)):
				if text is not None and len(text) > limits.option_text:
					raise DialogLimitError(f"{what} is longer than {limits.option_text} characters ({option.value[:40]!r})")

	def __next(self, prompt: Prompt) -> Any:
		self.__check(prompt)
		self.prompts.append(prompt)
		self.vault.assert_absent(prompt.text, "a dialog text")
		for index, scripted in enumerate(self.__scripted):
			if scripted.dialog == prompt.dialog and (scripted.matching is None or re.search(scripted.matching, prompt.text)):
				return self.__scripted.pop(index).value
		raise UnscriptedPrompt(f"no scripted answer for the {prompt.dialog} dialog: {prompt.text}")


# endregion


# region SDK client


class FakeTransitusClient:
	"""Stands in for the generated `TransitusClient` (`ui`, `tabs`, `sessions` and `run` namespaces, the method names and result
	dicts of the real API) over a `CommandTable` and a `FakeUi`. It enforces the run's tab binding: a call that names another tab
	raises the `tab_out_of_scope` error. Wrap it in `SdkBinding(client, tab)` to drive the real binding and runner."""

	def __init__(
		self,
		table: CommandTable | None = None,
		ui: FakeUi | None = None,
		*,
		tab: TabFacts = SSH_TAB,
		other_tabs: Sequence[int] = (6,),
		probe: ProbeOutput | None = None,
		log: EventLog | None = None,
		vault: SecretVault | None = None,
	) -> None:
		self.log = log or (ui.log if ui else EventLog())
		self.vault = vault or (ui.vault if ui else SecretVault())
		self.fake_ui = ui or FakeUi(log=self.log, vault=self.vault)
		self.terminal = FakeTerminal(table or CommandTable(), self.log, self.vault, probe or ProbeOutput())
		self.tab = tab
		self.other_tabs = list(other_tabs)
		self.calls: list[tuple[str, dict[str, Any]]] = []
		self.closed = False
		self.__handles: dict[str, SecretRef] = {}
		self.ui = _FakeUiNamespace(self)
		self.tabs = _FakeTabsNamespace(self)
		self.sessions = _FakeSessionsNamespace(self)
		self.run = _FakeRunNamespace(self)

	def close(self) -> None:
		self.closed = True

	def record(self, method: str, params: dict[str, Any]) -> None:
		self.calls.append((method, params))

	def check_scope(self, tab: int) -> None:
		if tab != self.tab.tab:
			raise RpcError(CODE_TAB_OUT_OF_SCOPE, f"this run is bound to tab {self.tab.tab}, not tab {tab}", "tab_out_of_scope")

	def new_handle(self, reference: SecretRef) -> SecretHandle:
		handle = "sec_" + secrets.token_hex(16)
		self.__handles[handle] = reference
		return SecretHandle(handle)

	def reference_of(self, handle: str) -> SecretRef:
		reference = self.__handles.get(str.__str__(handle))
		if reference is None:
			raise RpcError(CODE_NOT_FOUND, "no such secret handle in this run", "not_found")
		return reference


class _FakeUiNamespace:
	def __init__(self, client: FakeTransitusClient) -> None:
		self.__client = client

	def confirm(self, *, message: str | None = None, title: str | None = None, danger: bool = False, **rest: Any) -> dict[str, Any]:
		self.__client.record("ui.confirm", {"message": message, "title": title, "danger": danger, **rest})
		return {"confirmed": self.__client.fake_ui.confirm(message or "", title=title, danger=danger)}

	def select(self, *, message: str | None = None, title: str | None = None, options: Sequence[dict[str, Any]] = (), default: str | None = None, **rest: Any) -> dict[str, Any]:
		self.__client.record("ui.select", {"message": message, "title": title, "options": list(options), "default": default, **rest})
		value = self.__client.fake_ui.select(message or "", [self.__choice(option) for option in options], title=title, default=default)
		return {"submitted": value is not None, "value": value}

	def checklist(
		self, *, message: str | None = None, title: str | None = None, options: Sequence[dict[str, Any]] = (), min: int | None = None, max: int | None = None, **rest: Any
	) -> dict[str, Any]:
		self.__client.record("ui.checklist", {"message": message, "title": title, "options": list(options), "min": min, "max": max, **rest})
		values = self.__client.fake_ui.checklist(message or "", [self.__choice(option) for option in options], title=title, minimum=min, maximum=max)
		return {"submitted": values is not None, "values": values}

	def input(self, *, message: str | None = None, title: str | None = None, pattern: str | None = None, default: str | None = None, **rest: Any) -> dict[str, Any]:
		self.__client.record("ui.input", {"message": message, "title": title, "pattern": pattern, "default": default, **rest})
		value = self.__client.fake_ui.text(message or "", title=title, pattern=pattern, default=default)
		return {"submitted": value is not None, "value": value}

	def secret(self, *, message: str | None = None, title: str | None = None, label: str | None = None, **rest: Any) -> dict[str, Any]:
		self.__client.record("ui.secret", {"message": message, "title": title, "label": label, **rest})
		reference = self.__client.fake_ui.secret(message or "", title=title)
		if reference is None:
			return {"submitted": False}
		return {"submitted": True, "handle": self.__client.new_handle(reference)}

	@staticmethod
	def __choice(option: dict[str, Any]) -> Choice:
		return Choice(option["value"], option.get("label"), option.get("description"), bool(option.get("checked", False)), bool(option.get("disabled", False)))


class _FakeTabsNamespace:
	def __init__(self, client: FakeTransitusClient) -> None:
		self.__client = client

	def run_command(
		self,
		*,
		tab: int,
		command: str,
		timeout_ms: int,
		mode: str = "auto",
		shell: dict[str, Any] | None = None,
		strip_ansi: bool = False,
		max_output_bytes: int = 0,
		secret_input: dict[str, Any] | None = None,
	) -> dict[str, Any]:
		self.__client.record(
			"tabs.run_command",
			{
				"tab": tab,
				"command": command,
				"mode": mode,
				"shell": shell,
				"timeout_ms": timeout_ms,
				"strip_ansi": strip_ansi,
				"max_output_bytes": max_output_bytes,
				"secret_input": secret_input,
			},
		)
		self.__client.check_scope(tab)
		if mode != "shell" or (shell or {}).get("completion") != "marker":
			raise HarnessError("built-in scripts run commands in shell mode with marker completion (the exec channel shares neither sudo nor the tab)")
		if timeout_ms <= 0:
			raise HarnessError("tabs.run_command needs a timeout")
		reference = self.__client.reference_of(secret_input["handle"]) if secret_input else None
		display, mode_used = LineParser.split(command)
		result = self.__client.terminal.execute(
			display,
			command,
			mode=mode_used,
			mutates=None,
			refresh=False,
			secret_given=reference is not None,
			secret_prompt=secret_input["prompt"] if secret_input else None,
		)
		if result.timed_out:
			raise RpcError(CODE_TIMEOUT, "the command did not finish in time", "timeout")
		return {"completed_by": "marker", "exit_status": result.exit_code, "mode": "shell", "stdout": result.output, "stderr": "", "truncated": result.truncated}

	def send_keys(self, *, tab: int, keys: Sequence[str]) -> dict[str, int]:
		self.__client.record("tabs.send_keys", {"tab": tab, "keys": list(keys)})
		self.__client.check_scope(tab)
		if list(keys) == ["ctrl-c"]:
			self.__client.terminal.interrupt()
		return {"skipped": 0}

	def list(self) -> list[dict[str, Any]]:
		self.__client.record("tabs.list", {})
		tabs = [{"id": other, "kind": "terminal", "state": {"state": "connected"}, "title": "other", "session": f"s-{other}"} for other in self.__client.other_tabs]
		facts = self.__client.tab
		if facts.exists:
			tab: dict[str, Any] = {"id": facts.tab, "kind": facts.kind, "state": {"state": facts.state}, "title": "bound"}
			if facts.session is not None:
				tab["session"] = facts.session
			tabs.append(tab)
		return tabs


class _FakeSessionsNamespace:
	def __init__(self, client: FakeTransitusClient) -> None:
		self.__client = client

	def get(self, *, id: str) -> dict[str, Any]:
		self.__client.record("sessions.get", {"id": id})
		facts = self.__client.tab
		if id != facts.session or facts.protocol is None:
			raise RpcError(CODE_NOT_FOUND, "no such session", "not_found")
		return {"id": id, "name": "bound", "tags": [], "protocol": {"protocol": facts.protocol, "host": "fake-host"}}


class _FakeRunNamespace:
	def __init__(self, client: FakeTransitusClient) -> None:
		self.__client = client

	def info(self) -> dict[str, Any]:
		self.__client.record("run.info", {})
		return {"tab": self.__client.tab.tab, "any_tab": False, "attended": True, "label": "fake"}

	def set_progress(self, *, fraction: float | None = None, message: str | None = None) -> None:
		given = {"fraction": fraction, "message": message}
		self.__client.record("run.set_progress", {name: value for name, value in given.items() if value is not None})

	def set_result(self, *, status: str | None = None, summary: str | None = None, rows: list[dict[str, str]] | None = None, sections: list[dict[str, Any]] | None = None) -> None:
		given = {"status": status, "summary": summary, "rows": rows, "sections": sections}
		self.__client.record("run.set_result", {name: value for name, value in given.items() if value is not None})


# endregion


# region Fixtures and script files


@dataclass(frozen=True)
class Fixture:
	"""The recorded answer of one command: `command` is the exact display text, or a regex when `is_regex`."""

	command: str
	is_regex: bool
	exit_code: int
	output: str
	source: str
	path: Path
	image: str = ""


class FixtureSet:
	"""The fixtures of one script for one distribution, read from `tests/fixtures/<distro>/<script-slug>/*.txt`. A file has the header
	lines `command: <display text or re:<regex>>`, `exit: <n>` and optionally `source: authored|captured` and `image: <reference>`, then
	one blank line, then the output verbatim. Fixtures are `authored` (written from documented output formats, not captured) until a
	real run replaces them; a `captured` one names the image (with its `@sha256:` digest) the output was recorded on."""

	HEADERS = frozenset({"command", "exit", "source", "image"})
	SOURCES = frozenset({"authored", "captured"})
	__cache: ClassVar[dict[tuple[str, str, Path], "FixtureSet"]] = {}

	def __init__(self, distro: str, slug: str, fixtures: Sequence[Fixture]) -> None:
		self.distro = distro
		self.slug = slug
		self.fixtures = tuple(fixtures)

	@classmethod
	def load(cls, distro: str, slug: str, root: Path | None = None) -> "FixtureSet":
		"""The set of one script and distribution, read once per process and shared (a set and its fixtures are immutable)."""
		if distro not in DISTROS:
			raise FixtureError(f"unknown distro `{distro}`; use one of {', '.join(DISTROS)}")
		base = root or FIXTURE_ROOT
		key = (distro, slug, base)
		if key in cls.__cache:
			return cls.__cache[key]
		folder = base / distro / slug
		files = sorted(folder.glob("*.txt")) if folder.is_dir() else []
		if not files:
			raise FixtureError(f"no fixtures in {folder}")
		loaded = cls(distro, slug, [cls.__parse(path) for path in files])
		cls.__cache[key] = loaded
		return loaded

	def install(self, table: CommandTable, *, mutates: bool | None = False) -> CommandTable:
		"""Adds one rule per fixture; fixtures hold output of read-only commands unless `mutates` says otherwise."""
		for fixture in self.fixtures:
			pattern = re.compile(fixture.command) if fixture.is_regex else CommandTable.exact(fixture.command)
			table.add(pattern, CommandResult(fixture.exit_code, fixture.output), mutates=mutates)
		return table

	@classmethod
	def __parse(cls, path: Path) -> Fixture:
		lines = path.read_bytes().decode("utf-8").split("\n")
		header: dict[str, str] = {}
		body_start = None
		for index, raw in enumerate(lines):
			line = raw.rstrip("\r")
			if line == "":
				body_start = index + 1
				break
			key, separator, value = line.partition(": ")
			if not separator or key not in cls.HEADERS or key in header:
				raise FixtureError(f"{path.name}: bad header line `{line[:60]}`; expected `command: ...`, `exit: <n>`, `source: authored|captured` or `image: ...`")
			header[key] = value
		if body_start is None:
			raise FixtureError(f"{path.name}: the header must end with a blank line")
		if "command" not in header or not header["command"] or "exit" not in header:
			raise FixtureError(f"{path.name}: the header needs `command:` and `exit:`")
		if not header["exit"].isdigit():
			raise FixtureError(f"{path.name}: `exit:` must be a number")
		source = header.get("source", "authored")
		if source not in cls.SOURCES:
			raise FixtureError(f"{path.name}: `source:` must be authored or captured")
		command = header["command"]
		is_regex = command.startswith("re:")
		return Fixture(command[3:] if is_regex else command, is_regex, int(header["exit"]), "\n".join(lines[body_start:]), source, path, header.get("image", ""))


class ScriptLoader:
	"""Imports `builtin-scripts/linux/<NN>-<slug>.py` by path, without running `main()`; the file names start with digits and hold
	hyphens, so a plain `import` cannot name them."""

	@classmethod
	def path_of(cls, slug: str, root: Path | None = None) -> Path:
		if re.fullmatch(r"[a-z0-9][a-z0-9-]*", slug) is None:
			raise FixtureError(f"`{slug}` is not a script slug")
		matches = sorted((root or SCRIPT_ROOT).glob(f"[0-9][0-9]-{slug}.py"))
		if len(matches) != 1:
			raise FixtureError(f"expected one script `NN-{slug}.py`, found {len(matches)}")
		return matches[0]

	@classmethod
	def load(cls, slug: str, root: Path | None = None) -> ModuleType:
		path = cls.path_of(slug, root)
		name = "builtin_script_" + slug.replace("-", "_")
		spec = importlib.util.spec_from_file_location(name, path)
		if spec is None or spec.loader is None:
			raise FixtureError(f"cannot load {path.name}")
		module = importlib.util.module_from_spec(spec)
		sys.modules[name] = module
		try:
			spec.loader.exec_module(module)
		except BaseException:
			del sys.modules[name]
			raise
		return module


# endregion


# region Harness


class FakeReporter:
	"""A `Reporter` that records what the run reported, in order, and refuses what Transitus would refuse: a fraction outside 0..1, or a
	text, list or total over the limits of `run.set_progress` and `run.set_result`."""

	def __init__(self, limits: ResultLimits = RESULT_LIMITS) -> None:
		self.limits = limits
		# Each call as ("progress", (fraction, message)) or ("result", RunResult).
		self.calls: list[tuple[str, Any]] = []

	@property
	def progress_calls(self) -> list[tuple[float | None, str | None]]:
		return [detail for kind, detail in self.calls if kind == "progress"]

	@property
	def results(self) -> list[RunResult]:
		return [detail for kind, detail in self.calls if kind == "result"]

	def progress(self, fraction: float | None, message: str | None) -> None:
		if fraction is not None and not 0.0 <= fraction <= 1.0:
			raise HarnessError(f"a progress fraction must be from 0 to 1, got {fraction}")
		if message is not None and (len(message) > self.limits.progress_message or "\n" in message):
			raise HarnessError(f"a progress message must be one line of at most {self.limits.progress_message} characters")
		self.calls.append(("progress", (fraction, message)))

	def result(self, result: RunResult) -> str | None:
		self.__check(result.to_params(self.limits), self.limits)
		self.calls.append(("result", result))
		return None

	def texts(self) -> list[str]:
		"""Every text reported so far."""
		found = [message for _, message in self.progress_calls if message is not None]
		for result in self.results:
			found += result.texts()
		return found

	@staticmethod
	def __check(params: dict[str, Any], limits: ResultLimits) -> None:
		"""The rules of `run.set_result`, applied to what `RunResult.to_params` produced."""
		total = len(params.get("summary", ""))
		sections = params.get("sections", [])
		if total > limits.summary or len(params.get("rows", [])) > limits.rows or len(sections) > limits.sections:
			raise HarnessError("the summary or a list of the result is over its limit")
		for rows in [params.get("rows", []), *(section.get("rows", []) for section in sections)]:
			if len(rows) > limits.rows:
				raise HarnessError("a list of rows is over its count")
			for row in rows:
				if len(row["label"]) > limits.row_label or len(row["value"]) > limits.row_value:
					raise HarnessError("a row is over its limit")
				total += len(row["label"]) + len(row["value"])
		for section in sections:
			text = section.get("text", "")
			if len(section["title"]) > limits.section_title or len(text) > limits.section_text:
				raise HarnessError("a section is over its limit")
			total += len(section["title"]) + len(text)
		if total > limits.total:
			raise HarnessError("the result is over its total")


class ResultReview:
	"""Finds what a result says twice, which a good result never does (see `RunReport`)."""

	@staticmethod
	def repeats(result: RunResult) -> list[str]:
		"""One line per repeat: a row label or section title used twice, a row label that is a section title, two sections with the
		same text, or a line of the Notes section that another section or a row value already holds."""
		found: list[str] = []
		labels = [row.label for row in result.rows]
		titles = [section.title for section in result.sections]
		found += [f"row label used twice: {label}" for label in sorted({label for label in labels if labels.count(label) > 1})]
		found += [f"section title used twice: {title}" for title in sorted({title for title in titles if titles.count(title) > 1})]
		found += [f"row label is a section title: {label}" for label in labels if label in titles]
		texts = [section.text for section in result.sections if section.text]
		found += [f"two sections hold the same text: {text[:60]!r}" for text in sorted({text for text in texts if texts.count(text) > 1})]
		notes = next((section.text or "" for section in result.sections if section.title == "Notes"), "")
		elsewhere = [section.text or "" for section in result.sections if section.title != "Notes"] + [row.value for row in result.rows]
		found += [f"a note repeats the result: {line[:60]!r}" for line in notes.splitlines() if line and any(line in text for text in elsewhere)]
		return found


class FakeBinding:
	"""A `Binding` over a `FakeRemote`, a `FakeUi` and a `FakeReporter`; the redactor is empty on purpose, so a leaked secret is not hidden by it."""

	def __init__(self, remote: FakeRemote, ui: FakeUi, reporter: FakeReporter | None = None) -> None:
		self.remote = remote
		self.ui = ui
		self.redactor = Redactor()
		self.reporter = reporter or FakeReporter()
		self.closed = False

	def close(self) -> None:
		self.closed = True


class Harness:
	"""Everything a task test needs, wired together: log, vault, table, remote, dialogs and the runner's output lines."""

	def __init__(self, *, distro: str = "rhel9", uid: int = 1000, tab: TabFacts = SSH_TAB, strict: bool = True) -> None:
		self.log = EventLog()
		self.vault = SecretVault()
		self.table = CommandTable(strict=strict)
		self.ui = FakeUi(log=self.log, vault=self.vault)
		self.remote = FakeRemote(self.table, tab=tab, probe=ProbeOutput(distro, uid), log=self.log, vault=self.vault)
		self.reporter = FakeReporter()
		self.binding = FakeBinding(self.remote, self.ui, self.reporter)
		self.output: list[str] = []

	def run(self, task: SysadminTask, argv: Sequence[str] = ()) -> ExitCode:
		return SysadminRunner(self.binding, argv=argv, out=self.output.append).run(task)

	@property
	def progress(self) -> list[tuple[float | None, str | None]]:
		"""What the run reported as progress, in order, as `(fraction, message)`."""
		return self.reporter.progress_calls

	@property
	def result(self) -> RunResult | None:
		"""The last result the run reported, if any."""
		return self.reporter.results[-1] if self.reporter.results else None

	def assert_no_secret_leaks(self) -> None:
		"""No secret text in a command line, a dialog text, a line of the run log, a progress message or a text of the result."""
		for call in self.remote.calls:
			self.vault.assert_absent(call.line, "a command line")
		for text in self.ui.texts():
			self.vault.assert_absent(text, "a dialog text")
		self.vault.assert_absent("\n".join(self.output), "the run log")
		for text in self.reporter.texts():
			self.vault.assert_absent(text, "a progress message or the result")


# endregion


# region LVM simulator


@dataclass
class _Block:
	"""Something that can hold a filesystem; `size` is the size of the device itself."""

	size: int = 0
	fstype: str = ""
	mountpoint: str = ""
	fs_size: int = 0
	used: int = GIB


@dataclass
class _Partition(_Block):
	disk: str = ""
	number: int = 0
	start: int = 0

	@property
	def kname(self) -> str:
		return f"{self.disk}p{self.number}" if self.disk[-1].isdigit() else f"{self.disk}{self.number}"


@dataclass
class _Disk(_Block):
	name: str = ""
	model: str = ""
	pending: int | None = None
	partitions: list[_Partition] = field(default_factory=list)


@dataclass
class _Lv(_Block):
	vg: str = ""
	name: str = ""


@dataclass
class _Pv:
	device: str
	size: int
	vg: str = ""


class SimulatedLvmHost:
	"""An in-memory host with disks, partitions, physical volumes, volume groups, logical volumes and filesystems, answering the
	canonical command lines of the disk-grow scripts exactly (words, not shell). A disk grown with `visible=False` stays pending until
	the sysfs rescan write; operations in the wrong order leave sizes unchanged, like the real tools. Outputs are authored from the
	tools' documented formats, not captured. Plug it into a table with `table.add_handler(host)`."""

	RESCAN_SCRIPT = 'echo 1 > "/sys/class/block/$1/device/rescan"'
	LVM_COLUMNS: ClassVar[dict[str, str]] = {"pvs": "pv_name,vg_name,pv_size,pv_free", "vgs": "vg_name,vg_size,vg_free,vg_missing_pv_count", "lvs": "lv_path,vg_name,lv_size"}
	LSBLK = ("lsblk", "-J", "-b", "-o", "NAME,KNAME,TYPE,SIZE,FSTYPE,MOUNTPOINT,PKNAME")
	LSBLK_MODELS = ("lsblk", "-dn", "-o", "NAME,MODEL")
	LVM_REPORT = ("--noheadings", "--separator", "|", "--units", "b", "--nosuffix", "-o")

	def __init__(self, *, quoted_sizes: bool = False) -> None:
		self.quoted_sizes = quoted_sizes
		self.tools = set(LVM_TOOLS)
		self.__disks: dict[str, _Disk] = {}
		self.__pvs: dict[str, _Pv] = {}
		self.__vgs: dict[str, list[str]] = {}
		self.__missing: dict[str, int] = {}
		self.__lvs: list[_Lv] = []

	@classmethod
	def single_disk(cls, disk_size: int = 20 * GIB, *, vg: str = "rhel", lv: str = "root", fstype: str = "xfs") -> "SimulatedLvmHost":
		"""A disk `sda` with a 1 GiB /boot (xfs) and an LVM partition holding the whole VG, with one LV mounted at /."""
		host = cls().add_disk("sda", disk_size)
		host.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
		pv = host.add_partition("sda")
		host.add_pv(pv)
		host.add_vg(vg, pv)
		host.add_lv(vg, lv, fstype=fstype, mountpoint="/")
		return host

	# region Building

	def add_disk(self, name: str, size: int, *, model: str = "", fstype: str = "", mountpoint: str = "") -> Self:
		"""Adds a disk; `fstype` puts a filesystem (or another signature) on the whole disk and `mountpoint` mounts it."""
		self.__disks[name] = _Disk(name=name, size=size, model=model, fstype=fstype, mountpoint=mountpoint, fs_size=size if fstype else 0)
		return self

	def add_partition(self, disk: str, size: int | None = None, *, fstype: str = "", mountpoint: str = "") -> str:
		"""Appends a partition (the rest of the disk when `size` is None) and returns its kernel name."""
		parent = self.__disks[disk]
		start = FIRST_START if not parent.partitions else parent.partitions[-1].start + parent.partitions[-1].size
		length = parent.size - GPT_TAIL - start if size is None else size
		partition = _Partition(fstype=fstype, mountpoint=mountpoint, fs_size=length if fstype else 0, disk=disk, number=len(parent.partitions) + 1, start=start, size=length)
		parent.partitions.append(partition)
		return partition.kname

	def add_pv(self, device: str) -> Self:
		self.__pvs[device] = _Pv(device, self.__pv_capacity(device))
		return self

	def add_vg(self, name: str, *devices: str) -> Self:
		self.__vgs[name] = list(devices)
		for device in devices:
			self.__pvs[device].vg = name
		return self

	def add_lv(self, vg: str, name: str, size: int | None = None, *, fstype: str = "xfs", mountpoint: str = "", used: int = GIB) -> Self:
		"""Adds a logical volume (all free space of the VG when `size` is None)."""
		length = self.vg_free(vg) if size is None else size
		self.__lvs.append(_Lv(fstype=fstype, mountpoint=mountpoint, fs_size=length if fstype else 0, used=used, vg=vg, name=name, size=length))
		return self

	def grow_disk(self, name: str, by: int, *, visible: bool = True) -> Self:
		"""The hypervisor grows the disk; the kernel sees it now (`visible`) or after the sysfs rescan."""
		disk = self.__disks[name]
		if visible:
			disk.size = (disk.pending or disk.size) + by
			disk.pending = None
		else:
			disk.pending = (disk.pending or disk.size) + by
		return self

	# endregion

	# region Reading

	def disk_size(self, name: str) -> int:
		return self.__disks[name].size

	def partition_size(self, kname: str) -> int:
		return self.__partition(kname).size

	def pv_size(self, device: str) -> int:
		return self.__pvs[device].size

	def vg_size(self, vg: str) -> int:
		return sum(self.__pvs[device].size for device in self.__vgs[vg])

	def vg_free(self, vg: str) -> int:
		return self.vg_size(vg) - sum(lv.size for lv in self.__lvs if lv.vg == vg)

	def lv_size(self, vg: str, name: str) -> int:
		return self.__lv(vg, name).size

	def fs_size(self, vg: str, name: str) -> int:
		return self.__lv(vg, name).fs_size

	def df_size(self, target: str) -> int:
		return self.__mounted(target)[1].fs_size - FS_OVERHEAD

	def set_missing_pvs(self, vg: str, count: int) -> Self:
		self.__missing[vg] = count
		return self

	# endregion

	def __call__(self, invocation: Invocation) -> Answer | None:
		words = invocation.words
		if not words:
			return None
		if words[0] == "sh":
			return self.__sh(words)
		handler = {
			"findmnt": self.__findmnt,
			"lsblk": self.__lsblk,
			"cat": self.__cat,
			"pvs": self.__report,
			"vgs": self.__report,
			"lvs": self.__report,
			"growpart": self.__growpart,
			"partprobe": self.__partprobe,
			"pvresize": self.__pvresize,
			"lvextend": self.__lvextend,
			"resize2fs": self.__resize2fs,
			"xfs_growfs": self.__xfs_growfs,
			"btrfs": self.__btrfs,
			"df": self.__df,
			"vgcfgbackup": self.__vgcfgbackup,
			"pvcreate": self.__pvcreate,
			"vgextend": self.__vgextend,
			"wipefs": self.__wipefs,
			"blkid": self.__blkid,
			"command": self.__command_v,
		}.get(words[0])
		return handler(words) if handler else None

	# region Queries

	def __sh(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) == 5 and words[1] == "-c" and words[2] == self.RESCAN_SCRIPT and words[3] == "transitus-sh":
			disk = self.__disks.get(words[4])
			if disk is None:
				return self.__done(1, f"sh: 1: cannot create /sys/class/block/{words[4]}/device/rescan: Directory nonexistent\n", True)
			if disk.pending is not None:
				disk.size, disk.pending = disk.pending, None
			return self.__done(0, "", True)
		if len(words) == 5 and words[1:4] == ("-c", 'command -v "$1"', "transitus-sh"):
			return self.__command_v(("command", "-v", words[4]))
		if len(words) > 4 and words[1:4] == ("-c", TOOL_SCRIPT, "transitus-sh"):
			return self.__done(0, "".join(f"{tool}\n" for tool in words[4:] if tool in self.tools), False)
		return None

	def __command_v(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 3 or words[1] != "-v":
			return None
		return self.__done(0, f"/usr/sbin/{words[2]}\n", False) if words[2] in self.tools else self.__done(1, "", False)

	def __findmnt(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 4 or words[1:3] != ("-no", "SOURCE,FSTYPE,TARGET"):
			return None
		for target, source, block in self.__mounts():
			if target == words[3]:
				return self.__done(0, f"{source} {block.fstype} {target}\n", False)
		return self.__done(1, "", False)

	def __lsblk(self, words: tuple[str, ...]) -> Answer | None:
		if words == self.LSBLK_MODELS:
			return self.__done(0, "".join(f"{disk.name} {disk.model}".rstrip() + "\n" for disk in self.__disks.values()), False)
		if words != self.LSBLK:
			return None
		return self.__done(0, json.dumps({"blockdevices": [self.__disk_node(disk) for disk in self.__disks.values()]}, indent=2) + "\n", False)

	def __cat(self, words: tuple[str, ...]) -> Answer | None:
		match = re.fullmatch(r"/sys/class/block/([^/]+)/partition", words[1]) if len(words) == 2 else None
		if match is None:
			return None
		for disk in self.__disks.values():
			for partition in disk.partitions:
				if partition.kname == match.group(1):
					return self.__done(0, f"{partition.number}\n", False)
		return self.__done(1, f"cat: {words[1]}: No such file or directory\n", False)

	def __report(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) < 2 or words[1:-1] != self.LVM_REPORT or words[-1] != self.LVM_COLUMNS[words[0]]:
			return None
		if words[0] == "pvs":
			rows = [f"  /dev/{pv.device}|{pv.vg}|{pv.size}|{self.__pv_free(pv)}" for pv in self.__pvs.values()]
		elif words[0] == "vgs":
			rows = [f"  {vg}|{self.vg_size(vg)}|{self.vg_free(vg)}|{self.__missing.get(vg, 0)}" for vg in self.__vgs]
		else:
			rows = [f"  /dev/{lv.vg}/{lv.name}|{lv.vg}|{lv.size}" for lv in self.__lvs]
		return self.__done(0, "".join(row + "\n" for row in rows), False)

	def __df(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 4 or words[1:3] != ("-B1", "--output=size,avail"):
			return None
		try:
			_, block = self.__mounted(words[3])
		except KeyError:
			return self.__done(1, f"df: {words[3]}: No such file or directory\n", False)
		size = block.fs_size - FS_OVERHEAD
		return self.__done(0, f"{'1B-blocks':>15} {'Avail':>15}\n{size:>15} {size - block.used:>15}\n", False)

	def __wipefs(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 3 or words[1] != "-n":
			return None
		block = self.__block(words[2])
		if block is None:
			return self.__done(1, f"wipefs: error: {words[2]}: probing initialization failed: No such file or directory\n", False)
		name = words[2].rsplit("/", 1)[-1]
		rows = [f"{name} 0x200 gpt -", f"{name} 0x1fe PMBR -"] if isinstance(block, _Disk) and block.partitions else []
		kind = self.__signature(block)
		if kind:
			rows.append(f"{name} 0x0 {kind} - -")
		return self.__done(0, "".join(row + "\n" for row in ["DEVICE OFFSET TYPE UUID LABEL", *rows]) if rows else "", False)

	def __blkid(self, words: tuple[str, ...]) -> Answer | None:
		"""`blkid -p <device>`: the low-level probe prints the superblock or partition table found, or exits 2 with nothing."""
		if len(words) != 3 or words[1] != "-p":
			return None
		block = self.__block(words[2])
		if block is None:
			return self.__done(2, f"blkid: error: {words[2]}: No such file or directory\n", False)
		if isinstance(block, _Disk) and block.partitions:
			return self.__done(0, f'{words[2]}: PTUUID="0b5c4a7e-1d2f-4c3b-9a8e-7f6d5c4b3a21" PTTYPE="gpt"\n', False)
		kind = self.__signature(block)
		if not kind:
			return self.__done(2, "", False)
		usage = "raid" if kind == "LVM2_member" else "filesystem"
		return self.__done(0, f'{words[2]}: UUID="2f1e0d9c-8b7a-4655-9443-322110ffeedd" TYPE="{kind}" USAGE="{usage}"\n', False)

	# endregion

	# region Changes

	def __growpart(self, words: tuple[str, ...]) -> Answer | None:
		args = words[1:]
		dry = args[:1] == ("--dry-run",)
		args = args[1:] if dry else args
		if len(args) != 2 or not args[1].isdigit():
			return None
		disk = self.__disks.get(args[0].rsplit("/", 1)[-1])
		partition = next((part for part in disk.partitions if part.number == int(args[1])), None) if disk else None
		if disk is None or partition is None:
			return self.__done(2, f"FAILED: {args[0]}: partition {args[1]} not found\n", not dry)
		is_last = partition is disk.partitions[-1]
		new_size = disk.size - GPT_TAIL - partition.start
		if not is_last or new_size <= partition.size:
			return self.__done(1, f"NOCHANGE: partition {partition.number} is size {partition.size // SECTOR}. it cannot be grown\n", not dry)
		start, old_sectors, new_sectors = partition.start // SECTOR, partition.size // SECTOR, new_size // SECTOR
		text = f"partition={partition.number} start={start} old: size={old_sectors} end={start + old_sectors} new: size={new_sectors},end={start + new_sectors}\n"
		if dry:
			return self.__done(0, "CHANGE: " + text, False)
		partition.size = new_size
		return self.__done(0, "CHANGED: " + text, True)

	def __partprobe(self, words: tuple[str, ...]) -> Answer | None:
		return self.__done(0, "", True)

	def __pvresize(self, words: tuple[str, ...]) -> Answer | None:
		args = [word for word in words[1:] if word != "--test"]
		test = len(args) != len(words) - 1
		if len(args) != 1:
			return None
		pv = self.__pvs.get(args[0].removeprefix("/dev/"))
		if pv is None:
			return self.__done(5, f'  Failed to find physical volume "{args[0]}".\n', not test)
		note = "  TEST MODE: Metadata will not be updated and volume group will not be modified.\n" if test else ""
		capacity = self.__pv_capacity(pv.device)
		if capacity == pv.size:
			return self.__done(0, f"{note}  0 physical volume(s) resized or updated / 1 physical volume(s) not resized\n", not test)
		if not test:
			pv.size = capacity
		return self.__done(0, f'{note}  Physical volume "{args[0]}" changed\n  1 physical volume(s) resized or updated / 0 physical volume(s) not resized\n', not test)

	def __lvextend(self, words: tuple[str, ...]) -> Answer | None:
		test = resize = False
		by_free: str | None = None
		by_size: str | None = None
		path: str | None = None
		args = iter(words[1:])
		for word in args:
			if word in ("-t", "--test"):
				test = True
			elif word in ("-r", "--resizefs"):
				resize = True
			elif word == "-l":
				by_free = next(args, "")
			elif word == "-L":
				by_size = next(args, "")
			elif word.startswith("-") or path is not None:
				return self.__done(3, f"  Invalid argument {word}\n", not test)
			else:
				path = word
		if path is None or (by_free is None) == (by_size is None):
			return self.__done(3, "  Please specify either size or extents but not both.\n", not test)
		lv = self.__find_lv(path)
		if lv is None:
			return self.__done(5, f'  Failed to find logical volume "{path}"\n', not test)
		free = self.vg_free(lv.vg)
		if by_free is not None:
			if by_free != "+100%FREE":
				return self.__done(3, f"  Invalid argument for -l: {by_free}\n", not test)
			add = free // EXTENT * EXTENT
		else:
			assert by_size is not None
			parsed = self.__size_arg(by_size)
			if parsed is None:
				return self.__done(3, f"  Invalid argument for -L: {by_size}\n", not test)
			add = parsed
			if add > free:
				return self.__done(5, f"  Insufficient free space: {add // EXTENT} extents needed, but only {free // EXTENT} available\n", not test)
		note = "  TEST MODE: Metadata will not be updated and volume group will not be modified.\n" if test else ""
		if add == 0:
			return self.__done(0, f"{note}  Size of logical volume {lv.vg}/{lv.name} unchanged from {lv.size // GIB:.2f} GiB ({lv.size // EXTENT} extents).\n", not test)
		if test:
			return self.__done(0, f"{note}  Size of logical volume {lv.vg}/{lv.name} changed from {lv.size // GIB:.2f} GiB to {(lv.size + add) // GIB:.2f} GiB.\n", False)
		lv.size += add
		out = f"  Size of logical volume {lv.vg}/{lv.name} changed to {lv.size // GIB:.2f} GiB ({lv.size // EXTENT} extents).\n  Logical volume {lv.vg}/{lv.name} successfully resized.\n"
		if resize:
			if lv.fstype not in EXT_TYPES | {"xfs", "btrfs"}:
				return self.__done(1, out + f'fsadm: Cannot get FSTYPE of "/dev/{lv.vg}/{lv.name}".\n  Filesystem resize failed.\n', True)
			lv.fs_size = lv.size
		return self.__done(0, out, True)

	def __resize2fs(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 2:
			return None
		block = self.__block(words[1])
		if block is None or block.fstype not in EXT_TYPES:
			return self.__done(1, f"resize2fs: Bad magic number in super-block while trying to open {words[1]}\n", True)
		size = block.size
		if block.fs_size >= size:
			return self.__done(0, f"The filesystem is already {size // 4096} (4k) blocks long.  Nothing to do!\n", True)
		block.fs_size = size
		return self.__done(0, f"Resizing the filesystem on {words[1]} to {size // 4096} (4k) blocks.\n", True)

	def __xfs_growfs(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 2:
			return None
		block = next((mounted for target, _, mounted in self.__mounts() if target == words[1] and mounted.fstype == "xfs"), None)
		if block is None:
			return self.__done(1, f"xfs_growfs: {words[1]} is not a mounted XFS filesystem\n", True)
		size = block.size
		if block.fs_size >= size:
			return self.__done(0, "data size unchanged, skipping\n", True)
		out = f"data blocks changed from {block.fs_size // 4096} to {size // 4096}\n"
		block.fs_size = size
		return self.__done(0, out, True)

	def __btrfs(self, words: tuple[str, ...]) -> Answer | None:
		if words[1:4] != ("filesystem", "resize", "max") or len(words) != 5:
			return None
		block = next((mounted for target, _, mounted in self.__mounts() if target == words[4] and mounted.fstype == "btrfs"), None)
		if block is None:
			return self.__done(1, f"ERROR: not a btrfs filesystem: {words[4]}\n", True)
		block.fs_size = block.size
		return self.__done(0, f"Resize device id 1 ({words[4]}) from {block.fs_size // GIB:.2f}GiB to max\n", True)

	def __vgcfgbackup(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) < 3 or words[1] != "-f":
			return None
		names = words[3:] or tuple(self.__vgs)
		return self.__done(0, "".join(f'  Volume group "{name}" successfully backed up.\n' for name in names), True)

	def __pvcreate(self, words: tuple[str, ...]) -> Answer | None:
		"""`pvcreate [--test | -qq] <device>`; a signature is never wiped (the prompt is answered no, as `-qq` does)."""
		quiet = "-qq" in words
		args = [word for word in words[1:] if word not in ("--test", "-qq")]
		test = "--test" in words
		if len(args) != 1 or (quiet and test):
			return None
		name = args[0].removeprefix("/dev/")
		block = self.__block(args[0])
		if block is None:
			return self.__done(5, f"  Device {args[0]} not found.\n", not test)
		if isinstance(block, _Disk) and block.partitions:
			return self.__done(5, f"  Device {args[0]} excluded by a filter.\n", not test)
		kind = self.__signature(block)
		if kind or name in self.__pvs:
			return self.__done(
				5, f"  WARNING: {kind} signature detected on {args[0]}. Wipe it? [y/n]: [n]\n  Aborted wiping of {kind}.\n  1 existing signature left on the device.\n", not test
			)
		note = "  TEST MODE: Metadata will not be updated and volume group will not be modified.\n" if test else ""
		if not test:
			self.add_pv(name)
		return self.__done(0, "" if quiet else f'{note}  Physical volume "{args[0]}" successfully created.\n', not test)

	def __vgextend(self, words: tuple[str, ...]) -> Answer | None:
		args = [word for word in words[1:] if word != "--test"]
		test = len(args) != len(words) - 1
		if len(args) != 2:
			return None
		vg, pv = args[0], self.__pvs.get(args[1].removeprefix("/dev/"))
		if vg not in self.__vgs:
			return self.__done(5, f'  Volume group "{vg}" not found.\n', not test)
		if pv is None:
			return self.__done(5, f"  Device {args[1]} not found.\n", not test)
		if pv.vg:
			return self.__done(5, f'  Physical volume "{args[1]}" is already in volume group "{pv.vg}".\n', not test)
		note = "  TEST MODE: Metadata will not be updated and volume group will not be modified.\n" if test else ""
		if not test:
			pv.vg = vg
			self.__vgs[vg].append(pv.device)
		return self.__done(0, f'{note}  Volume group "{vg}" successfully extended.\n', not test)

	# endregion

	# region Model helpers

	@staticmethod
	def __done(code: int, output: str, mutates: bool) -> Answer:
		return Answer(CommandResult(code, output), mutates=mutates)

	@staticmethod
	def __pv_capacity_of(size: int) -> int:
		return max(0, (size - PV_METADATA) // EXTENT * EXTENT)

	def __pv_capacity(self, device: str) -> int:
		disk = self.__disks.get(device)
		return self.__pv_capacity_of(disk.size if disk else self.__partition(device).size)

	def __pv_free(self, pv: _Pv) -> int:
		if not pv.vg:
			return pv.size
		used = sum(lv.size for lv in self.__lvs if lv.vg == pv.vg)
		for device in self.__vgs[pv.vg]:
			share = min(self.__pvs[device].size, used)
			if device == pv.device:
				return pv.size - share
			used -= share
		return pv.size

	def __partition(self, kname: str) -> _Partition:
		for disk in self.__disks.values():
			for partition in disk.partitions:
				if partition.kname == kname:
					return partition
		raise KeyError(kname)

	def __lv(self, vg: str, name: str) -> _Lv:
		return next(lv for lv in self.__lvs if (lv.vg, lv.name) == (vg, name))

	def __find_lv(self, path: str) -> _Lv | None:
		for lv in self.__lvs:
			mapper = f"{lv.vg.replace('-', '--')}-{lv.name.replace('-', '--')}"
			if path in (f"/dev/{lv.vg}/{lv.name}", f"/dev/mapper/{mapper}", f"{lv.vg}/{lv.name}"):
				return lv
		return None

	def __block(self, path: str) -> _Block | None:
		lv = self.__find_lv(path)
		if lv is not None:
			return lv
		name = path.removeprefix("/dev/")
		if name in self.__disks:
			return self.__disks[name]
		try:
			return self.__partition(name)
		except KeyError:
			return None

	def __signature(self, block: _Block) -> str:
		if isinstance(block, _Lv):
			return block.fstype
		name = block.name if isinstance(block, _Disk) else block.kname if isinstance(block, _Partition) else ""
		return "LVM2_member" if name in self.__pvs else block.fstype

	def __mounts(self) -> list[tuple[str, str, _Block]]:
		mounts: list[tuple[str, str, _Block]] = []
		for lv in self.__lvs:
			if lv.mountpoint:
				mounts.append((lv.mountpoint, f"/dev/mapper/{lv.vg.replace('-', '--')}-{lv.name.replace('-', '--')}", lv))
		for disk in self.__disks.values():
			if disk.mountpoint:
				mounts.append((disk.mountpoint, f"/dev/{disk.name}", disk))
			for partition in disk.partitions:
				if partition.mountpoint:
					mounts.append((partition.mountpoint, f"/dev/{partition.kname}", partition))
		return mounts

	def __mounted(self, target: str) -> tuple[str, _Block]:
		"""The mount holding `target`: the longest mount point that is a prefix of it."""
		best: tuple[str, _Block] | None = None
		for mountpoint, _, block in self.__mounts():
			inside = target == mountpoint or target.startswith(mountpoint.rstrip("/") + "/")
			if inside and (best is None or len(mountpoint) > len(best[0])):
				best = (mountpoint, block)
		if best is None:
			raise KeyError(target)
		return best

	@staticmethod
	def __size_arg(text: str) -> int | None:
		"""`+10G`, `+512M` or `+100` (megabytes, as lvextend counts without a unit) as bytes."""
		match = re.fullmatch(r"\+?(\d+(?:\.\d+)?)([kKmMgGtT]?)", text)
		if match is None:
			return None
		size = SizeParser.parse(match.group(1) + (match.group(2).upper() or "M")) // EXTENT * EXTENT
		return size

	def __size_value(self, size: int) -> int | str:
		return str(size) if self.quoted_sizes else size

	def __node(self, name: str, kname: str, kind: str, size: int, block: _Block, parent: str | None, signature: str, children: list[dict[str, Any]]) -> dict[str, Any]:
		node: dict[str, Any] = {
			"name": name,
			"kname": kname,
			"type": kind,
			"size": self.__size_value(size),
			"fstype": signature or None,
			"mountpoint": block.mountpoint or None,
			"pkname": parent,
		}
		if children:
			node["children"] = children
		return node

	def __lv_nodes(self, device: str) -> list[dict[str, Any]]:
		pv = self.__pvs.get(device)
		if pv is None or not pv.vg:
			return []
		nodes = []
		for index, lv in enumerate(self.__lvs):
			if lv.vg == pv.vg:
				name = f"{lv.vg.replace('-', '--')}-{lv.name.replace('-', '--')}"
				nodes.append(self.__node(name, f"dm-{index}", "lvm", lv.size, lv, device, lv.fstype, []))
		return nodes

	def __disk_node(self, disk: _Disk) -> dict[str, Any]:
		parts = [self.__node(part.kname, part.kname, "part", part.size, part, disk.name, self.__signature(part), self.__lv_nodes(part.kname)) for part in disk.partitions]
		return self.__node(disk.name, disk.name, "disk", disk.size, disk, None, self.__signature(disk), parts or self.__lv_nodes(disk.name))

	# endregion


class LvmToolHost:
	"""What `SimulatedLvmHost` leaves to the disk scripts' tests: `parted -s -m <disk> unit B print free` (from the simulator's disk
	and partition sizes), `/proc/mdstat`, `test -s` of a `vgcfgbackup -f` file, `partx -u`, `parted -s <disk> resizepart` and the
	growpart package installs. Register it before the simulator: `table.add_handler(tools).add_handler(sim)`."""

	MDSTAT_OK = "Personalities :\nunused devices: <none>\n"

	def __init__(self, sim: SimulatedLvmHost, *, disk: str = "sda", numbers: Sequence[int] = (1, 2), label: str = "gpt") -> None:
		self.sim = sim
		self.disk = disk
		self.numbers = tuple(numbers)
		self.label = label
		self.mdstat = self.MDSTAT_OK
		self.backups: set[str] = set()

	def kname(self, number: int) -> str:
		return f"{self.disk}p{number}" if self.disk[-1].isdigit() else f"{self.disk}{number}"

	def parted(self) -> str:
		size = self.sim.disk_size(self.disk)
		lines = ["BYT;", f"/dev/{self.disk}:{size}B:scsi:512:512:{self.label}:QEMU HARDDISK:;"]
		start = FIRST_START
		for number in self.numbers:
			length = self.sim.partition_size(self.kname(number))
			lines.append(f"{number}:{start}B:{start + length - 1}B:{length}B:::;")
			start += length
		usable_end = size - GPT_TAIL - 1
		if usable_end > start:
			lines.append(f"1:{start}B:{usable_end}B:{usable_end - start + 1}B:free;")
		return "\n".join(lines) + "\n"

	def __call__(self, invocation: Invocation) -> Answer | None:
		words = invocation.words
		if words == ("parted", "-s", "-m", f"/dev/{self.disk}", "unit", "B", "print", "free"):
			return Answer(CommandResult(0, self.parted()), mutates=False)
		if words == ("cat", "/proc/mdstat"):
			return Answer(CommandResult(0, self.mdstat), mutates=False)
		if words[:2] == ("test", "-s") and len(words) == 3:
			return Answer(CommandResult(0 if words[2] in self.backups else 1, ""), mutates=False)
		if words[:2] == ("vgcfgbackup", "-f") and len(words) == 4:
			self.backups.add(words[2])
			return None
		if words[:2] == ("partx", "-u"):
			return Answer(CommandResult(0, ""), mutates=True)
		if words[:4] == ("parted", "-s", f"/dev/{self.disk}", "resizepart") and len(words) == 6:
			grown = self.sim(Invocation(f"growpart /dev/{self.disk} {words[4]}", ("growpart", f"/dev/{self.disk}", words[4])))
			return Answer(CommandResult(0, ""), mutates=True) if grown is not None and grown.result.ok else grown
		if words in self.install_commands():
			self.sim.tools.add("growpart")
			return Answer(CommandResult(0, "Complete!\n"), mutates=True)
		return None

	@staticmethod
	def install_commands() -> list[tuple[str, ...]]:
		return [
			("dnf", "install", "-y", "cloud-utils-growpart"),
			("dnf5", "install", "-y", "cloud-utils-growpart"),
			("apt-get", "install", "-y", "cloud-guest-utils"),
		]


# endregion
