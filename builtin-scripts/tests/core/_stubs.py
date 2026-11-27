"""Small stand-ins for the bound tab, the dialogs and the SDK client, private to the helper's own tests."""

# region Imports

# Python native packages
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

# Local packages
from transitus import RpcError
from transitus_sysadmin import Choice, Command, CommandResult, PrivilegeMode, Redactor, RefusedError, SecretRef, TabFacts
from transitus_sysadmin.testing import FakeReporter

# endregion

# region Globals

SENTINEL = "S3NT1NEL-pa$$word"
SSH_TAB = TabFacts(7, True, "terminal", "connected", "s-1", "Ssh")
ROCKY_9 = 'NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.4"\nPRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"'

# endregion


# region Classes


@dataclass(frozen=True)
class Call:
	"""One command the stub remote ran."""

	command: Command
	line: str
	mode: PrivilegeMode
	secret: SecretRef | None
	prompt: str | None


Reply = CommandResult | Callable[[Call], CommandResult]


@dataclass
class Events:
	"""Ordered record shared by the stub remote and the stub dialogs."""

	entries: list[tuple[str, Any]] = field(default_factory=list)

	def add(self, kind: str, detail: Any) -> None:
		self.entries.append((kind, detail))


class StubRemote:
	"""Answers commands by the first rule whose regex is found in `Command.display()`; the host probe is answered from
	`probe`. Any other command fails the test."""

	def __init__(self, rules: Sequence[tuple[str, Reply]] = (), *, probe: str | None = None, tabs: Sequence[TabFacts] = (SSH_TAB,), events: Events | None = None) -> None:
		self.rules = [(re.compile(pattern), reply) for pattern, reply in rules]
		self.probe = probe if probe is not None else probe_output()
		self.tabs = list(tabs)
		self.events = events or Events()
		self.calls: list[Call] = []
		self.interrupts = 0
		self.probe_reply: CommandResult | None = None

	def run(self, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE, secret: SecretRef | None = None, secret_prompt: str | None = None) -> CommandResult:
		call = Call(command, command.render(mode), mode, secret, secret_prompt)
		self.calls.append(call)
		self.events.add("run", command)
		if "@@os-release" in command.display():
			return self.probe_reply or CommandResult(0, self.probe)
		for pattern, reply in self.rules:
			if pattern.search(command.display()):
				return reply(call) if callable(reply) else reply
		raise AssertionError(f"unexpected command: {command.display()}")

	def interrupt(self) -> bool:
		self.interrupts += 1
		self.events.add("interrupt", None)
		return True

	def tab_facts(self) -> TabFacts:
		facts = self.tabs.pop(0) if len(self.tabs) > 1 else self.tabs[0]
		self.events.add("tab", facts)
		return facts

	def lines(self) -> list[str]:
		return [call.line for call in self.calls]


class StubUi:
	"""Scripted answers per dialog kind, first in first out; an unscripted dialog fails the test. `secret` answers with a
	`SecretRef` standing for `SENTINEL` (kept in `vault`), or None when `secrets` says False."""

	def __init__(
		self,
		*,
		confirms: Sequence[bool] = (),
		texts: Sequence[str | None] = (),
		secrets: Sequence[bool] = (),
		selects: Sequence[str | None] = (),
		checklists: Sequence[list[str] | None] = (),
		unattended: bool = False,
		events: Events | None = None,
	) -> None:
		self.confirms = list(confirms)
		self.texts = list(texts)
		self.secrets = list(secrets)
		self.selects = list(selects)
		self.checklists = list(checklists)
		self.unattended = unattended
		self.events = events or Events()
		self.prompts: list[tuple[str, str, dict[str, Any]]] = []
		self.vault: dict[SecretRef, str] = {}

	def confirm(self, text: str, *, title: str | None = None, danger: bool = False) -> bool:
		answer: bool = self.__next("confirm", self.confirms, text, title=title, danger=danger)
		self.events.add("confirm", answer)
		return answer

	def select(self, text: str, options: Sequence[Choice], *, title: str | None = None, default: str | None = None) -> str | None:
		answer: str | None = self.__next("select", self.selects, text, options=options, default=default)
		return answer

	def checklist(self, text: str, options: Sequence[Choice], *, title: str | None = None, minimum: int | None = None, maximum: int | None = None) -> list[str] | None:
		answer: list[str] | None = self.__next("checklist", self.checklists, text, options=options, minimum=minimum, maximum=maximum)
		return answer

	def text(self, text: str, *, title: str | None = None, pattern: str | None = None, default: str | None = None) -> str | None:
		answer: str | None = self.__next("text", self.texts, text, pattern=pattern, default=default)
		if answer is not None and pattern is not None and not re.search(pattern, answer):
			raise AssertionError(f"the dialog would refuse {answer!r} for {pattern!r}")
		self.events.add("text", answer)
		return answer

	def secret(self, text: str, *, title: str | None = None) -> SecretRef | None:
		given = self.__next("secret", self.secrets, text)
		self.events.add("secret", given)
		if not given:
			return None
		ref = SecretRef()
		self.vault[ref] = SENTINEL
		return ref

	def __next(self, kind: str, answers: list[Any], text: str, **details: Any) -> Any:
		self.prompts.append((kind, text, details))
		if self.unattended:
			raise RefusedError("no one can answer a dialog in this run")
		if not answers:
			raise AssertionError(f"unscripted {kind}: {text}")
		return answers.pop(0)


class StubBinding:
	def __init__(self, remote: StubRemote, ui: StubUi) -> None:
		self.remote = remote
		self.ui = ui
		self.redactor = Redactor()
		self.reporter = FakeReporter()
		self.closed = False

	def close(self) -> None:
		self.closed = True


class _Namespace:
	def __init__(self, client: "FakeClient", name: str) -> None:
		self.__client = client
		self.__name = name

	def __getattr__(self, function: str) -> Callable[..., Any]:
		method = f"{self.__name}.{function}"

		def invoke(**params: Any) -> Any:
			return self.__client.call(method, params)

		return invoke


class FakeClient:
	"""Stands in for `transitus.TransitusClient`: `client.<namespace>.<function>(**params)` is recorded and answered by
	`replies[method]` (a value, a callable taking the params, or an `RpcError` to raise)."""

	def __init__(self, replies: dict[str, Any]) -> None:
		self.replies = dict(replies)
		self.calls: list[tuple[str, dict[str, Any]]] = []
		self.closed = False

	def call(self, method: str, params: dict[str, Any]) -> Any:
		self.calls.append((method, params))
		if method not in self.replies:
			raise AssertionError(f"unexpected SDK call {method}")
		reply = self.replies[method]
		if isinstance(reply, RpcError):
			raise reply
		return reply(params) if callable(reply) else reply

	def close(self) -> None:
		self.closed = True

	def __getattr__(self, name: str) -> _Namespace:
		if name.startswith("_"):
			raise AttributeError(name)
		return _Namespace(self, name)


# endregion


# region Functions


def probe_output(
	os_release: str = ROCKY_9,
	*,
	uid: int = 1000,
	user: str = "alice",
	tools: Sequence[str] = ("sudo", "dnf", "systemctl"),
	dnf: str = "4.14.0",
	shell: str = "bash",
) -> str:
	"""What the host probe prints on a host with these facts."""
	parts = [
		"@@os-release",
		os_release,
		"",
		"@@uid",
		str(uid),
		"@@user",
		user,
		"@@tools",
		*tools,
		"@@dnf",
		dnf,
		"@@kernel",
		"5.14.0-427.el9.x86_64",
		"@@arch",
		"x86_64",
		"@@shell",
		shell,
		"@@end",
	]
	return "\n".join(parts) + "\n"


def rpc_error(kind: str, message: str = "refused") -> RpcError:
	return RpcError(-32000, message, kind)


# endregion
