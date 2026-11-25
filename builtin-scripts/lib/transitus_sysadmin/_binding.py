"""The only module that names SDK methods: `Remote` and `Ui` over the `transitus` client of the running Transitus."""

# region Imports

# Python native packages
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any

# Non-native packages
from transitus import RpcError, Run, SecretHandle, TransitusClient, TransitusError

# Local packages
from .command import Command, PrivilegeMode
from .errors import CancelledError, RefusedError, StepFailedError, ValidationError
from .facts import TabFacts
from .formatting import Redactor
from .protocols import DIALOG_LIMITS, RESULT_LIMITS, Choice, CommandResult, RunResult, SecretRef

if TYPE_CHECKING:
	from collections.abc import Sequence

	from transitus.api import CheckOption, ChoiceOption, CommandOutput, SecretInput

# endregion

# region Globals

# Error kinds that mean the run may not or cannot use the tab or ask the user; anything else is a failure.
REFUSAL_KINDS = frozenset({"tab_not_bound", "tab_out_of_scope", "tab_gone", "tab_busy", "unavailable", "permission_denied"})
CANCEL_KINDS = frozenset({"cancelled", "timeout"})
# What a Transitus without `run.set_progress` and `run.set_result` answers.
UNKNOWN_METHOD_KIND = "unknown_method"
CODE_METHOD_NOT_FOUND = -32601
INTERRUPT_KEYS = ["ctrl-c"]

# endregion


# region Classes


class _HandleVault:
	"""Which host secret handle each `SecretRef` of this run stands for."""

	def __init__(self) -> None:
		self.__handles: dict[SecretRef, SecretHandle] = {}

	def add(self, handle: SecretHandle) -> SecretRef:
		ref = SecretRef()
		self.__handles[ref] = handle
		return ref

	def handle(self, ref: SecretRef) -> SecretHandle:
		handle = self.__handles.get(ref)
		if handle is None:
			raise RefusedError("this secret was not typed in this run")
		return handle


class _Errors:
	"""Turns API errors into helper errors. Messages name the program at most, never the command line."""

	@staticmethod
	def mapped(error: TransitusError, what: str) -> Exception:
		if isinstance(error, RpcError):
			if error.kind in REFUSAL_KINDS:
				return RefusedError(f"{what}: {error.message} ({error.kind})")
			if error.kind in CANCEL_KINDS:
				return CancelledError(f"{what}: {error.message} ({error.kind})")
			return StepFailedError(f"{what}: {error.message} ({error.kind or error.code})")
		return StepFailedError(f"{what}: the connection to Transitus failed ({type(error).__name__})")


class SdkRemote:
	"""The bound tab. Every command runs in shell mode with marker completion: typed into the tab's own shell, so it shares
	the tab's sudo timestamp and shows in the tab, and its exit status comes back through the marker line."""

	def __init__(self, client: TransitusClient, tab: int, vault: _HandleVault) -> None:
		self.__client = client
		self.__tab = tab
		self.__vault = vault

	@property
	def tab(self) -> int:
		return self.__tab

	def run(self, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE, secret: SecretRef | None = None, secret_prompt: str | None = None) -> CommandResult:
		line = command.render(mode)
		timeout_ms = command.timeout_s * 1000
		try:
			if secret is None:
				output = self.__client.tabs.run_command(
					tab=self.__tab, command=line, mode="shell", shell={"completion": "marker"}, strip_ansi=True, max_output_bytes=command.max_output_bytes, timeout_ms=timeout_ms
				)
			else:
				if not secret_prompt:
					raise ValueError("a secret needs the prompt it answers")
				secret_input: SecretInput = {"handle": self.__vault.handle(secret), "prompt": secret_prompt}
				output = self.__client.tabs.run_command(
					tab=self.__tab,
					command=line,
					mode="shell",
					shell={"completion": "marker"},
					strip_ansi=True,
					max_output_bytes=command.max_output_bytes,
					timeout_ms=timeout_ms,
					secret_input=secret_input,
				)
		except RpcError as error:
			if error.kind == "timeout":
				return CommandResult(None, "", timed_out=True)
			raise _Errors.mapped(error, f"`{command.head}`") from None
		except TransitusError as error:
			raise _Errors.mapped(error, f"`{command.head}`") from None
		return self.__result(output)

	def interrupt(self) -> bool:
		try:
			self.__client.tabs.send_keys(tab=self.__tab, keys=INTERRUPT_KEYS)
		except TransitusError:
			return False
		return True

	def tab_facts(self) -> TabFacts:
		try:
			tabs = self.__client.tabs.list()
		except TransitusError as error:
			raise _Errors.mapped(error, "listing the tabs") from None
		for tab in tabs:
			if tab["id"] != self.__tab:
				continue
			session = tab.get("session")
			return TabFacts(self.__tab, True, tab["kind"], tab["state"]["state"], session, self.__protocol(session))
		return TabFacts(self.__tab, False)

	def __protocol(self, session: str | None) -> str | None:
		if session is None:
			return None
		try:
			return self.__client.sessions.get(id=session)["protocol"]["protocol"]
		except RpcError as error:
			if error.kind == "not_found":
				return None
			raise _Errors.mapped(error, "reading the tab's session") from None
		except TransitusError as error:
			raise _Errors.mapped(error, "reading the tab's session") from None

	@staticmethod
	def __result(output: "CommandOutput") -> CommandResult:
		text = output["stdout"]
		if output.get("stderr"):
			text = f"{text}\n{output['stderr']}" if text else output["stderr"]
		return CommandResult(output.get("exit_status"), text, timed_out=False, truncated=bool(output.get("truncated")))


class SdkUi:
	"""Dialogs of the run; they open in the window of the bound tab. Closing a dialog answers None (False for `confirm`)."""

	def __init__(self, client: TransitusClient, vault: _HandleVault, redactor: Redactor) -> None:
		self.__client = client
		self.__vault = vault
		self.__redactor = redactor

	def confirm(self, text: str, *, title: str | None = None, danger: bool = False) -> bool:
		try:
			return bool(self.__client.ui.confirm(message=text, title=title, danger=danger)["confirmed"])
		except TransitusError as error:
			raise self.__mapped(error) from None

	def select(self, text: str, options: "Sequence[Choice]", *, title: str | None = None, default: str | None = None) -> str | None:
		entries: list[ChoiceOption] = []
		for choice in options:
			entry: ChoiceOption = {"value": self.__value(choice)}
			if choice.label is not None:
				entry["label"] = DIALOG_LIMITS.clip(choice.label)
			if choice.description is not None:
				entry["description"] = DIALOG_LIMITS.clip(choice.description)
			if choice.disabled:
				entry["disabled"] = True
			entries.append(entry)
		try:
			answer = self.__client.ui.select(message=text, title=title, options=entries, default=default)
		except TransitusError as error:
			raise self.__mapped(error) from None
		return answer.get("value") if answer["submitted"] else None

	def checklist(self, text: str, options: "Sequence[Choice]", *, title: str | None = None, minimum: int | None = None, maximum: int | None = None) -> list[str] | None:
		entries: list[CheckOption] = []
		for choice in options:
			entry: CheckOption = {"value": self.__value(choice), "checked": choice.checked}
			if choice.label is not None:
				entry["label"] = DIALOG_LIMITS.clip(choice.label)
			if choice.description is not None:
				entry["description"] = DIALOG_LIMITS.clip(choice.description)
			if choice.disabled:
				entry["disabled"] = True
			entries.append(entry)
		try:
			answer = self.__client.ui.checklist(message=text, title=title, options=entries, min=minimum, max=maximum)
		except TransitusError as error:
			raise self.__mapped(error) from None
		return list(answer.get("values") or []) if answer["submitted"] else None

	def text(self, text: str, *, title: str | None = None, pattern: str | None = None, default: str | None = None) -> str | None:
		try:
			answer = self.__client.ui.input(message=text, title=title, pattern=pattern, default=default)
		except TransitusError as error:
			raise self.__mapped(error) from None
		return answer.get("value") if answer["submitted"] else None

	def secret(self, text: str, *, title: str | None = None) -> SecretRef | None:
		try:
			answer = self.__client.ui.secret(message=text, title=title, label="Password")
		except TransitusError as error:
			raise self.__mapped(error) from None
		handle = answer.get("handle")
		if not answer["submitted"] or handle is None:
			return None
		self.__redactor.register(str.__str__(handle))
		return self.__vault.add(handle if isinstance(handle, SecretHandle) else SecretHandle(handle))

	@staticmethod
	def __mapped(error: TransitusError) -> Exception:
		if isinstance(error, RpcError) and error.kind == "unavailable":
			return RefusedError(f"no one can answer a dialog in this run: {error.message}")
		return _Errors.mapped(error, "dialog")

	@staticmethod
	def __value(choice: Choice) -> str:
		"""An option value comes back as the answer, so it is never cut."""
		if len(choice.value) > DIALOG_LIMITS.option_text:
			raise ValidationError(f"the dialog option value is longer than {DIALOG_LIMITS.option_text} characters: {choice.value[:40]!r}")
		return choice.value


class SdkReporter:
	"""Progress and result over `run.set_progress` and `run.set_result`. A Transitus that does not know them (`unknown_method`) turns the
	reporter off for the rest of the run; any other failure drops a progress report and comes back as a note for a result. It never raises."""

	def __init__(self, client: TransitusClient, redactor: Redactor) -> None:
		self.__client = client
		self.__redactor = redactor
		self.__available = True

	def progress(self, fraction: float | None, message: str | None) -> None:
		params: dict[str, Any] = {}
		if fraction is not None:
			params["fraction"] = fraction
		if message is not None:
			params["message"] = RESULT_LIMITS.progress_line(self.__redactor.redact(message))
		self.__send(lambda: self.__client.run.set_progress(**params))

	def result(self, result: RunResult) -> str | None:
		params = result.mapped(self.__redactor.redact).to_params()
		return self.__send(lambda: self.__client.run.set_result(**params))

	def __send(self, call: Callable[[], object]) -> str | None:
		if not self.__available:
			return None
		try:
			call()
		except RpcError as error:
			if error.kind == UNKNOWN_METHOD_KIND or error.code == CODE_METHOD_NOT_FOUND:
				self.__available = False
				return None
			return f"Transitus did not take the report: {error.message} ({error.kind or error.code})"
		except TransitusError as error:
			return f"Transitus did not take the report: the connection failed ({type(error).__name__})"
		return None


class SdkBinding:
	"""The connection a script run works through: `SdkBinding.connect()` reads the run's bound tab from `run.info`."""

	def __init__(self, client: TransitusClient, tab: int) -> None:
		vault = _HandleVault()
		self.__client = client
		self.__redactor = Redactor()
		self.__remote = SdkRemote(client, tab, vault)
		self.__ui = SdkUi(client, vault, self.__redactor)
		self.__reporter = SdkReporter(client, self.__redactor)

	@property
	def remote(self) -> SdkRemote:
		return self.__remote

	@property
	def ui(self) -> SdkUi:
		return self.__ui

	@property
	def redactor(self) -> Redactor:
		return self.__redactor

	@property
	def reporter(self) -> SdkReporter:
		return self.__reporter

	@classmethod
	def connect(cls, client: TransitusClient | None = None) -> "SdkBinding":
		"""Connects with the run's token (or uses `client`) and learns the bound tab; an unbound run is refused."""
		try:
			client = client or TransitusClient.connect()
		except TransitusError as error:
			raise RefusedError(f"cannot reach Transitus: {error}") from None
		try:
			info = client.run.info()
		except TransitusError as error:
			client.close()
			raise _Errors.mapped(error, "asking which tab the run is bound to") from None
		tab = info.get("tab")
		if tab is None:
			client.close()
			raise RefusedError("this run is not bound to a tab: run the script with the SSH tab to work on active (or transitus-cli run-script --tab)")
		return cls(client, tab)

	def close(self) -> None:
		self.__client.close()


class SdkArgs:
	"""The run's arguments as the runner gave them (`Run.args`)."""

	@staticmethod
	def texts() -> Mapping[str, str] | None:
		"""Every argument as text; None when the runner gave this process none (a script Transitus did not start, or an older runner)."""
		try:
			return Run.args.texts if Run.args.supplied else None
		except TransitusError as error:
			raise RefusedError(f"cannot read the run's arguments: {error}") from None


# endregion
