# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Lists systemd services, shows the status and journal of the one you pick, and can restart or reload it"
# ask = "missing"
# result_window = "auto"
#
# [[parameter]]
# name = "scope"
# type = "choice"
# label = "Which services to list"
# description = "Failed units, running units or every loaded service; you pick the unit from the list"
# choices = ["failed", "running", "all"]
# default = "failed"
#
# [[parameter]]
# name = "action"
# type = "choice"
# label = "What to do with the picked service"
# description = "Empty: you are asked after the pick; inspect only shows status and log, restart and reload ask for confirmation first (SSH units reload only)"
# choices = ["inspect", "restart", "reload"]
#
# [[parameter]]
# name = "log_lines"
# type = "integer"
# label = "Journal lines to show"
# description = "How many of the latest journal lines of the picked service are shown"
# default = 30
# min = 5
# max = 200
#
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# default = false

"""Lists the systemd services of the host behind the open SSH tab (failed, running or all), lets you pick one, shows its status
and recent journal, and optionally restarts or reloads it and verifies that it is active again.

Starting with the list and the detail, everything is read-only; the restart or reload runs only after the plan was confirmed.
The unit name comes from the measured list and passes `Validators.unit` before it reaches a command. SSH units are never
restarted, because that would cut this tab's own session: they can only be reloaded, and only after `sshd -t` accepts the
configuration. Restarting a network or firewall unit needs its own confirmation."""

# region Imports

# Python native packages
import fnmatch
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field

# Local packages
from transitus_sysadmin import (
	BatchOutput,
	BatchRead,
	CancelledError,
	Choice,
	Command,
	ParamSpec,
	ParamType,
	Plan,
	RefusedError,
	RunReport,
	Step,
	StepFailedError,
	SysadminRunner,
	SysadminTask,
	TaskContext,
	Validators,
	require_api,
)
from transitus_sysadmin.command import NOT_FOUND, READ_TIMEOUT_S, SLOW_TIMEOUT_S
from transitus_sysadmin.pick import ListPicker
from transitus_sysadmin.protocols import DIALOG_LIMITS
from transitus_sysadmin.validators import TerminalText

# endregion

# region Globals

SLUG = "services"
SCOPES = ("failed", "running", "all")
ACTIONS = ("inspect", "restart", "reload")
# `systemctl is-system-running` answers one of these on a host that runs systemd as PID 1 (`degraded` and `starting` are normal).
SYSTEMD_STATES = frozenset({"running", "degraded", "starting", "initializing", "maintenance", "stopping"})
# Units that carry the user's own SSH connection: never restarted (the session would end), reloaded only after `sshd -t`.
SSH_UNITS = ("sshd.service", "ssh.service", "ssh.socket", "sshd.socket", "sshd@*.service")
# Units whose restart can drop network connections, this tab's included: restarted only after a separate confirmation.
NETWORK_UNITS = (
	"networkmanager*.service",
	"systemd-networkd*.service",
	"networking.service",
	"network.service",
	"wicked*.service",
	"firewalld.service",
	"ufw.service",
	"nftables.service",
	"iptables.service",
	"ip6tables.service",
	"netfilter-persistent.service",
	"susefirewall2*.service",
)
# What the name filter accepts: unit-name characters, at most 64 of them.
FILTER_PATTERN = r"^[A-Za-z0-9:_.@\-]{1,64}$"
STATUS_LINES = 20
FAILURE_JOURNAL_LINES = 30
DEPENDENT_LINES = 20
POLLS = 3
POLL_PAUSE_S = 2
# `systemctl is-system-running` and `sleep` answer at once, so they get less than a read.
STATE_TIMEOUT_S = 30
SLEEP_TIMEOUT_S = 10
LINE_CHARS = 300
UNIT_NAME = re.compile(r"[A-Za-z0-9:_.@\\-]+\.(?:service|socket|timer|target|mount|path|slice|scope)")
# `systemctl status` ends with 0 (active) or 3 (inactive or failed); 4 means the unit does not exist.
STATUS_OK_EXITS = frozenset({0, 3})

# endregion


# region Classes


@dataclass(frozen=True)
class UnitRow:
	"""One row of `systemctl list-units`."""

	unit: str
	load: str
	active: str
	sub: str
	description: str


class UnitList:
	"""Reads `systemctl list-units --no-legend --plain`: the first column is the unit name, and a row whose name is not a valid
	`.service` unit is dropped, so a hostile or odd row is never offered and never reaches a command."""

	@classmethod
	def parse(cls, output: str) -> list[UnitRow]:
		rows: dict[str, UnitRow] = {}
		for raw in output.splitlines():
			words = raw.split(None, 5)
			if words and len(words[0]) == 1 and not words[0].isalnum():
				words = words[1:]
			if len(words) < 4 or not cls.valid(words[0]):
				continue
			rows.setdefault(words[0], UnitRow(words[0], words[1], words[2], words[3], words[4] if len(words) > 4 else ""))
		return sorted(rows.values(), key=lambda row: row.unit)

	@staticmethod
	def valid(unit: str) -> bool:
		return unit.endswith(".service") and Validators.is_valid("unit", unit)


class UnitGuard:
	"""Which units this script treats with care. Names are matched case-insensitively against every name of the unit (aliases
	included), so `sshd.service` is recognised as the SSH unit on a host where it is an alias of `ssh.service`."""

	@staticmethod
	def __matches(names: Iterable[str], patterns: Iterable[str]) -> bool:
		patterns = tuple(patterns)
		return any(fnmatch.fnmatchcase(name.lower(), pattern) for name in names for pattern in patterns)

	@classmethod
	def is_ssh(cls, names: Iterable[str]) -> bool:
		return cls.__matches(names, SSH_UNITS)

	@classmethod
	def is_network(cls, names: Iterable[str]) -> bool:
		return cls.__matches(names, NETWORK_UNITS)


@dataclass(frozen=True)
class UnitView:
	"""What `systemctl show` says about the picked unit."""

	unit: str
	names: tuple[str, ...]
	active: str
	sub: str
	can_reload: bool
	file_state: str

	@classmethod
	def parse(cls, unit: str, output: str) -> "UnitView":
		properties: dict[str, str] = {}
		for line in output.splitlines():
			key, separator, value = line.partition("=")
			if separator and key not in properties:
				properties[key] = value.strip()
		names = tuple(name for name in properties.get("Names", "").split() if UnitList.valid(name))
		return cls(
			unit,
			tuple(dict.fromkeys((unit, *names))),
			properties.get("ActiveState", "unknown") or "unknown",
			properties.get("SubState", ""),
			properties.get("CanReload", "no") == "yes",
			properties.get("UnitFileState", ""),
		)

	@property
	def state(self) -> str:
		return f"{self.active} ({self.sub})" if self.sub else self.active


class ServiceCommands:
	"""Every command of the script, built in one place; the unit only ever travels as one validated word."""

	@staticmethod
	def system_state() -> Command:
		return Command.argv("systemctl", "is-system-running", mutates=False, timeout_s=STATE_TIMEOUT_S)

	@staticmethod
	def list_units(scope: str) -> Command:
		words = ["systemctl", "list-units", "--type=service"]
		if scope == "failed":
			words.append("--state=failed")
		elif scope == "running":
			words.append("--state=running")
		else:
			words.append("--all")
		return Command.argv(*words, "--no-legend", "--plain", "--no-pager", mutates=False, timeout_s=READ_TIMEOUT_S)

	@staticmethod
	def show(unit: str) -> Command:
		return Command.argv("systemctl", "show", unit, "--no-pager", "--property=Names,ActiveState,SubState,CanReload,UnitFileState", mutates=False)

	@staticmethod
	def status(unit: str) -> Command:
		return Command.argv("systemctl", "status", unit, "--no-pager", "-n", str(STATUS_LINES), mutates=False)

	@staticmethod
	def journal(unit: str, lines: int, *, root: bool = False) -> Command:
		return Command.argv("journalctl", "-u", unit, "-n", str(lines), "--no-pager", mutates=False, needs_root=root)

	@staticmethod
	def is_enabled(unit: str) -> Command:
		return Command.argv("systemctl", "is-enabled", unit, mutates=False)

	@staticmethod
	def is_active(unit: str) -> Command:
		return Command.argv("systemctl", "is-active", unit, mutates=False)

	@staticmethod
	def dependents(unit: str) -> Command:
		return Command.argv("systemctl", "list-dependencies", "--reverse", "--no-pager", unit, mutates=False)

	@staticmethod
	def sshd_test() -> Command:
		return Command.argv("sshd", "-t", mutates=False, needs_root=True)

	@staticmethod
	def pause() -> Command:
		return Command.argv("sleep", str(POLL_PAUSE_S), mutates=False, timeout_s=SLEEP_TIMEOUT_S)

	@staticmethod
	def change(action: str, unit: str) -> Command:
		return Command.argv("systemctl", action, unit, mutates=True, needs_root=True, timeout_s=SLOW_TIMEOUT_S)


class Text:
	"""Host output for the run log: control characters out, long lines cut."""

	@staticmethod
	def lines(output: str, limit: int | None = None) -> list[str]:
		kept = [TerminalText.clean(line.rstrip(), LINE_CHARS) for line in output.splitlines() if line.strip()]
		return kept if limit is None else kept[:limit]

	@staticmethod
	def last(output: str) -> str:
		kept = [line.strip() for line in output.splitlines() if line.strip()]
		return TerminalText.clean(kept[-1], 80) if kept else ""


@dataclass
class ServiceRun:
	"""What the run learned about the picked unit; the steps fill it and the summary reads it."""

	view: UnitView | None = None
	enabled: str = ""
	action: str = "inspect"
	dependents: list[str] = field(default_factory=list)
	after: str = ""
	started: float = 0.0
	seconds: float = 0.0
	failure: list[str] = field(default_factory=list)


class ServiceActionStep(Step):
	"""`systemctl restart|reload <unit>` as root, then `systemctl is-active` until the unit is active (three polls, each after a
	2 s pause); a unit that is not active afterwards fails the step and its status and journal go into the summary."""

	def __init__(self, run: ServiceRun, view: UnitView, action: str, *, disruptive: bool) -> None:
		self.__run = run
		self.__view = view
		self.__action = action
		self.title = f"{action.capitalize()} {view.unit}"
		self.undo_hint = "run the other action or `systemctl stop` by hand; nothing to roll back"
		if disruptive:
			self.separate_confirm = f"{view.unit} manages the network or firewall: restarting it can drop this SSH tab's connection. Restart anyway?"

	def apply(self, ctx: TaskContext) -> list[Command]:
		self.__run.started = ctx.clock()
		return [ServiceCommands.change(self.__action, self.__view.unit)]

	def verify(self, ctx: TaskContext) -> bool:
		unit = self.__view.unit
		for poll in range(1, POLLS + 1):
			ctx.progress(poll / POLLS, f"Waiting for {unit} ({poll} of {POLLS})")
			ctx.run(ServiceCommands.pause())
			result = ctx.run(ServiceCommands.is_active(unit))
			self.__run.after = Text.last(result.output) or "unknown"
			if result.ok and self.__run.after == "active":
				self.__run.seconds = ctx.clock() - self.__run.started
				return True
		self.__run.seconds = ctx.clock() - self.__run.started
		status = ctx.run(ServiceCommands.status(unit))
		journal = ctx.run(ServiceCommands.journal(unit, FAILURE_JOURNAL_LINES, root=True))
		self.__run.failure = [f"systemctl status {unit}:", *Text.lines(status.output), f"journalctl -u {unit} -n {FAILURE_JOURNAL_LINES}:", *Text.lines(journal.output)]
		return False

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.__view.state} -> active"


class ServicesTask(SysadminTask):
	"""Probe: systemd check, list, pick, status, journal and enablement of the unit. Plan: nothing for `inspect`, one step for
	`restart` and `reload`."""

	slug = SLUG
	title = "Service status and restart"
	mutating = True
	probe_needs_root = False

	def __init__(self) -> None:
		self.__state = ServiceRun()
		self.__log_lines = 30

	@property
	def state(self) -> ServiceRun:
		return self.__state

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("scope", ParamType.CHOICE, default="failed", choices=SCOPES),
			ParamSpec("action", ParamType.CHOICE, choices=ACTIONS),
			ParamSpec("log_lines", ParamType.INTEGER, default="30", minimum=5, maximum=200),
		]

	def probe(self, ctx: TaskContext) -> None:
		if not ctx.facts.has("systemctl"):
			raise RefusedError("this host has no systemctl; the script needs a host that runs systemd (SysV init hosts are not supported)")
		scope = ctx.params.text("scope") or "failed"
		self.__log_lines = ctx.params.integer("log_lines") or 30
		reads = BatchRead().add("state", ServiceCommands.system_state()).add("units", ServiceCommands.list_units(scope)).run(ctx)
		self.__require_systemd(reads)
		rows = self.__list(reads)
		if not rows:
			ctx.out(f"No services found for scope {scope}.")
			return
		unit = self.__pick(ctx, rows, scope)
		self.__inspect(ctx, unit)
		self.__choose_action(ctx, ctx.params.text("action"))

	def build_plan(self, ctx: TaskContext) -> Plan:
		view = self.__state.view
		action = self.__state.action
		if view is None or action == "inspect":
			return Plan([])
		self.__guard(ctx, view, action)
		disruptive = action == "restart" and UnitGuard.is_network(view.names)
		self.__state.dependents = self.__dependents(ctx, view.unit)
		ctx.out(f"Command: systemctl {action} {view.unit} (as root), then systemctl is-active up to {POLLS} times")
		notes = [self.__dependents_note()]
		if UnitGuard.is_ssh(view.names):
			notes.append("sshd -t accepted the configuration; the reload keeps this tab's session")
		return Plan([ServiceActionStep(self.__state, view, action, disruptive=disruptive)], notes=notes)

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		state = self.__state
		view = state.view
		if view is None:
			return
		report.notes.append(f"Service: {view.unit}, {self.__state.enabled or 'enablement unknown'}")
		report.add_row("Service", view.unit)
		report.add_change_row("State", view.active, state.after or None)
		if state.after:
			report.notes.append(f"is-active before: {view.active}, after: {state.after} ({state.action}, {state.seconds:.0f} s)")
		report.add_row("Action", f"{state.action} ({state.seconds:.0f} s)" if state.after else state.action)
		if state.failure:
			report.notes.append(f"{view.unit} is not active after the {state.action}:")
			report.notes += [f"  {line}" for line in state.failure]
			report.add_section("Why it is not active", "\n".join(state.failure), monospace=True)
		if state.after and not state.failure:
			report.notes.append(f"{view.unit} is active again")

	@staticmethod
	def __require_systemd(reads: BatchOutput) -> None:
		answer = reads.get("state")
		state = Text.last(answer.output) if answer is not None else ""
		if state not in SYSTEMD_STATES:
			shown = TerminalText.preview(state) if state else "no answer"
			raise RefusedError(f"systemd is not running as the init system of this host (`systemctl is-system-running`: {shown}); containers and SysV hosts are not supported")

	@staticmethod
	def __list(reads: BatchOutput) -> list[UnitRow]:
		result = reads.get("units")
		if result is None or not result.ok:
			lines = Text.lines(result.output) if result is not None else []
			raise StepFailedError(f"`systemctl list-units` failed (exit {result.exit_code if result is not None else 'none'}): {' | '.join(lines[-3:]) or 'no output'}")
		return UnitList.parse(result.output)

	def __pick(self, ctx: TaskContext, rows: list[UnitRow], scope: str) -> str:
		rows = self.__fit_one_dialog(ctx, rows)
		options = [Choice(row.unit, row.unit, TerminalText.clean(f"{row.active}/{row.sub} {row.description}".strip(), 120)) for row in rows]
		unit = ctx.ui.select(f"Which service? ({len(rows)} services, scope {scope})", options, title=self.title)
		if unit is None:
			raise CancelledError("no service was picked")
		# The picked value came from the validated list; check it once more before it reaches any command.
		if unit not in {row.unit for row in rows}:
			raise RefusedError("the picked unit is not one of the listed services")
		return Validators.unit(unit)

	def __fit_one_dialog(self, ctx: TaskContext, rows: list[UnitRow]) -> list[UnitRow]:
		"""The rows one select dialog can carry: a unit name over the option value limit is left out, and while more rows than options remain the
		user narrows the list by part of the service name."""
		offered = [row for row in rows if len(row.unit) <= DIALOG_LIMITS.option_text]
		if len(offered) < len(rows):
			ctx.out(f"Note: {len(rows) - len(offered)} service(s) with a unit name over {DIALOG_LIMITS.option_text} characters are not offered")
		while len(offered) > DIALOG_LIMITS.max_options:
			part = ctx.ui.text(f"{len(offered)} services match; type part of the service name to narrow the list", title=self.title, pattern=FILTER_PATTERN)
			if part is None:
				raise CancelledError("no service name filter was given")
			offered = [row for row in offered if part.casefold() in row.unit.casefold()]
			if not offered:
				raise RefusedError(f"no service name contains `{part}`")
		return offered

	def __inspect(self, ctx: TaskContext, unit: str) -> None:
		reads = (
			BatchRead()
			.add("show", ServiceCommands.show(unit))
			.add("status", ServiceCommands.status(unit))
			.add("journal", ServiceCommands.journal(unit, self.__log_lines))
			.add("enabled", ServiceCommands.is_enabled(unit))
			.run(ctx)
		)
		shown = reads.get("show")
		if shown is None or not shown.ok:
			raise StepFailedError(f"`systemctl show {unit}` failed (exit {shown.exit_code if shown is not None else 'none'})")
		view = UnitView.parse(unit, shown.output)
		self.__state.view = view
		status = reads.get("status")
		if status is None or status.exit_code not in STATUS_OK_EXITS:
			lines = Text.lines(status.output) if status is not None else []
			raise StepFailedError(f"`systemctl status {unit}` failed (exit {status.exit_code if status is not None else 'none'}): {' | '.join(lines[-3:]) or 'no output'}")
		journal = reads.get("journal")
		enabled = reads.get("enabled")
		self.__state.enabled = Text.last(enabled.output) if enabled is not None else ""
		ctx.out(f"== {unit}: {view.state}, {self.__state.enabled or 'enablement unknown'} ==")
		ctx.out("\n".join(Text.lines(status.output)))
		ctx.out(f"== journal of {unit} (last {self.__log_lines} lines) ==")
		ctx.out("\n".join(Text.lines(journal.output) if journal is not None else []) or "(no journal lines; the login user may not read the journal)")

	def __choose_action(self, ctx: TaskContext, preset: str | None) -> None:
		"""Keeps the `action` parameter when it was given, else asks once the status is shown; an SSH unit is only offered the reload."""
		view = self.__state.view
		assert view is not None
		options = [Choice("inspect", "Inspect only", "Nothing more; the status and the journal are shown above")]
		if not UnitGuard.is_ssh(view.names):
			options.append(Choice("restart", "Restart", "Stop and start the service, then check that it is active"))
		options.append(Choice("reload", "Reload", "Re-read the configuration without stopping the service"))
		question = f"What to do with {view.unit} ({view.state}, {self.__state.enabled or 'enablement unknown'})?"
		self.__state.action = ListPicker.one(ctx, "action", preset, options, question=question, title=self.title, default="inspect")

	def __guard(self, ctx: TaskContext, view: UnitView, action: str) -> None:
		ssh = UnitGuard.is_ssh(view.names)
		if action == "restart" and ssh:
			raise RefusedError(
				f"{view.unit} is the SSH service: restarting it would cut this tab's own session. Use action=reload for it (sshd -t checks the configuration first); nothing was changed"
			)
		if action == "reload" and not view.can_reload:
			raise RefusedError(f"{view.unit} does not support reload (CanReload=no); use action=restart; nothing was changed")
		if action == "reload" and view.active != "active":
			raise RefusedError(f"{view.unit} is {view.state}, so there is nothing to reload; use action=restart; nothing was changed")
		if ssh:
			test = ctx.run(ServiceCommands.sshd_test())
			if not test.ok:
				reason = "sshd was not found" if test.exit_code == NOT_FOUND else f"sshd -t rejected the configuration: {' | '.join(Text.lines(test.output)[-3:]) or 'no output'}"
				raise RefusedError(f"{reason}; the reload of {view.unit} was blocked; nothing was changed")

	def __dependents(self, ctx: TaskContext, unit: str) -> list[str]:
		result = ctx.run(ServiceCommands.dependents(unit))
		if not result.ok:
			return []
		lines = Text.lines(result.output, DEPENDENT_LINES)
		ctx.out(f"== units that depend on {unit} (first {DEPENDENT_LINES} lines) ==")
		ctx.out("\n".join(lines))
		return lines

	def __dependents_note(self) -> str:
		unit = self.__state.view.unit if self.__state.view else ""
		names = {name for line in self.__state.dependents for name in UNIT_NAME.findall(line) if name.endswith(".service") and name != unit}
		if not self.__state.dependents:
			return "services that depend on it: unknown (the dependencies could not be read)"
		return f"services that depend on it: {len(names)} (list in the run log)"


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(ServicesTask()))


# endregion

if __name__ == "__main__":
	main()
