"""The one flow every built-in script runs: tab check, host probe, parameters, privilege, dry run, confirm, apply, verify,
summary."""

# region Imports

# Python native packages
import dataclasses
import sys
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from enum import IntEnum, StrEnum
from typing import TYPE_CHECKING, ClassVar, Protocol

# Local packages
from .batch import BatchRead
from .command import Command, PrivilegeMode
from .errors import ApiVersionError, CancelledError, RefusedError, StepFailedError, SysadminError, TimeLimitError
from .facts import DistroFamily, HostFacts, HostProbe, TabFacts
from .formatting import Redactor, Table
from .output import tail
from .params import Params, ParamSet, ParamSpec
from .plan import Plan, PlannedStep, StepResult, StepStatus
from .privilege import Privilege
from .protocols import DIALOG_LIMITS, CommandResult, NullReporter, Remote, Reporter, ResultRow, ResultSection, ResultStatus, RunResult, SecretRef, Ui
from .validators import TerminalText

if TYPE_CHECKING:
	from .plan import Step

# endregion

# region Globals

# The script host stops a run after one hour, prompts included; the runner stops starting commands before that.
TOTAL_BUDGET_S = 3300
MIN_COMMAND_S = 5
LOG_COMMAND_CHARS = 160
OUTPUT_TAIL_LINES = 20
# Characters a typed-confirmation phrase escapes so the regex means the same to Python and to Transitus.
_REGEX_META = frozenset("\\.+*?()|[]{}^$#&-~")

# endregion


# region Enums


class ExitCode(IntEnum):
	"""0: done, nothing to do, cancelled or stopped at a declined step; 1: a step failed; 2: refused before or instead of changing anything; 3: the user declined the plan
	or the typed phrase, so nothing was changed."""

	OK = 0
	FAILED = 1
	REFUSED = 2
	DECLINED = 3

	@classmethod
	def _missing_(cls, value: object) -> "ExitCode":
		return cls.FAILED

	def __str__(self) -> str:
		return str(self.value)


class Outcome(StrEnum):
	"""How a run ended, as the summary prints it. The text is part of the summary and the result, so a member compares equal to it. A step that
	was declined ends the run with its own text (`RunReport.outcome` is then a plain string)."""

	NOT_STARTED = "not started"
	APPLIED = "applied"
	NOTHING_TO_DO = "nothing to do"
	DRY_RUN_ONLY = "dry run only, nothing was changed"
	DECLINED = "declined, nothing was changed"
	REPORT_ONLY = "report only, nothing was changed"
	REFUSED = "refused"
	REFUSED_UNCHANGED = "refused, nothing more was changed"
	CANCELLED = "cancelled, nothing more was changed"
	TIME_LIMIT = "stopped at a time limit"
	FAILED = "failed"

	@classmethod
	def _missing_(cls, value: object) -> "Outcome | None":
		if isinstance(value, str):
			for outcome in cls:
				if outcome.value == value.strip().lower():
					return outcome
		return None

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


class ConfirmPhrase:
	"""The typed confirmation of a destructive change: the dialog text that ends in what to type, and the field's pattern that accepts
	only the phrase itself."""

	@staticmethod
	def pattern(phrase: str) -> str:
		"""The anchored regex of `phrase`, escaped so it means the same to Python and to Transitus."""
		return "^" + "".join("\\" + char if char in _REGEX_META else char for char in phrase) + "$"

	@staticmethod
	def dialog(parts: Sequence[str], phrase: str | None = None) -> str:
		"""`parts` as paragraphs, cut to the dialog limit, then the line that names `phrase` (never cut)."""
		tail = f"\n\nType {phrase} to go ahead." if phrase else ""
		return TerminalText.clean("\n\n".join(parts), DIALOG_LIMITS.message - len(tail)) + tail


class Binding(Protocol):
	"""A connection to Transitus: the bound tab, the dialogs and the strings to keep out of the log."""

	@property
	def remote(self) -> Remote: ...

	@property
	def ui(self) -> Ui: ...

	@property
	def redactor(self) -> Redactor: ...

	@property
	def reporter(self) -> Reporter: ...

	def close(self) -> None: ...


class GuardedRemote:
	"""The `Remote` every task command goes through. It refuses a mutating command before the plan is confirmed, checks the
	tab again before each mutating command, gets sudo before a root command, caps timeouts to the run's budget, logs one line
	per command and, after a command times out, sends Ctrl-C once and types nothing more into the tab."""

	def __init__(self, remote: Remote, ui: Ui, baseline: TabFacts, *, mutating_task: bool, clock: Callable[[], float], deadline: float, say: Callable[[str], None]) -> None:
		self.__remote = remote
		self.__ui = ui
		self.__baseline = baseline
		self.__mutating_task = mutating_task
		self.__clock = clock
		self.__deadline = deadline
		self.__say = say
		self.__privilege: Privilege | None = None
		self.__mutations_allowed = False
		self.__tainted = False

	@property
	def tainted(self) -> bool:
		"""Whether a command timed out, so nothing more is typed into the tab."""
		return self.__tainted

	def attach(self, privilege: Privilege) -> None:
		self.__privilege = privilege

	def allow_mutations(self) -> None:
		self.__mutations_allowed = True

	def run(self, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE, secret: SecretRef | None = None, secret_prompt: str | None = None) -> CommandResult:
		if self.__tainted:
			raise TimeLimitError("an earlier command did not finish, so nothing more is typed into the tab")
		if command.mutates and not self.__mutations_allowed:
			raise RefusedError(f"`{command.head}` changes the host, but the plan is not confirmed; nothing was changed")
		if command.mutates:
			self.check_tab()
		# The privilege decides how a command is rendered, not the caller.
		mode = PrivilegeMode.NONE
		if command.needs_root:
			if self.__privilege is None:
				raise RefusedError(f"`{command.head}` needs root before the host was probed")
			self.__privilege.before_root_command(self, self.__ui)
			mode = self.__privilege.mode
		started = self.__clock()
		remaining = int(self.__deadline - started)
		if remaining < MIN_COMMAND_S:
			raise TimeLimitError(f"the run's time budget is used up before `{self.__head(command)}`")
		capped = remaining < command.timeout_s
		sent = dataclasses.replace(command, timeout_s=remaining) if capped else command
		result = self.__remote.run(sent, mode=mode, secret=secret, secret_prompt=secret_prompt)
		if command.needs_root and result.ok and self.__privilege is not None:
			self.__privilege.root_command_worked(started)
		self.__say(f"{self.__verdict(result)} {'(root) ' if command.needs_root else ''}{self.__shown(command)}")
		if result.timed_out:
			self.__tainted = True
			interrupted = self.__remote.interrupt()
			budget = " (the rest of the run's time budget)" if capped else ""
			sent_keys = "Ctrl-C was sent to the tab" if interrupted else "Ctrl-C could not be sent; press it in the tab"
			raise TimeLimitError(f"`{self.__head(command)}` did not finish within {sent.timeout_s} s{budget}; {sent_keys}")
		return result

	def interrupt(self) -> bool:
		return self.__remote.interrupt()

	def tab_facts(self) -> TabFacts:
		return self.__remote.tab_facts()

	def check_tab(self) -> TabFacts:
		"""The tab again; refused when it is no longer a connected SSH terminal tab of the same session."""
		facts = self.__remote.tab_facts()
		problem = facts.problem(mutating=self.__mutating_task)
		if problem is None and not facts.same_target(self.__baseline):
			problem = f"tab {facts.tab} no longer shows the session it showed when the run started"
		if problem is not None:
			raise RefusedError(f"{problem}; stopped before the next change")
		return facts

	@staticmethod
	def __verdict(result: CommandResult) -> str:
		if result.timed_out:
			return "timed out"
		if result.ok:
			return "ok"
		return f"failed (exit {result.exit_code if result.exit_code is not None else '?'})"

	@staticmethod
	def __shown(command: Command) -> str:
		return TerminalText.clean(BatchRead.describe(command) or command.display(), LOG_COMMAND_CHARS)

	@staticmethod
	def __head(command: Command) -> str:
		return BatchRead.head_of(command) or command.head


class TaskContext:
	"""What a task's steps work with. `run` goes through the guarded remote; `out` writes a line to the run log."""

	def __init__(
		self,
		remote: GuardedRemote,
		ui: Ui,
		facts: HostFacts,
		privilege: Privilege,
		params: Params,
		clock: Callable[[], float],
		out: Callable[[str], None],
		progress: Callable[[float | None, str | None], None] | None = None,
	) -> None:
		self.__remote = remote
		self.__ui = ui
		self.__facts = facts
		self.__privilege = privilege
		self.__params = params
		self.__clock = clock
		self.__out = out
		self.__progress = progress

	@property
	def remote(self) -> GuardedRemote:
		return self.__remote

	@property
	def ui(self) -> Ui:
		return self.__ui

	@property
	def facts(self) -> HostFacts:
		return self.__facts

	@property
	def privilege(self) -> Privilege:
		return self.__privilege

	@property
	def params(self) -> Params:
		return self.__params

	@property
	def clock(self) -> Callable[[], float]:
		return self.__clock

	def out(self, text: str) -> None:
		self.__out(text)

	def progress(self, fraction: float | None = None, message: str | None = None) -> None:
		"""Tells Transitus how far a long step is: `fraction` from 0 to 1 (clamped), or None while that is not known, and what is going on.
		The runner reports its own phases and steps already; call this inside a long probe or apply step. The same report twice in a row
		is sent once."""
		if self.__progress is not None:
			self.__progress(fraction, message)

	def run(self, command: Command) -> CommandResult:
		return self.__remote.run(command, secret=command.secret, secret_prompt=command.secret_prompt)

	def output_of(self, command: Command) -> str:
		"""The output of a command that must succeed; `StepFailedError` otherwise."""
		result = self.run(command)
		if not result.ok:
			raise StepFailedError(f"`{command.head}` failed (exit {result.exit_code})")
		return result.output


class RunReport:
	"""What the summary shows: step results, before/after notes, reboot, next manual actions, limits and timing. `add_row` and
	`add_section` add to the structured result Transitus shows (`to_result`); the printed summary is unchanged.

	A good result is short: the summary says how the run ended (`add_summary` adds the one line that sums up what was found),
	the rows are the few facts the user acts on (a before and after pair is one `before -> after` row), the sections hold what
	does not fit a row, the most important first, and nothing is said twice. `notes` are for the console only; `result_note`
	adds text that appears nowhere else in the result."""

	# The result status of each outcome the runner sets; anything else reads as information.
	__STATUS_BY_OUTCOME: ClassVar[dict[str, ResultStatus]] = {
		Outcome.APPLIED: ResultStatus.SUCCESS,
		Outcome.NOTHING_TO_DO: ResultStatus.SUCCESS,
		Outcome.DRY_RUN_ONLY: ResultStatus.INFO,
		Outcome.DECLINED: ResultStatus.INFO,
		Outcome.REPORT_ONLY: ResultStatus.INFO,
		Outcome.REFUSED: ResultStatus.WARNING,
		Outcome.REFUSED_UNCHANGED: ResultStatus.WARNING,
		Outcome.CANCELLED: ResultStatus.WARNING,
		Outcome.TIME_LIMIT: ResultStatus.WARNING,
		Outcome.FAILED: ResultStatus.ERROR,
	}

	def __init__(self, title: str, started: float, *, mutating: bool = False) -> None:
		self.title = title
		self.started = started
		self.mutating = mutating
		self.outcome: Outcome | str = Outcome.NOT_STARTED
		self.host: str | None = None
		self.notes: list[str] = []
		self.result_notes: list[str] = []
		self.next_actions: list[str] = []
		self.reboot_needed = False
		self.limit: str | None = None
		self.error: str | None = None
		# Set by a task whose status follows its findings rather than how the run ended (a read-only report).
		self.status_override: ResultStatus | None = None
		self.__results: dict[int, StepResult] = {}
		self.__planned: tuple[PlannedStep, ...] = ()
		self.__summary: list[str] = []
		self.__rows: list[ResultRow] = []
		self.__sections: list[ResultSection] = []

	@property
	def results(self) -> list[StepResult]:
		"""One result per planned step, in plan order; steps never reached are NOT_RUN."""
		return [self.__results.get(index) or StepResult(planned.step.title, StepStatus.NOT_RUN) for index, planned in enumerate(self.__planned)]

	@property
	def succeeded(self) -> bool:
		"""The run ended with its changes applied or with nothing to change."""
		return self.outcome in (Outcome.APPLIED, Outcome.NOTHING_TO_DO)

	@property
	def applied(self) -> int:
		return sum(1 for result in self.results if result.status is StepStatus.APPLIED)

	def use_plan(self, plan: Plan) -> None:
		self.__planned = plan.planned

	def set_result(self, step: "Step", status: StepStatus, detail: str = "", seconds: float = 0.0) -> None:
		for index, planned in enumerate(self.__planned):
			if planned.step is step:
				self.__results[index] = StepResult(planned.step.title, status, detail, seconds)
				return

	def mark_remaining(self, status: StepStatus) -> None:
		"""Gives every pending step without a result `status`."""
		for index, planned in enumerate(self.__planned):
			if not planned.satisfied and index not in self.__results:
				self.__results[index] = StepResult(planned.step.title, status)

	@property
	def __pending(self) -> int:
		return sum(1 for planned in self.__planned if not planned.satisfied)

	def result_note(self, text: str) -> None:
		"""A note for the console summary that the result Transitus shows carries too. Plain `notes` stay on the console, so use this
		only for text that appears nowhere else in the result."""
		self.notes.append(text)
		self.result_notes.append(text)

	def add_summary(self, line: str) -> None:
		"""Adds a line to the summary of the result Transitus shows, after the outcome; the printed summary is unchanged."""
		self.__summary.append(line)

	def add_row(self, label: str, value: object) -> None:
		"""Adds a label and value to the table of the result Transitus shows, after the runner's own rows."""
		self.__rows.append(ResultRow(label, str(value)))

	def add_change_row(self, label: str, before: object, after: object | None) -> None:
		"""Adds one row for a before and after pair, `before -> after`; only `before` while there is no after value."""
		self.add_row(label, before if after is None else f"{before} -> {after}")

	def add_section(self, title: str, text: str | None = None, *, rows: Sequence[ResultRow | tuple[str, str]] = (), monospace: bool = False) -> None:
		"""Adds a titled block to the result Transitus shows, before the runner's own sections (Steps, Notes, Next actions). Keep texts short; `monospace` suits command output."""
		self.__sections.append(ResultSection(title, text, tuple(row if isinstance(row, ResultRow) else ResultRow(*row) for row in rows), monospace))

	def render(self, ended: float) -> str:
		lines = [f"== Summary: {self.title} ==", f"Outcome: {self.outcome}"]
		if self.error:
			lines.append(f"Reason: {self.error}")
		if self.limit:
			lines.append(self.__limit_line())
		if self.__planned:
			lines.append(self.__steps_table().render())
		lines += self.notes
		if self.reboot_needed:
			lines.append("Reboot needed: yes")
		lines += [f"Next: {action}" for action in self.next_actions]
		lines.append(f"Took {self.__took(ended)}")
		return "\n".join(lines)

	def to_result(self) -> RunResult:
		"""The structured result for Transitus: the status from the outcome (or `status_override`), the summary, the runner's rows
		then the task's, and the task's sections then the runner's. Steps show for a changing task, or when a step failed."""
		summary = [f"{self.title}: {self.outcome}"]
		if self.error:
			summary.append(f"Reason: {self.error}")
		if self.limit:
			summary.append(self.__limit_line())
		summary += self.__summary
		rows: list[ResultRow] = []
		if self.host:
			rows.append(ResultRow("Host", self.host))
		if self.mutating and self.__pending:
			rows.append(ResultRow("Changes applied", f"{self.applied} of {self.__pending}"))
		if self.reboot_needed:
			rows.append(ResultRow("Reboot needed", "yes"))
		sections: list[ResultSection] = []
		if self.__planned and (self.mutating or any(result.status is StepStatus.FAILED for result in self.results)):
			sections.append(ResultSection("Steps", self.__steps_table().render(), monospace=True))
		if self.result_notes:
			sections.append(ResultSection("Notes", "\n".join(self.result_notes)))
		if self.next_actions:
			sections.append(ResultSection("Next actions", "\n".join(self.next_actions)))
		status = self.status_override or self.__STATUS_BY_OUTCOME.get(self.outcome, ResultStatus.INFO)
		return RunResult(status, "\n".join(summary), (*rows, *self.__rows), (*self.__sections, *sections))

	def __limit_line(self) -> str:
		return f"Limit reached, {self.applied} of {self.__pending} changes applied: {self.limit}"

	def __steps_table(self) -> Table:
		table = Table(["#", "Step", "Result", "Detail", "Time"])
		for number, result in enumerate(self.results, 1):
			table.add(number, result.title, result.status, result.detail, f"{result.seconds:.0f} s" if result.seconds else "")
		return table

	def __took(self, ended: float) -> str:
		seconds = max(0, int(ended - self.started))
		return f"{seconds // 60} min {seconds % 60} s"


class SysadminTask(ABC):
	"""A built-in script's task. Describe the parameters, probe the host into attributes of the task, and return a `Plan`;
	the runner does the rest. `mutating` tasks need a confirmed plan; read-only tasks return an empty plan and report in
	`post_summary`."""

	slug: str = ""
	title: str = ""
	mutating: bool = False
	supported_families: frozenset[DistroFamily] = frozenset({DistroFamily.RHEL, DistroFamily.DEBIAN, DistroFamily.SUSE})
	probe_needs_root: bool = False

	def parameter_spec(self) -> list[ParamSpec]:
		return []

	def probe(self, ctx: TaskContext) -> None:
		"""Reads the host into attributes of the task (read-only commands only); runs before `build_plan`."""

	@abstractmethod
	def build_plan(self, ctx: TaskContext) -> Plan: ...

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		"""Adds before/after numbers, `reboot_needed` and next manual actions; runs after success, failure and cancel."""


class SysadminRunner:
	"""Runs a task: `sys.exit(SysadminRunner().run(MyTask()))`. Exit codes are `ExitCode`.

	The parameters are the `argv` words (`name=value`) when given; else the run's arguments the runner passed (`Run.args` of the client);
	else, for a script Transitus did not start, the words of `sys.argv[1:]`."""

	def __init__(
		self,
		binding: Binding | None = None,
		*,
		argv: Sequence[str] | None = None,
		clock: Callable[[], float] = time.monotonic,
		out: Callable[[str], None] | None = None,
		budget_s: float = TOTAL_BUDGET_S,
	) -> None:
		self.__binding = binding
		self.__argv = None if argv is None else list(argv)
		self.__clock = clock
		self.__write = out or self.__print
		self.__budget_s = budget_s
		self.__redactor = Redactor()

	def run(self, task: SysadminTask) -> ExitCode:
		started = self.__clock()
		report = RunReport(task.title or task.slug, started, mutating=task.mutating)
		state = _RunState()
		code = ExitCode.FAILED
		try:
			state.binding = self.__binding or self.__connect()
			self.__redactor = state.binding.redactor
			state.progress = _Progress(state.binding.reporter)
			code = self.__flow(task, report, state, started)
		except RefusedError as error:
			code = self.__ended(report, Outcome.REFUSED_UNCHANGED, error, ExitCode.REFUSED)
		except ApiVersionError as error:
			code = self.__ended(report, Outcome.REFUSED, error, ExitCode.REFUSED)
		except CancelledError as error:
			code = self.__ended(report, Outcome.CANCELLED, error, ExitCode.OK)
		except TimeLimitError as error:
			report.limit = self.__text(error)
			code = self.__ended(report, Outcome.TIME_LIMIT, None, ExitCode.FAILED)
		except StepFailedError as error:
			code = self.__ended(report, Outcome.FAILED, error, ExitCode.FAILED)
		except Exception as error:
			# A bug: the summary still runs (finally), then the traceback ends the script with exit code 1.
			self.__ended(report, Outcome.FAILED, f"unexpected {type(error).__name__}: {self.__text(error)}", ExitCode.FAILED)
			raise
		finally:
			self.__finish(task, report, state)
		return code

	def __flow(self, task: SysadminTask, report: RunReport, state: "_RunState", started: float) -> ExitCode:
		assert state.binding is not None
		remote, ui = state.binding.remote, state.binding.ui
		self.__say(f"== {task.title or task.slug} ==")
		state.progress.report(None, "Checking the tab")
		tab = remote.tab_facts()
		problem = tab.problem(mutating=task.mutating)
		if problem is not None:
			raise RefusedError(problem)
		params = self.__params(ParamSet(task.parameter_spec()))
		guarded = GuardedRemote(remote, ui, tab, mutating_task=task.mutating, clock=self.__clock, deadline=started + self.__budget_s, say=self.__say)
		state.guarded = guarded
		state.progress.report(None, "Probing the host")
		facts = HostProbe.run(guarded)
		self.__say(f"Host: {facts.pretty_name or facts.distro_id or 'unknown'} ({facts.family}), kernel {facts.kernel}, user {facts.user}, shell {facts.shell or 'unknown'}")
		report.host = f"{facts.pretty_name or facts.distro_id or 'unknown'} ({facts.family})"
		self.__check_host(task, facts)
		state.progress.report(None, "Planning (dry run)")
		privilege = Privilege(facts, self.__clock)
		state.privilege = privilege
		guarded.attach(privilege)
		ctx = TaskContext(guarded, ui, facts, privilege, params, self.__clock, self.__say, state.progress.report)
		state.ctx = ctx
		if task.probe_needs_root:
			privilege.ensure(guarded, ui)
		task.probe(ctx)
		plan = task.build_plan(ctx)
		self.__dry_run(plan, ctx)
		report.use_plan(plan)
		for planned in plan.planned:
			if planned.satisfied:
				report.set_result(planned.step, StepStatus.SKIPPED, "already done")
		pending = plan.pending
		if not pending:
			report.outcome = Outcome.NOTHING_TO_DO
			return ExitCode.OK
		if not task.mutating:
			raise RefusedError("a read-only task planned changes; nothing was changed")
		if params.dry_run_only:
			report.outcome = Outcome.DRY_RUN_ONLY
			report.mark_remaining(StepStatus.NOT_RUN)
			return ExitCode.OK
		state.progress.report(None, "Waiting for your confirmation")
		if not self.__confirmed(task, plan, ctx):
			report.outcome = Outcome.DECLINED
			report.mark_remaining(StepStatus.DECLINED)
			return ExitCode.DECLINED
		guarded.allow_mutations()
		if any(planned.step.needs_root for planned in pending):
			privilege.ensure(guarded, ui)
		return self.__apply(task, pending, ctx, report)

	def __check_host(self, task: SysadminTask, facts: HostFacts) -> None:
		problem = facts.shell_problem(mutating=task.mutating)
		if problem is not None:
			raise RefusedError(problem)
		if facts.family in task.supported_families:
			return
		if not task.mutating and facts.family is DistroFamily.UNKNOWN:
			self.__say(f"Note: {facts.distro_id or 'this distribution'} is not one this script knows; results may be incomplete")
			return
		supported = ", ".join(sorted(str(family) for family in task.supported_families))
		raise RefusedError(f"{TerminalText.preview(facts.pretty_name or facts.distro_id or 'this host')} ({facts.family}) is not supported by this script (supported: {supported})")

	def __dry_run(self, plan: Plan, ctx: TaskContext) -> None:
		for step in plan.steps:
			satisfied = step.check(ctx)
			preview: list[str] = []
			if not satisfied:
				for command in step.preview(ctx):
					if command.mutates:
						raise RefusedError(f"step `{step.title}`: its preview `{command.head}` would change the host; nothing was changed")
					if command.secret is not None:
						raise RefusedError(f"step `{step.title}`: its preview `{command.head}` needs a secret, but a dry run is unattended; nothing was changed")
					result = ctx.run(command)
					if not result.ok:
						raise StepFailedError(f"dry run of `{step.title}`: `{command.head}` failed (exit {result.exit_code}): {tail(result.output)}")
					preview += result.output.splitlines()[-OUTPUT_TAIL_LINES:]
			plan.record(PlannedStep(step, satisfied, step.expected(ctx), tuple(preview)))
		if plan.steps:
			self.__say("Plan (dry run):")
			self.__say(plan.table())
		for planned in plan.pending:
			if planned.preview:
				self.__say(f"-- dry run of {planned.step.title}:")
				self.__say("\n".join(planned.preview))
		for note in plan.notes:
			self.__say(f"Note: {note}")

	def __confirmed(self, task: SysadminTask, plan: Plan, ctx: TaskContext) -> bool:
		"""One dialog for the plan. The question of a first step with `separate_confirm` joins it, and so does the typed phrase of the first
		destructive step (the dialog is then a text field); only a destructive step with another phrase asks its own short typed dialog."""
		title = task.title or task.slug
		phrases: dict[str, Step] = {}
		for planned in plan.pending:
			if not planned.step.destructive:
				continue
			phrase = planned.step.confirm_phrase(ctx)
			if not phrase or TerminalText.unsafe_char(phrase) is not None:
				raise RefusedError(f"step `{planned.step.title}` is destructive but names nothing to type to confirm it")
			phrases.setdefault(phrase, planned.step)
		parts = [plan.dialog_text()]
		first = plan.pending[0].step if plan.pending else None
		if first is not None and first.separate_confirm is not None:
			parts.append(first.separate_confirm)
		if not phrases:
			return ctx.ui.confirm(ConfirmPhrase.dialog(parts), title=title, danger=plan.destructive)
		for index, phrase in enumerate(phrases):
			question = ConfirmPhrase.dialog(parts, phrase) if index == 0 else ConfirmPhrase.dialog([f"{phrases[phrase].title}:"], phrase)
			if ctx.ui.text(question, title=title, pattern=ConfirmPhrase.pattern(phrase)) != phrase:
				return False
		return True

	def __apply(self, task: SysadminTask, pending: Sequence[PlannedStep], ctx: TaskContext, report: RunReport) -> ExitCode:
		title = task.title or task.slug
		for number, planned in enumerate(pending, 1):
			step = planned.step
			# The first step's own question was part of the plan dialog.
			if number > 1 and step.separate_confirm is not None and not ctx.ui.confirm(step.separate_confirm, title=title):
				report.set_result(step, StepStatus.DECLINED, "declined")
				report.mark_remaining(StepStatus.NOT_RUN)
				report.outcome = f"stopped: `{step.title}` was declined"
				return ExitCode.OK
			label = f"Step {number} of {len(pending)}: {step.title}"
			ctx.progress((number - 1) / len(pending), label)
			self.__say(f"-- {step.title}")
			begun = self.__clock()
			try:
				for command in step.apply(ctx):
					result = ctx.run(command)
					if not result.ok:
						raise StepFailedError(f"`{command.head}` failed (exit {result.exit_code}): {tail(result.output)}")
				if not step.verify(ctx):
					raise StepFailedError("the check after the change did not pass")
			except Exception as error:
				report.set_result(step, StepStatus.FAILED, self.__text(error), self.__clock() - begun)
				report.mark_remaining(StepStatus.NOT_RUN)
				raise
			report.set_result(step, StepStatus.APPLIED, planned.expected, self.__clock() - begun)
			ctx.progress(number / len(pending), label)
		report.outcome = Outcome.APPLIED
		return ExitCode.OK

	def __finish(self, task: SysadminTask, report: RunReport, state: "_RunState") -> None:
		try:
			if state.ctx is not None:
				state.progress.report(None, "Checking the result")
				task.post_summary(state.ctx, report)
		except SysadminError as error:
			report.result_note(f"Could not collect the after-state: {self.__text(error)}")
		finally:
			self.__release_and_report(report, state)

	def __release_and_report(self, report: RunReport, state: "_RunState") -> None:
		if state.privilege is not None and state.guarded is not None and state.privilege.created_cache:
			if state.privilege.release(state.guarded):
				report.notes.append("sudo: the cached credentials of this run were dropped (sudo -k)")
			else:
				report.next_actions.append("run `sudo -k` in the tab to drop the sudo credentials this run cached")
		report.mark_remaining(StepStatus.NOT_RUN)
		ended = self.__clock()
		self.__say(report.render(ended))
		if state.binding is not None:
			state.progress.close()
			note = state.binding.reporter.result(report.to_result())
			if note:
				self.__say(f"Note: {note}")
			try:
				state.binding.close()
			except OSError as error:
				self.__say(f"Note: closing the connection failed: {self.__text(error)}")

	def __ended(self, report: RunReport, outcome: Outcome, error: BaseException | str | None, code: ExitCode) -> ExitCode:
		report.outcome = outcome
		if error is not None:
			report.error = error if isinstance(error, str) else self.__text(error)
		return code

	def __connect(self) -> Binding:
		from ._binding import SdkBinding

		return SdkBinding.connect()

	def __params(self, specs: ParamSet) -> Params:
		if self.__argv is not None:
			return specs.parse(self.__argv)
		from ._binding import SdkArgs

		supplied = SdkArgs.texts()
		return specs.parse(sys.argv[1:]) if supplied is None else specs.parse_args(supplied)

	def __say(self, text: str) -> None:
		self.__write(self.__redactor.redact(text))

	def __text(self, error: BaseException) -> str:
		return TerminalText.clean(self.__redactor.redact(str(error)), 1000)

	@staticmethod
	def __print(text: str) -> None:
		print(text, flush=True)


class _Progress:
	"""The progress of one run: a fraction is clamped to 0..1, a report equal to the one before is not sent again, and nothing is sent
	after `close`."""

	def __init__(self, reporter: Reporter) -> None:
		self.__reporter = reporter
		self.__last: tuple[float | None, str | None] | None = None
		self.__closed = False

	def report(self, fraction: float | None = None, message: str | None = None) -> None:
		if fraction is not None:
			fraction = min(1.0, max(0.0, fraction))
		update = (fraction, message)
		if self.__closed or update == self.__last:
			return
		self.__last = update
		self.__reporter.progress(fraction, message)

	def close(self) -> None:
		self.__closed = True


class _RunState:
	"""What one `run` has set up so far, for the `finally` part."""

	def __init__(self) -> None:
		self.binding: Binding | None = None
		self.guarded: GuardedRemote | None = None
		self.privilege: Privilege | None = None
		self.ctx: TaskContext | None = None
		self.progress = _Progress(NullReporter())


# endregion
