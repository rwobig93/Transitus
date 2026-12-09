# region Imports

# Python native packages
import unittest
from collections.abc import Sequence

# Local packages
from transitus_sysadmin import (
	CancelledError,
	Command,
	CommandResult,
	DistroFamily,
	ExitCode,
	Outcome,
	ParamSpec,
	ParamType,
	Plan,
	ResultRow,
	ResultSection,
	ResultStatus,
	RunReport,
	RunResult,
	Step,
	StepFailedError,
	StepStatus,
	SysadminRunner,
	SysadminTask,
	TabFacts,
	TaskContext,
	TimeLimitError,
)
from transitus_sysadmin.plan import PlannedStep
from transitus_sysadmin.testing import FakeReporter, ResultReview
from transitus_sysadmin.testing import Harness as FakeHarness

from ._stubs import SENTINEL, SSH_TAB, Events, StubBinding, StubRemote, StubUi, probe_output

# endregion

# region Globals

OK = CommandResult(0, "")
FAILED = CommandResult(3, "error: disk full\nmore detail")
DENIED = CommandResult(1, "")

# endregion


# region Classes


class Clock:
	def __init__(self, step: float = 0.0) -> None:
		self.now = 0.0
		self.step = step

	def __call__(self) -> float:
		self.now += self.step
		return self.now


class FileStep(Step):
	"""Writes one file; `name` keeps the commands of several steps apart."""

	def __init__(self, name: str, *, satisfied: bool = False, destructive: bool = False, phrase: str = "", separate: str | None = None, verified: bool = True) -> None:
		self.name = name
		self.title = f"write {name}"
		self.satisfied = satisfied
		self.destructive = destructive
		self.phrase = phrase
		self.separate_confirm = separate
		self.verified = verified
		self.applied = False

	def check(self, ctx: TaskContext) -> bool:
		return self.satisfied

	def preview(self, ctx: TaskContext) -> list[Command]:
		return [Command.argv("cat", f"/etc/{self.name}", mutates=False)]

	def apply(self, ctx: TaskContext) -> list[Command]:
		self.applied = True
		return [Command.write_file(f"/etc/{self.name}", ["managed"], "0644")]

	def verify(self, ctx: TaskContext) -> bool:
		return self.verified

	def expected(self, ctx: TaskContext) -> str:
		return f"/etc/{self.name} managed"

	def confirm_phrase(self, ctx: TaskContext) -> str:
		return self.phrase


class SampleTask(SysadminTask):
	slug = "sample"
	title = "Sample task"
	mutating = True

	def __init__(self, steps: Sequence[Step], *, params: Sequence[ParamSpec] = (), families: frozenset[DistroFamily] | None = None) -> None:
		self.steps = list(steps)
		self.params = list(params)
		if families is not None:
			self.supported_families = families
		self.summarised: RunReport | None = None

	def parameter_spec(self) -> list[ParamSpec]:
		return self.params

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan(self.steps)

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		self.summarised = report
		report.notes.append("After: everything managed")


class ReportTask(SysadminTask):
	slug = "report"
	title = "Report"
	mutating = False

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan([])

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		ctx.out(f"family {ctx.facts.family}")


class Harness:
	"""One runner over stub tab and dialogs, with the log it printed."""

	def __init__(
		self,
		rules: Sequence[tuple[str, CommandResult]] = (),
		*,
		confirms: Sequence[bool] = (),
		texts: Sequence[str | None] = (),
		secrets: Sequence[bool] = (),
		probe: str | None = None,
		tabs: Sequence[TabFacts] = (SSH_TAB,),
		argv: Sequence[str] = (),
		clock: Clock | None = None,
		budget_s: float = 3300,
	) -> None:
		self.events = Events()
		default_rules = [(r"^cat /etc/", OK), (r"^sh -c 'umask 077", OK), (r"^sudo -n true$", OK), (r"^sudo -k$", OK)]
		self.remote = StubRemote([*rules, *default_rules], probe=probe, tabs=tabs, events=self.events)
		self.ui = StubUi(confirms=confirms, texts=texts, secrets=secrets, events=self.events)
		self.binding = StubBinding(self.remote, self.ui)
		self.log: list[str] = []
		self.runner = SysadminRunner(self.binding, argv=list(argv), clock=clock or Clock(), out=self.log.append, budget_s=budget_s)

	def run(self, task: SysadminTask) -> ExitCode:
		return self.runner.run(task)

	@property
	def text(self) -> str:
		return "\n".join(self.log)

	def mutating(self) -> list[Command]:
		return [call.command for call in self.remote.calls if call.command.mutates]

	def assert_pure_before_confirm(self, test: unittest.TestCase) -> None:
		for kind, detail in self.events.entries:
			if kind in ("confirm", "text") and detail:
				return
			if kind == "run":
				test.assertFalse(detail.mutates, f"{detail.display()} ran before the plan was confirmed")


class RunnerTests(unittest.TestCase):
	def test_applies_after_confirm_and_nothing_mutates_before(self) -> None:
		harness = Harness(confirms=[True])
		first, second = FileStep("a"), FileStep("b")
		task = SampleTask([first, second])
		self.assertEqual(harness.run(task), ExitCode.OK)
		harness.assert_pure_before_confirm(self)
		self.assertEqual([command.words[4] for command in harness.mutating()], ["/etc/a", "/etc/b"])
		assert task.summarised is not None
		self.assertEqual([result.status for result in task.summarised.results], [StepStatus.APPLIED, StepStatus.APPLIED])
		self.assertIn("Outcome: applied", harness.text)
		self.assertIn("After: everything managed", harness.text)
		self.assertIn("ok (root) sh -c", harness.text)
		self.assertTrue(harness.binding.closed)

	def test_declined_confirm_applies_nothing(self) -> None:
		harness = Harness(confirms=[False])
		step = FileStep("a")
		self.assertEqual(harness.run(SampleTask([step])), ExitCode.DECLINED)
		self.assertEqual(harness.mutating(), [])
		self.assertFalse(step.applied)
		self.assertIn("declined", harness.text)
		self.assertNotIn("sudo -n true", [call.command.display() for call in harness.remote.calls])

	def test_first_failure_stops_the_rest(self) -> None:
		harness = Harness([(r"transitus-sh /etc/a ", FAILED)], confirms=[True])
		first, second = FileStep("a"), FileStep("b")
		task = SampleTask([first, second])
		self.assertEqual(harness.run(task), ExitCode.FAILED)
		self.assertFalse(second.applied)
		self.assertEqual(len(harness.mutating()), 1)
		assert task.summarised is not None
		self.assertEqual([result.status for result in task.summarised.results], [StepStatus.FAILED, StepStatus.NOT_RUN])
		self.assertIn("failed (exit 3)", harness.text)
		self.assertIn("disk full", harness.text)

	def test_a_failed_verification_stops_the_rest(self) -> None:
		harness = Harness(confirms=[True])
		second = FileStep("b")
		self.assertEqual(harness.run(SampleTask([FileStep("a", verified=False), second])), ExitCode.FAILED)
		self.assertFalse(second.applied)

	def test_a_tab_that_changes_mid_run_refuses_the_next_change(self) -> None:
		telnet = TabFacts(7, True, "terminal", "connected", "s-1", "Telnet")
		harness = Harness(confirms=[True], tabs=[SSH_TAB, SSH_TAB, telnet])
		first, second = FileStep("a"), FileStep("b")
		self.assertEqual(harness.run(SampleTask([first, second])), ExitCode.REFUSED)
		self.assertEqual([command.words[4] for command in harness.mutating()], ["/etc/a"])
		self.assertIn("not SSH", harness.text)

	def test_a_tab_showing_another_session_refuses_changes(self) -> None:
		other = TabFacts(7, True, "terminal", "connected", "s-2", "Ssh")
		harness = Harness(confirms=[True], tabs=[SSH_TAB, other])
		self.assertEqual(harness.run(SampleTask([FileStep("a")])), ExitCode.REFUSED)
		self.assertEqual(harness.mutating(), [])

	def test_a_wrong_tab_at_start_is_refused_before_any_command(self) -> None:
		for tab in (TabFacts(7, False), TabFacts(7, True, "remote_display", "connected", "s-1", "Rdp"), TabFacts(7, True, "terminal", "connected", None, None)):
			with self.subTest(tab=tab):
				harness = Harness(tabs=[tab])
				self.assertEqual(harness.run(SampleTask([FileStep("a")])), ExitCode.REFUSED)
				self.assertEqual(harness.remote.calls, [])

	def test_unsupported_distro_is_refused(self) -> None:
		harness = Harness(probe=probe_output('ID=arch\nNAME="Arch Linux"'))
		self.assertEqual(harness.run(SampleTask([FileStep("a")])), ExitCode.REFUSED)
		self.assertEqual(len(harness.remote.calls), 1)
		self.assertEqual(harness.ui.prompts, [])
		self.assertIn("not supported", harness.text)

	def test_a_family_outside_the_task_is_refused(self) -> None:
		harness = Harness()
		task = SampleTask([FileStep("a")], families=frozenset({DistroFamily.DEBIAN}))
		self.assertEqual(harness.run(task), ExitCode.REFUSED)

	def test_a_read_only_task_runs_on_an_unknown_distro(self) -> None:
		harness = Harness(probe=probe_output("ID=arch"))
		self.assertEqual(harness.run(ReportTask()), ExitCode.OK)
		self.assertIn("family unknown", harness.text)
		self.assertIn("Outcome: nothing to do", harness.text)

	def test_a_read_only_task_prints_no_empty_plan_table(self) -> None:
		harness = Harness()
		self.assertEqual(harness.run(ReportTask()), ExitCode.OK)
		self.assertNotIn("Plan (dry run)", harness.text)

	def test_a_mutating_task_prints_the_plan_table(self) -> None:
		harness = Harness(argv=["dry_run_only=true"])
		self.assertEqual(harness.run(SampleTask([FileStep("a")])), ExitCode.OK)
		self.assertIn("Plan (dry run):", harness.text)

	def test_a_non_posix_shell_is_refused(self) -> None:
		harness = Harness(probe=probe_output(shell="fish"))
		self.assertEqual(harness.run(ReportTask()), ExitCode.REFUSED)

	def test_a_silent_shell_is_interrupted_and_refused(self) -> None:
		harness = Harness()
		harness.remote.probe_reply = CommandResult(None, "", timed_out=True)
		self.assertEqual(harness.run(SampleTask([FileStep("a")])), ExitCode.REFUSED)
		self.assertEqual(harness.remote.interrupts, 1)
		self.assertEqual(len(harness.remote.calls), 1)

	def test_dry_run_only_stops_after_the_plan(self) -> None:
		harness = Harness(argv=["dry_run_only=true"])
		step = FileStep("a")
		self.assertEqual(harness.run(SampleTask([step])), ExitCode.OK)
		self.assertEqual(harness.ui.prompts, [])
		self.assertEqual(harness.mutating(), [])
		self.assertIn("dry run only", harness.text)
		self.assertIn("will change", harness.text)

	def test_satisfied_steps_are_skipped_and_nothing_to_do_asks_nothing(self) -> None:
		harness = Harness()
		self.assertEqual(harness.run(SampleTask([FileStep("a", satisfied=True)])), ExitCode.OK)
		self.assertEqual(harness.ui.prompts, [])
		self.assertIn("nothing to do", harness.text)
		self.assertIn("skipped", harness.text)

	def test_bad_parameters_are_refused_before_any_prompt(self) -> None:
		spec = [ParamSpec("lv", ParamType.STRING, required=True, kind=None)]
		for argv in (["nope=1"], [], ["lv"], ["dry_run_only=yes", "lv=x"]):
			with self.subTest(argv=argv):
				harness = Harness(argv=argv)
				self.assertEqual(harness.run(SampleTask([FileStep("a")], params=spec)), ExitCode.REFUSED)
				self.assertEqual(harness.ui.prompts, [])
				self.assertEqual(harness.remote.calls, [])
				self.assertEqual([kind for kind, _ in harness.events.entries], ["tab"])

	def test_the_plan_dialog_is_a_heading_numbered_steps_and_notes_without_undo_hints(self) -> None:
		class NotedTask(SampleTask):
			def build_plan(self, ctx: TaskContext) -> Plan:
				return Plan(self.steps, notes=["Layers: disk /dev/sda > partition /dev/sda3"])

		harness = Harness(confirms=[True])
		self.assertEqual(harness.run(NotedTask([FileStep("a"), FileStep("b", satisfied=True), FileStep("c", destructive=False)])), ExitCode.OK)
		(prompt,) = harness.ui.prompts
		self.assertEqual(prompt[0], "confirm")
		self.assertEqual(prompt[1], "Planned changes:\n1. write a -> /etc/a managed\n2. write c -> /etc/c managed\nNote: Layers: disk /dev/sda > partition /dev/sda3")
		self.assertIn("not reversible", harness.text, "the undo hints stay in the run log table")

	def test_a_destructive_step_asks_one_typed_dialog_that_holds_the_plan(self) -> None:
		harness = Harness(texts=["/dev/sdb"])
		step = FileStep("a", destructive=True, phrase="/dev/sdb")
		self.assertEqual(harness.run(SampleTask([step])), ExitCode.OK)
		self.assertTrue(step.applied)
		(prompt,) = harness.ui.prompts
		kind, text, details = prompt
		self.assertEqual(kind, "text")
		self.assertEqual(details["pattern"], r"^/dev/sdb$")
		self.assertEqual(text, "Planned changes:\n1. write a -> /etc/a managed [destructive]\n\nType /dev/sdb to go ahead.")
		harness.assert_pure_before_confirm(self)

	def test_phrase_metacharacters_are_escaped(self) -> None:
		harness = Harness(texts=["vg-0/lv.data"])
		self.assertEqual(harness.run(SampleTask([FileStep("a", destructive=True, phrase="vg-0/lv.data")])), ExitCode.OK)
		self.assertEqual(harness.ui.prompts[0][2]["pattern"], r"^vg\-0/lv\.data$")

	def test_a_closed_typed_confirmation_applies_nothing(self) -> None:
		harness = Harness(texts=[None])
		step = FileStep("a", destructive=True, phrase="/dev/sdb")
		self.assertEqual(harness.run(SampleTask([step])), ExitCode.DECLINED)
		self.assertEqual(harness.mutating(), [])

	def test_a_second_destructive_phrase_asks_one_short_dialog_and_a_repeated_phrase_none(self) -> None:
		harness = Harness(texts=["/dev/sdb", "/dev/sdc"])
		steps = [FileStep("a", destructive=True, phrase="/dev/sdb"), FileStep("b", destructive=True, phrase="/dev/sdb"), FileStep("c", destructive=True, phrase="/dev/sdc")]
		self.assertEqual(harness.run(SampleTask(steps)), ExitCode.OK)
		self.assertEqual([kind for kind, _, _ in harness.ui.prompts], ["text", "text"])
		self.assertEqual(harness.ui.prompts[1][1], "write c:\n\nType /dev/sdc to go ahead.")
		self.assertTrue(all(step.applied for step in steps))
		declined = Harness(texts=["/dev/sdb", None])
		self.assertEqual(declined.run(SampleTask([FileStep("a", destructive=True, phrase="/dev/sdb"), FileStep("c", destructive=True, phrase="/dev/sdc")])), ExitCode.DECLINED)
		self.assertEqual(declined.mutating(), [])

	def test_a_long_plan_is_cut_but_keeps_the_phrase_to_type(self) -> None:
		class LongTask(SampleTask):
			def build_plan(self, ctx: TaskContext) -> Plan:
				return Plan(self.steps, notes=["x" * 5000])

		harness = Harness(texts=["/dev/sdb"])
		self.assertEqual(harness.run(LongTask([FileStep("a", destructive=True, phrase="/dev/sdb")])), ExitCode.OK)
		text = harness.ui.prompts[0][1]
		self.assertLessEqual(len(text), 4000)
		self.assertTrue(text.endswith("\n\nType /dev/sdb to go ahead."))

	def test_the_exit_codes_are_stable_and_unknown_values_read_as_failed(self) -> None:
		self.assertEqual([code.value for code in ExitCode], [0, 1, 2, 3])
		self.assertIs(ExitCode(99), ExitCode.FAILED)

	def test_a_destructive_step_without_a_phrase_is_refused_before_any_dialog(self) -> None:
		harness = Harness()
		self.assertEqual(harness.run(SampleTask([FileStep("a", destructive=True)])), ExitCode.REFUSED)
		self.assertEqual(harness.mutating(), [])
		self.assertEqual(harness.ui.prompts, [])

	def test_the_first_steps_own_question_joins_the_plan_dialog(self) -> None:
		harness = Harness(confirms=[True])
		first, second = FileStep("a", separate="Install the lvm2 package?"), FileStep("b")
		self.assertEqual(harness.run(SampleTask([first, second])), ExitCode.OK)
		(prompt,) = harness.ui.prompts
		self.assertEqual(prompt[0], "confirm")
		self.assertTrue(prompt[1].endswith("\n\nInstall the lvm2 package?"))
		self.assertTrue(first.applied and second.applied)
		declined = Harness(confirms=[False])
		step = FileStep("a", separate="Install the lvm2 package?")
		self.assertEqual(declined.run(SampleTask([step])), ExitCode.DECLINED)
		self.assertFalse(step.applied)

	def test_a_first_step_question_and_a_phrase_share_one_typed_dialog(self) -> None:
		harness = Harness(texts=["/dev/sdb"])
		steps = [FileStep("a", separate="Install the lvm2 package?"), FileStep("b", destructive=True, phrase="/dev/sdb")]
		self.assertEqual(harness.run(SampleTask(steps)), ExitCode.OK)
		(prompt,) = harness.ui.prompts
		self.assertEqual(prompt[0], "text")
		self.assertTrue(prompt[1].endswith("\n\nInstall the lvm2 package?\n\nType /dev/sdb to go ahead."))

	def test_a_declined_separate_confirm_stops_there(self) -> None:
		harness = Harness(confirms=[True, False])
		first, second, third = FileStep("a"), FileStep("b", separate="Install the lvm2 package?"), FileStep("c")
		task = SampleTask([first, second, third])
		self.assertEqual(harness.run(task), ExitCode.OK)
		self.assertTrue(first.applied)
		self.assertFalse(second.applied)
		self.assertFalse(third.applied)
		assert task.summarised is not None
		self.assertEqual([result.status for result in task.summarised.results], [StepStatus.APPLIED, StepStatus.DECLINED, StepStatus.NOT_RUN])

	def test_a_timeout_interrupts_once_and_types_nothing_more(self) -> None:
		harness = Harness([(r"transitus-sh /etc/a ", CommandResult(None, "", timed_out=True)), (r"^sudo -n true$", DENIED), (r"^sudo -v -p", OK)], confirms=[True], secrets=[True])
		second = FileStep("b")
		self.assertEqual(harness.run(SampleTask([FileStep("a"), second])), ExitCode.FAILED)
		self.assertEqual(harness.remote.interrupts, 1)
		self.assertFalse(second.applied)
		self.assertEqual(harness.remote.calls[-1].command.words[4], "/etc/a")
		self.assertIn("Limit reached, 0 of 2 changes applied", harness.text)
		self.assertIn("sudo -k", harness.text)

	def test_the_time_budget_caps_and_stops_commands(self) -> None:
		harness = Harness(confirms=[True], clock=Clock(step=10.0), budget_s=150)
		self.assertEqual(harness.run(SampleTask([FileStep("a"), FileStep("b"), FileStep("c")])), ExitCode.FAILED)
		self.assertTrue(all(call.command.timeout_s <= 150 for call in harness.remote.calls))
		self.assertIn("Limit reached", harness.text)

	def test_a_password_run_drops_sudo_even_after_a_failure_and_never_logs_the_secret(self) -> None:
		harness = Harness([(r"^sudo -n true$", DENIED), (r"^sudo -v -p", OK), (r"transitus-sh /etc/a ", FAILED)], confirms=[True], secrets=[True])
		self.assertEqual(harness.run(SampleTask([FileStep("a")])), ExitCode.FAILED)
		displays = [call.command.display() for call in harness.remote.calls]
		self.assertEqual(displays[-1], "sudo -k")
		self.assertEqual(displays.count("sudo -v -p '[transitus-sudo] password: '"), 1)
		self.assertEqual([kind for kind, _, _ in harness.ui.prompts], ["confirm", "secret"])
		for text in [harness.text, *harness.remote.lines()]:
			self.assertNotIn(SENTINEL, text)

	def test_root_commands_close_together_check_sudo_once(self) -> None:
		harness = Harness(confirms=[True], clock=Clock(step=50.0))
		self.assertEqual(harness.run(SampleTask([FileStep("a"), FileStep("b"), FileStep("c")])), ExitCode.OK)
		displays = [call.command.display() for call in harness.remote.calls]
		self.assertEqual(displays.count("sudo -n true"), 1)
		self.assertNotIn("sudo -n -v", displays)

	def test_root_is_asked_for_only_after_the_confirm(self) -> None:
		harness = Harness([(r"^sudo -n true$", DENIED), (r"^sudo -v -p", OK)], confirms=[True], secrets=[True])
		harness.run(SampleTask([FileStep("a")]))
		kinds = [kind for kind, _ in harness.events.entries if kind in ("confirm", "secret")]
		self.assertEqual(kinds, ["confirm", "secret"])

	def test_a_declined_password_is_refused_and_nothing_changes(self) -> None:
		harness = Harness([(r"^sudo -n true$", DENIED)], confirms=[True], secrets=[False])
		self.assertEqual(harness.run(SampleTask([FileStep("a")])), ExitCode.REFUSED)
		self.assertEqual(harness.mutating(), [])

	def test_a_mutating_preview_is_refused(self) -> None:
		class BadStep(FileStep):
			def preview(self, ctx: TaskContext) -> list[Command]:
				return [Command.argv("rm", "/etc/x", mutates=True)]

		harness = Harness()
		self.assertEqual(harness.run(SampleTask([BadStep("a")])), ExitCode.REFUSED)
		self.assertEqual(harness.mutating(), [])

	def test_a_step_command_with_a_secret_reaches_the_remote_with_its_prompt(self) -> None:
		class SecretStep(FileStep):
			def apply(self, ctx: TaskContext) -> list[Command]:
				secret = ctx.ui.secret("Password", title="Join")
				assert secret is not None
				return [Command.argv("realm", "join", mutates=True).with_secret(secret, "Password for")]

			def verify(self, ctx: TaskContext) -> bool:
				return True

		harness = Harness([(r"^realm join$", OK)], confirms=[True], secrets=[True])
		self.assertEqual(harness.run(SampleTask([SecretStep("a")])), ExitCode.OK)
		(call,) = [call for call in harness.remote.calls if call.command.head == "realm"]
		self.assertIn(call.secret, harness.ui.vault)
		self.assertEqual(call.prompt, "Password for")
		self.assertNotIn(SENTINEL, harness.text)

	def test_a_failing_secret_command_is_reported_like_any_other(self) -> None:
		class SecretStep(FileStep):
			def apply(self, ctx: TaskContext) -> list[Command]:
				secret = ctx.ui.secret("Password", title="Join")
				assert secret is not None
				return [Command.argv("realm", "join", mutates=True).with_secret(secret, "Password for")]

		harness = Harness([(r"^realm join$", FAILED)], confirms=[True], secrets=[True])
		self.assertEqual(harness.run(SampleTask([SecretStep("a")])), ExitCode.FAILED)
		self.assertIn("`realm` failed (exit 3): error: disk full", harness.text)

	def test_a_preview_that_needs_a_secret_is_refused(self) -> None:
		class SecretPreview(FileStep):
			def preview(self, ctx: TaskContext) -> list[Command]:
				secret = ctx.ui.secret("Password", title="Join")
				assert secret is not None
				return [Command.argv("realm", "list", mutates=False).with_secret(secret, "Password for")]

		harness = Harness(secrets=[True])
		self.assertEqual(harness.run(SampleTask([SecretPreview("a")])), ExitCode.REFUSED)
		self.assertEqual([call for call in harness.remote.calls if call.secret is not None], [])

	def test_a_mutating_command_outside_apply_is_refused(self) -> None:
		class SneakyTask(SampleTask):
			def probe(self, ctx: TaskContext) -> None:
				ctx.run(Command.argv("touch", "/etc/x", mutates=True))

		harness = Harness()
		self.assertEqual(harness.run(SneakyTask([FileStep("a")])), ExitCode.REFUSED)
		self.assertEqual(harness.mutating(), [])
		self.assertEqual(len(harness.remote.calls), 1)

	def test_unexpected_errors_still_summarise(self) -> None:
		class BrokenTask(SampleTask):
			def build_plan(self, ctx: TaskContext) -> Plan:
				raise KeyError("boom")

		harness = Harness()
		with self.assertRaises(KeyError):
			harness.run(BrokenTask([]))
		self.assertTrue(harness.binding.closed)
		self.assertIn("unexpected KeyError", harness.text)
		self.assertIn("== Summary: Sample task ==", harness.text)

	def test_a_bug_in_a_step_fails_that_step_and_still_drops_sudo(self) -> None:
		class BrokenStep(FileStep):
			def verify(self, ctx: TaskContext) -> bool:
				raise ValueError("cannot parse")

		harness = Harness([(r"^sudo -n true$", DENIED), (r"^sudo -v -p", OK)], confirms=[True], secrets=[True])
		task = SampleTask([BrokenStep("a"), FileStep("b")])
		with self.assertRaises(ValueError):
			harness.run(task)
		assert task.summarised is not None
		self.assertEqual([result.status for result in task.summarised.results], [StepStatus.FAILED, StepStatus.NOT_RUN])
		self.assertEqual(harness.remote.calls[-1].command.display(), "sudo -k")


class TypedConfirmLogTests(unittest.TestCase):
	def harness(self) -> FakeHarness:
		harness = FakeHarness()
		harness.table.with_sudo_cached().add(r"^cat /etc/", OK).add(r"^sh -c 'umask 077", OK, mutates=True)
		return harness

	def test_an_accepted_typed_confirmation_counts_as_the_confirm(self) -> None:
		harness = self.harness()
		harness.ui.answer("text", "/dev/sdb")
		self.assertEqual(harness.run(SampleTask([FileStep("a", destructive=True, phrase="/dev/sdb")])), ExitCode.OK)
		harness.log.assert_pure_before_confirm()
		self.assertEqual([event.typed_confirm for event in harness.log.prompts()], [True])

	def test_a_closed_typed_confirmation_is_a_decline(self) -> None:
		harness = self.harness()
		harness.ui.answer("text", None)
		self.assertEqual(harness.run(SampleTask([FileStep("a", destructive=True, phrase="/dev/sdb")])), ExitCode.DECLINED)
		harness.log.assert_nothing_applied_after_decline()


class ReportingTask(SampleTask):
	"""A task that adds its own row and section to the result."""

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		super().post_summary(ctx, report)
		report.add_row("Extra", 7)
		report.add_change_row("Size", "1 GiB", "2 GiB")
		report.add_summary("One line from the task")
		report.result_note("Only in the result and the log")
		report.add_section("Extra section", "line 1\nline 2", rows=[("k", "v")], monospace=True)
		report.reboot_needed = True
		report.next_actions.append("reboot soon")


class ReportOnlyTask(ReportTask):
	"""A read-only task that rewrites its outcome and, optionally, forces a status."""

	def __init__(self, override: ResultStatus | None = None) -> None:
		self.override = override

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		report.outcome = "report only, nothing was changed"
		report.status_override = self.override


class RaisingTask(ReportTask):
	"""A read-only task whose probe raises `error`."""

	def __init__(self, error: BaseException) -> None:
		self.error = error

	def probe(self, ctx: TaskContext) -> None:
		raise self.error


class ProgressTask(ReportTask):
	"""A read-only task that reports its own progress while it probes."""

	def probe(self, ctx: TaskContext) -> None:
		for fraction in (-1.0, 0.5, 0.5, 2.0):
			ctx.progress(fraction, "Measuring")
		ctx.progress(None, "Measuring")
		ctx.progress(0.3)


class ReportingTests(unittest.TestCase):
	def test_a_mutating_run_reports_its_phases_and_steps_in_order(self) -> None:
		harness = Harness(confirms=[True])
		self.assertEqual(harness.run(SampleTask([FileStep("a"), FileStep("b")])), ExitCode.OK)
		self.assertEqual(
			harness.binding.reporter.progress_calls,
			[
				(None, "Checking the tab"),
				(None, "Probing the host"),
				(None, "Planning (dry run)"),
				(None, "Waiting for your confirmation"),
				(0.0, "Step 1 of 2: write a"),
				(0.5, "Step 1 of 2: write a"),
				(0.5, "Step 2 of 2: write b"),
				(1.0, "Step 2 of 2: write b"),
				(None, "Checking the result"),
			],
		)

	def test_a_dry_run_never_waits_for_a_confirmation_and_a_read_only_run_stays_indeterminate(self) -> None:
		dry = Harness(argv=["dry_run_only=true"])
		dry.run(SampleTask([FileStep("a")]))
		self.assertEqual([message for _, message in dry.binding.reporter.progress_calls], ["Checking the tab", "Probing the host", "Planning (dry run)", "Checking the result"])
		read_only = Harness()
		read_only.run(ReportTask())
		self.assertEqual({fraction for fraction, _ in read_only.binding.reporter.progress_calls}, {None})

	def test_a_task_reports_progress_clamped_and_never_the_same_twice_in_a_row(self) -> None:
		harness = Harness()
		harness.run(ProgressTask())
		own = harness.binding.reporter.progress_calls[3:-1]
		self.assertEqual(own, [(0.0, "Measuring"), (0.5, "Measuring"), (1.0, "Measuring"), (None, "Measuring"), (0.3, None)])

	def test_the_result_carries_the_runner_rows_then_the_tasks_and_is_the_last_call(self) -> None:
		harness = Harness(confirms=[True], clock=Clock(step=1.0))
		self.assertEqual(harness.run(ReportingTask([FileStep("a"), FileStep("b")])), ExitCode.OK)
		reporter = harness.binding.reporter
		self.assertEqual(reporter.calls[-1][0], "result", "no progress after the result")
		result = reporter.results[-1]
		self.assertEqual(result.status, ResultStatus.SUCCESS)
		self.assertEqual(result.summary, "Sample task: applied\nOne line from the task")
		self.assertEqual([row.label for row in result.rows], ["Host", "Changes applied", "Reboot needed", "Extra", "Size"])
		rows = {row.label: row.value for row in result.rows}
		self.assertEqual((rows["Changes applied"], rows["Reboot needed"], rows["Extra"], rows["Size"]), ("2 of 2", "yes", "7", "1 GiB -> 2 GiB"))
		self.assertTrue(rows["Host"].startswith("Rocky Linux 9.4"))
		self.assertEqual([section.title for section in result.sections], ["Extra section", "Steps", "Notes", "Next actions"])
		extra, steps, notes, actions = result.sections
		self.assertTrue(steps.monospace)
		assert steps.text is not None
		self.assertIn("write a", steps.text)
		self.assertIn("applied", steps.text)
		self.assertEqual((notes.text, actions.text), ("Only in the result and the log", "reboot soon"))
		self.assertEqual((extra.text, extra.rows[0].label, extra.rows[0].value, extra.monospace), ("line 1\nline 2", "k", "v", True))
		self.assertEqual(ResultReview.repeats(result), [])

	def test_console_notes_stay_out_of_the_result_and_a_result_note_is_in_both(self) -> None:
		harness = Harness(confirms=[True])
		harness.run(ReportingTask([FileStep("a")]))
		self.assertIn("After: everything managed", harness.text)
		self.assertIn("Only in the result and the log", harness.text)
		result = harness.binding.reporter.results[-1]
		self.assertNotIn("After: everything managed", "\n".join(result.texts()))
		quiet = RunReport("T", 0.0)
		quiet.notes.append("console only")
		self.assertEqual([section.title for section in quiet.to_result().sections], [], "no Notes section without a result note")

	def test_a_read_only_result_shows_the_steps_only_when_one_failed(self) -> None:
		step = FileStep("a")
		plan = Plan([step])
		plan.record(PlannedStep(step, False, "", ()))
		for mutating, failed, shown in ((False, False, False), (False, True, True), (True, False, True)):
			with self.subTest(mutating=mutating, failed=failed):
				report = RunReport("T", 0.0, mutating=mutating)
				report.use_plan(plan)
				report.set_result(step, StepStatus.FAILED if failed else StepStatus.APPLIED)
				self.assertEqual("Steps" in [section.title for section in report.to_result().sections], shown)

	def test_the_result_status_follows_the_outcome(self) -> None:
		def status(harness: Harness, task: SysadminTask) -> ResultStatus | None:
			try:
				harness.run(task)
			except KeyError:
				pass
			return harness.binding.reporter.results[-1].status

		self.assertEqual(status(Harness(confirms=[True]), SampleTask([FileStep("a")])), ResultStatus.SUCCESS)
		self.assertEqual(status(Harness(), SampleTask([FileStep("a", satisfied=True)])), ResultStatus.SUCCESS)
		self.assertEqual(status(Harness(argv=["dry_run_only=true"]), SampleTask([FileStep("a")])), ResultStatus.INFO)
		self.assertEqual(status(Harness(confirms=[False]), SampleTask([FileStep("a")])), ResultStatus.INFO)
		self.assertEqual(status(Harness(), ReportOnlyTask()), ResultStatus.INFO)
		self.assertEqual(status(Harness(probe=probe_output("ID=arch")), SampleTask([FileStep("a")])), ResultStatus.WARNING)
		self.assertEqual(status(Harness(), RaisingTask(CancelledError("closed"))), ResultStatus.WARNING)
		self.assertEqual(status(Harness(), RaisingTask(TimeLimitError("too slow"))), ResultStatus.WARNING)
		self.assertEqual(status(Harness(), RaisingTask(StepFailedError("broke"))), ResultStatus.ERROR)
		self.assertEqual(status(Harness(), RaisingTask(KeyError("bug"))), ResultStatus.ERROR)

	def test_a_status_override_wins_over_the_outcome(self) -> None:
		for override in (ResultStatus.WARNING, ResultStatus.ERROR, ResultStatus.SUCCESS):
			with self.subTest(override=override):
				harness = Harness()
				harness.run(ReportOnlyTask(override))
				self.assertEqual(harness.binding.reporter.results[-1].status, override)

	def test_the_summary_names_the_reason_and_the_limit(self) -> None:
		refused = Harness(probe=probe_output("ID=arch"))
		refused.run(SampleTask([FileStep("a")]))
		summary = refused.binding.reporter.results[-1].summary
		assert summary is not None
		self.assertTrue(summary.startswith("Sample task: refused, nothing more was changed\nReason: "))
		limit = Harness()
		limit.run(RaisingTask(TimeLimitError("too slow")))
		summary = limit.binding.reporter.results[-1].summary
		assert summary is not None
		self.assertIn("Limit reached", summary)
		self.assertIn("too slow", summary)

	def test_a_bug_still_sends_a_result_before_the_error_goes_on(self) -> None:
		harness = Harness()
		with self.assertRaises(KeyError):
			harness.run(RaisingTask(KeyError("bug")))
		reporter = harness.binding.reporter
		summary = reporter.results[-1].summary
		assert summary is not None
		self.assertIn("unexpected KeyError", summary)
		self.assertEqual(reporter.calls[-1][0], "result")

	def test_the_printed_summary_is_unchanged_by_the_hooks(self) -> None:
		harness = Harness(confirms=[True])
		harness.run(ReportingTask([FileStep("a")]))
		self.assertIn("Outcome: applied", harness.text)
		self.assertIn("Reboot needed: yes", harness.text)
		self.assertIn("Next: reboot soon", harness.text)
		self.assertNotIn("Extra", harness.text)

	def test_a_result_that_could_not_be_delivered_is_noted_in_the_log(self) -> None:
		class Refusing(FakeReporter):
			def result(self, result: RunResult) -> str | None:
				return "Transitus did not take the report: nope"

		harness = Harness()
		harness.binding.reporter = Refusing()
		harness.run(ReportTask())
		self.assertIn("Note: Transitus did not take the report: nope", harness.text)

	def test_rows_accept_pairs_or_rows_and_values_become_text(self) -> None:
		report = RunReport("T", 0.0)
		report.add_row("n", 3)
		report.add_section("S", rows=[("a", "1"), ResultRow("b", "2")])
		report.add_change_row("before only", "1", None)
		result = report.to_result()
		self.assertEqual([(row.label, row.value) for row in result.rows], [("n", "3"), ("before only", "1")])
		self.assertEqual(result.sections, (ResultSection("S", None, (ResultRow("a", "1"), ResultRow("b", "2"))),))

	def test_changes_applied_shows_only_for_a_mutating_task_with_pending_steps(self) -> None:
		report = RunReport("T", 0.0)
		self.assertNotIn("Changes applied", [row.label for row in report.to_result().rows])
		self.assertEqual(report.to_result().status, ResultStatus.INFO)

	def test_the_review_finds_each_kind_of_repeat(self) -> None:
		clean = RunResult(rows=(ResultRow("Size", "1 GiB"),), sections=(ResultSection("Table", "a"), ResultSection("Notes", "only here")))
		self.assertEqual(ResultReview.repeats(clean), [])
		repeated = RunResult(
			rows=(ResultRow("Size", "1 GiB"), ResultRow("Size", "2 GiB"), ResultRow("Table", "x")),
			sections=(ResultSection("Table", "same"), ResultSection("Other", "same"), ResultSection("Notes", "1 GiB")),
		)
		self.assertEqual(
			ResultReview.repeats(repeated),
			[
				"row label used twice: Size",
				"row label is a section title: Table",
				"two sections hold the same text: 'same'",
				"a note repeats the result: '1 GiB'",
			],
		)


class OutcomeTests(unittest.TestCase):
	def test_every_outcome_the_runner_sets_has_a_status_and_the_text_is_unchanged(self) -> None:
		expected = {
			Outcome.APPLIED: ("applied", ResultStatus.SUCCESS),
			Outcome.NOTHING_TO_DO: ("nothing to do", ResultStatus.SUCCESS),
			Outcome.DRY_RUN_ONLY: ("dry run only, nothing was changed", ResultStatus.INFO),
			Outcome.DECLINED: ("declined, nothing was changed", ResultStatus.INFO),
			Outcome.REPORT_ONLY: ("report only, nothing was changed", ResultStatus.INFO),
			Outcome.REFUSED: ("refused", ResultStatus.WARNING),
			Outcome.REFUSED_UNCHANGED: ("refused, nothing more was changed", ResultStatus.WARNING),
			Outcome.CANCELLED: ("cancelled, nothing more was changed", ResultStatus.WARNING),
			Outcome.TIME_LIMIT: ("stopped at a time limit", ResultStatus.WARNING),
			Outcome.FAILED: ("failed", ResultStatus.ERROR),
			Outcome.NOT_STARTED: ("not started", ResultStatus.INFO),
		}
		self.assertEqual(set(expected), set(Outcome))
		for outcome, (text, status) in expected.items():
			with self.subTest(outcome=outcome):
				report = RunReport("T", 0.0)
				report.outcome = outcome
				self.assertEqual((str(outcome), outcome == text, f"Outcome: {outcome}" in report.render(0.0)), (text, True, True))
				self.assertEqual(report.to_result().status, status)

	def test_a_declined_step_keeps_its_own_text_and_reads_as_information(self) -> None:
		report = RunReport("T", 0.0)
		report.outcome = "stopped: `Grow` was declined"
		self.assertFalse(report.succeeded)
		self.assertEqual(report.to_result().status, ResultStatus.INFO)

	def test_only_applied_and_nothing_to_do_succeed(self) -> None:
		for outcome in Outcome:
			with self.subTest(outcome=outcome):
				report = RunReport("T", 0.0)
				report.outcome = outcome
				self.assertEqual(report.succeeded, outcome in (Outcome.APPLIED, Outcome.NOTHING_TO_DO))


# endregion
