# region Imports

# Python native packages
import unittest
from collections.abc import Sequence

# Local packages
from transitus_sysadmin import (
	Command,
	CommandResult,
	DistroFamily,
	ExitCode,
	ParamSpec,
	ParamType,
	Plan,
	RunReport,
	Step,
	StepStatus,
	SysadminRunner,
	SysadminTask,
	TabFacts,
	TaskContext,
)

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
		default_rules = [(r"^cat /etc/", OK), (r"^sh -c 'umask 077", OK), (r"^sudo -n true$", OK), (r"^sudo -n -v$", OK), (r"^sudo -k$", OK)]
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
			if kind == "confirm" and detail:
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
		self.assertEqual(harness.run(SampleTask([step])), ExitCode.OK)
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

	def test_destructive_steps_need_the_typed_phrase(self) -> None:
		harness = Harness(confirms=[True], texts=["/dev/sdb"])
		step = FileStep("a", destructive=True, phrase="/dev/sdb")
		self.assertEqual(harness.run(SampleTask([step])), ExitCode.OK)
		self.assertTrue(step.applied)
		kinds = [(kind, details) for kind, _, details in harness.ui.prompts]
		self.assertTrue(kinds[0][1]["danger"])
		self.assertEqual(kinds[1][1]["pattern"], r"^/dev/sdb$")

	def test_phrase_metacharacters_are_escaped(self) -> None:
		harness = Harness(confirms=[True], texts=["vg-0/lv.data"])
		self.assertEqual(harness.run(SampleTask([FileStep("a", destructive=True, phrase="vg-0/lv.data")])), ExitCode.OK)
		self.assertEqual(harness.ui.prompts[1][2]["pattern"], r"^vg\-0/lv\.data$")

	def test_a_closed_typed_confirmation_applies_nothing(self) -> None:
		harness = Harness(confirms=[True], texts=[None])
		step = FileStep("a", destructive=True, phrase="/dev/sdb")
		self.assertEqual(harness.run(SampleTask([step])), ExitCode.OK)
		self.assertEqual(harness.mutating(), [])

	def test_a_destructive_step_without_a_phrase_is_refused(self) -> None:
		harness = Harness(confirms=[True])
		self.assertEqual(harness.run(SampleTask([FileStep("a", destructive=True)])), ExitCode.REFUSED)
		self.assertEqual(harness.mutating(), [])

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


# endregion
