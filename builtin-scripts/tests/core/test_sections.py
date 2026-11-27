# region Imports

# Python native packages
import unittest
from datetime import UTC, datetime

# Local packages
from transitus_sysadmin import Command, CommandResult, ExitCode, Plan, SysadminRunner, SysadminTask, Table, TaskContext
from transitus_sysadmin.command import NOT_FOUND
from transitus_sysadmin.sections import Finding, Probe, RootChoice, RootQuestion, RootText, Section, SectionReport, Severity

from ._stubs import Events, StubBinding, StubRemote, StubUi, probe_output

# endregion

# region Globals

OK = CommandResult(0, "")
QUESTION = "Use sudo for a fuller report?"

# endregion


# region Classes


class ProbingTask(SysadminTask):
	"""Runs `Probe.optional` for one command and keeps what it returned and the report it wrote to."""

	slug = "probing"
	title = "Probing"

	def __init__(self, command: Command) -> None:
		self.command = command
		self.report = SectionReport("probe", "Probe")
		self.result: CommandResult | None = None

	def probe(self, ctx: TaskContext) -> None:
		self.result = Probe.optional(ctx, self.report, self.command, "the thing")

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan([])


class AskingTask(SysadminTask):
	"""Asks the root question once and keeps the choice."""

	slug = "asking"
	title = "Asking"
	probe_needs_root = False

	def __init__(self, *, shared: bool = False) -> None:
		self.choice: RootChoice | None = None
		self.shared = shared

	def probe(self, ctx: TaskContext) -> None:
		if self.shared:
			question = RootQuestion(self.title, QUESTION)
		else:
			question = RootQuestion(self.title, QUESTION, declined="root was not used; less is shown", refused="root was not used")
		self.choice = question.ask(ctx)

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan([])


class SectionReportTests(unittest.TestCase):
	def test_findings_print_their_severity_and_section(self) -> None:
		self.assertEqual(Finding(Severity.WARN, "disks", "/ is 90% full").line(), "WARN [disks] / is 90% full")
		self.assertEqual(Finding(Severity.FAIL, "certs", "expired", datetime(2026, 1, 1, tzinfo=UTC)).line(), "FAIL [certs] expired")

	def test_a_report_collects_blocks_and_findings_and_renders_under_its_title(self) -> None:
		report = SectionReport("memory", "Memory")
		table = Table(["Item", "Value"])
		table.add("Total", "4 GiB")
		report.table(table)
		report.text("plain")
		report.note("careful")
		report.warn("low")
		report.fail("gone")
		self.assertEqual([(finding.severity, finding.section, finding.text) for finding in report.findings], [(Severity.WARN, "memory", "low"), (Severity.FAIL, "memory", "gone")])
		self.assertEqual(report.render().splitlines()[0], "== Memory ==")
		self.assertIn("Note: careful", report.render())
		self.assertIn("plain", report.render())

	def test_text_and_notes_are_cut_at_the_shared_limit(self) -> None:
		report = SectionReport("x", "X")
		report.text("a" * 1000)
		report.note("b" * 1000)
		self.assertLessEqual(len(report.blocks[0]), 400)
		self.assertLessEqual(len(report.blocks[1]), len("Note: ") + 400)

	def test_a_section_starts_a_report_with_its_key_and_title(self) -> None:
		class Named(Section[int, SectionReport]):
			key = "named"
			title = "Named"

			def collect(self, ctx: TaskContext, settings: int) -> SectionReport:
				return self.start()

		report = Named().start()
		self.assertEqual((report.key, report.title, Named.needs_root), ("named", "Named", False))


class ProbeTests(unittest.TestCase):
	def run_probe(self, result: CommandResult, *, max_output_bytes: int | None = None) -> ProbingTask:
		command = Command.argv("thing", mutates=False) if max_output_bytes is None else Command.argv("thing", mutates=False, max_output_bytes=max_output_bytes)
		task = ProbingTask(command)
		remote = StubRemote([(r"^thing$", result)])
		lines: list[str] = []
		self.assertEqual(SysadminRunner(StubBinding(remote, StubUi()), argv=[], out=lines.append).run(task), ExitCode.OK, "\n".join(lines))
		return task

	def test_a_working_command_returns_its_result_without_a_note(self) -> None:
		task = self.run_probe(CommandResult(0, "fine\n"))
		self.assertEqual(task.result, CommandResult(0, "fine\n"))
		self.assertEqual(task.report.blocks, [])

	def test_a_missing_tool_becomes_a_note_and_no_result(self) -> None:
		task = self.run_probe(CommandResult(NOT_FOUND, "env: 'thing': No such file"))
		self.assertIsNone(task.result)
		self.assertEqual(task.report.blocks, ["Note: the thing is not available on this host (thing is not installed)"])

	def test_a_failing_command_becomes_a_note_with_the_tail_of_its_output(self) -> None:
		task = self.run_probe(CommandResult(3, "one\ntwo\nthree\n"))
		self.assertIsNone(task.result)
		self.assertEqual(task.report.blocks, ["Note: the thing failed (exit 3): two | three"])

	def test_cut_output_is_noted_and_still_returned(self) -> None:
		task = self.run_probe(CommandResult(0, "partial", truncated=True), max_output_bytes=1024)
		self.assertEqual(task.result, CommandResult(0, "partial", truncated=True))
		self.assertEqual(task.report.blocks, ["Note: the thing: the output was cut at 1024 bytes"])


class RootQuestionTests(unittest.TestCase):
	def ask(
		self, *, uid: int = 1000, confirms: list[bool] | None = None, secrets: list[bool] | None = None, sudo: CommandResult = OK, tools: tuple[str, ...] = ("sudo",)
	) -> tuple[AskingTask, StubUi, list[str]]:
		task = AskingTask()
		events = Events()
		ui = StubUi(confirms=confirms or [], secrets=secrets or [], events=events)
		remote = StubRemote([(r"^sudo -n true$", sudo), (r"^sudo -n -v$", sudo)], probe=probe_output(uid=uid, tools=tools), events=events)
		lines: list[str] = []
		SysadminRunner(StubBinding(remote, ui), argv=[], out=lines.append).run(task)
		return task, ui, lines

	def test_an_accepted_question_uses_root(self) -> None:
		task, ui, _ = self.ask(confirms=[True])
		self.assertEqual(task.choice, RootChoice(True))
		self.assertEqual([prompt[1] for prompt in ui.prompts], [QUESTION])

	def test_a_declined_question_keeps_the_declined_note(self) -> None:
		task, _, _ = self.ask(confirms=[False])
		self.assertEqual(task.choice, RootChoice(False, "root was not used; less is shown"))

	def test_a_host_without_sudo_is_a_refusal_note_with_the_reason_and_a_log_line(self) -> None:
		task, _, lines = self.ask(confirms=[True], tools=())
		assert task.choice is not None
		self.assertFalse(task.choice.use_root)
		self.assertTrue((task.choice.note or "").startswith("root was not used: "), task.choice.note)
		self.assertIn(f"Note: {task.choice.note}", lines)

	def test_sudo_that_refuses_is_a_refusal_note(self) -> None:
		task, _, lines = self.ask(confirms=[True], secrets=[False], sudo=CommandResult(1, "sudo: a password is required"))
		assert task.choice is not None
		self.assertFalse(task.choice.use_root)
		self.assertTrue((task.choice.note or "").startswith("root was not used: "), task.choice.note)
		self.assertIn(f"Note: {task.choice.note}", lines)

	def test_a_root_login_asks_nothing(self) -> None:
		task, ui, _ = self.ask(uid=0)
		self.assertEqual(task.choice, RootChoice(True))
		self.assertEqual(ui.prompts, [])


class HeadlineTests(unittest.TestCase):
	def findings(self, critical: int, warnings: int) -> list[Finding]:
		return [Finding(Severity.FAIL, "a", "x")] * critical + [Finding(Severity.WARN, "a", "y")] * warnings

	def test_counts_by_severity_most_serious_first(self) -> None:
		self.assertEqual(SectionReport.headline(self.findings(3, 2)), "3 critical, 2 warnings")

	def test_one_warning_is_singular(self) -> None:
		self.assertEqual(SectionReport.headline(self.findings(1, 1)), "1 critical, 1 warning")

	def test_zero_counts_are_left_out(self) -> None:
		self.assertEqual(SectionReport.headline(self.findings(0, 4)), "4 warnings")
		self.assertEqual(SectionReport.headline(self.findings(2, 0)), "2 critical")

	def test_no_findings_is_the_all_clear_wording(self) -> None:
		self.assertEqual(SectionReport.headline([]), SectionReport.ALL_CLEAR)
		self.assertEqual(SectionReport.ALL_CLEAR, "all clear, nothing to report")


class RootTextTests(unittest.TestCase):
	def test_the_question_names_the_subject_and_what_it_affects(self) -> None:
		self.assertEqual(RootText.question("report", ["Journal", "Sockets"]), "Use sudo for a fuller report? It affects: Journal, Sockets. Without root these show less.")

	def test_a_question_without_wording_records_the_shared_notes(self) -> None:
		task = AskingTask(shared=True)
		ui = StubUi(confirms=[False])
		SysadminRunner(StubBinding(StubRemote(), ui), argv=[], out=lambda line: None).run(task)
		self.assertEqual(task.choice, RootChoice(False, RootText.DECLINED))


# endregion
