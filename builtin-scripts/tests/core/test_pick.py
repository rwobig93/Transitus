# region Imports

# Python native packages
import unittest

# Local packages
from transitus_sysadmin import Choice, ExitCode, Plan, SysadminRunner, SysadminTask, TaskContext
from transitus_sysadmin.pick import ListPicker

from ._stubs import StubBinding, StubRemote, StubUi

# endregion

# region Globals

OPTIONS = [Choice("web01", "Web 01"), Choice("db01", "Database 01"), Choice("old", "Retired", disabled=True)]

# endregion


# region Classes


class PickingTask(SysadminTask):
	"""Picks one value, or several, for the parameter `target` with the given current value."""

	slug = "picking"
	title = "Picking"

	def __init__(self, current: str | None = None, *, many: bool = False, options: list[Choice] | None = None) -> None:
		self.current = current
		self.many = many
		self.options = OPTIONS if options is None else options
		self.picked: str | tuple[str, ...] | None = None

	def probe(self, ctx: TaskContext) -> None:
		if self.many:
			self.picked = ListPicker.many(ctx, "targets", (self.current,) if self.current else (), self.options, question="Which hosts?", title=self.title, minimum=1)
		else:
			self.picked = ListPicker.one(ctx, "target", self.current, self.options, question="Which host?", title=self.title, default="web01")

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan([])


class ListPickerTests(unittest.TestCase):
	def run_task(self, task: PickingTask, ui: StubUi) -> tuple[ExitCode, list[str]]:
		lines: list[str] = []
		code = SysadminRunner(StubBinding(StubRemote(), ui), argv=[], out=lines.append).run(task)
		return code, lines

	def test_a_value_that_is_given_is_kept_without_a_dialog(self) -> None:
		ui = StubUi()
		task = PickingTask("db01")
		self.assertEqual(self.run_task(task, ui)[0], ExitCode.OK)
		self.assertEqual(task.picked, "db01")
		self.assertEqual(ui.prompts, [])

	def test_an_empty_value_asks_with_the_shared_title_and_returns_the_choice(self) -> None:
		ui = StubUi(selects=["db01"])
		task = PickingTask()
		self.assertEqual(self.run_task(task, ui)[0], ExitCode.OK)
		self.assertEqual(task.picked, "db01")
		kind, text, details = ui.prompts[0]
		self.assertEqual((kind, text, details["default"]), ("select", "Which host?", "web01"))

	def test_a_closed_select_cancels_the_run(self) -> None:
		task = PickingTask()
		code, lines = self.run_task(task, StubUi(selects=[None]))
		self.assertEqual(code, ExitCode.OK)
		self.assertIsNone(task.picked)
		self.assertIn("Outcome: cancelled, nothing more was changed", "\n".join(lines))
		self.assertIn("no value was picked for `target`", "\n".join(lines))

	def test_a_run_nobody_can_answer_is_refused_naming_the_parameter(self) -> None:
		code, lines = self.run_task(PickingTask(), StubUi(unattended=True))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertIn("`target` is empty and nobody can pick it in this run", "\n".join(lines))
		self.assertIn("pass `target=...`", "\n".join(lines))

	def test_a_list_with_nothing_pickable_is_refused_without_a_dialog(self) -> None:
		ui = StubUi()
		code, lines = self.run_task(PickingTask(options=[Choice("old", disabled=True)]), ui)
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertEqual(ui.prompts, [])
		self.assertIn("nothing to choose from for `target`", "\n".join(lines))

	def test_many_asks_a_checklist_and_returns_the_ticked_values(self) -> None:
		ui = StubUi(checklists=[["web01", "db01"]])
		task = PickingTask(many=True)
		self.assertEqual(self.run_task(task, ui)[0], ExitCode.OK)
		self.assertEqual(task.picked, ("web01", "db01"))
		kind, text, details = ui.prompts[0]
		self.assertEqual((kind, text, details["minimum"]), ("checklist", "Which hosts?", 1))

	def test_many_keeps_given_values_and_handles_cancel_and_unattended(self) -> None:
		kept = PickingTask("db01", many=True)
		self.assertEqual(self.run_task(kept, StubUi())[0], ExitCode.OK)
		self.assertEqual(kept.picked, ("db01",))
		cancelled = PickingTask(many=True)
		self.assertEqual(self.run_task(cancelled, StubUi(checklists=[None]))[0], ExitCode.OK)
		self.assertIsNone(cancelled.picked)
		self.assertEqual(self.run_task(PickingTask(many=True), StubUi(unattended=True))[0], ExitCode.REFUSED)


# endregion
