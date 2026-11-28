"""`ExecRemote` and `ExecUi` with a stubbed `subprocess.run`: the command line reaches `docker exec` unchanged, exit codes and timeouts come
back as `CommandResult`, and the scripted dialogs answer the way the lanes rely on."""

# region Imports

# Python native packages
import subprocess
import unittest
from typing import Any

# Local packages
from transitus_sysadmin import Choice, Command, PrivilegeMode

from .exec_remote import Docker, ExecRemote, ExecUi

# endregion


# region Classes


class StubRunner:
	"""Stands in for `subprocess.run`: records each call and answers with the next scripted reply (a result or an exception)."""

	def __init__(self, *replies: "subprocess.CompletedProcess[bytes] | BaseException") -> None:
		self.replies = list(replies)
		self.calls: list[tuple[list[str], dict[str, Any]]] = []

	def __call__(self, argv: list[str], **options: Any) -> "subprocess.CompletedProcess[bytes]":
		self.calls.append((argv, options))
		reply = self.replies.pop(0)
		if isinstance(reply, BaseException):
			raise reply
		return reply


def completed(code: int, output: bytes = b"") -> "subprocess.CompletedProcess[bytes]":
	return subprocess.CompletedProcess(["docker"], code, stdout=output)


def remote_with(*replies: "subprocess.CompletedProcess[bytes] | BaseException") -> tuple[ExecRemote, StubRunner]:
	runner = StubRunner(*replies)
	return ExecRemote("box", Docker("docker", runner)), runner


class ExecRemoteTests(unittest.TestCase):
	def test_the_rendered_line_is_passed_to_sh_unchanged(self) -> None:
		remote, runner = remote_with(completed(0, b"ok\n"))
		command = Command.argv("printf", "%s\\n", 'it\'s $HOME `x` "y"', mutates=False)
		result = remote.run(command, mode=PrivilegeMode.ROOT)
		argv, options = runner.calls[0]
		self.assertEqual(argv[:6], ["docker", "exec", "box", "sh", "-c", f"{command.render(PrivilegeMode.ROOT)}; exit $?"])
		self.assertEqual(len(argv), 6)
		self.assertEqual((result.exit_code, result.output, result.ok), (0, "ok\n", True))
		self.assertEqual(options["timeout"], command.timeout_s)

	def test_a_root_command_has_no_sudo_in_root_mode_and_the_mode_decides_otherwise(self) -> None:
		remote, runner = remote_with(completed(0), completed(0))
		command = Command.argv("lvs", mutates=False, needs_root=True)
		remote.run(command, mode=PrivilegeMode.ROOT)
		remote.run(command, mode=PrivilegeMode.SUDO_CACHED)
		self.assertNotIn("sudo", runner.calls[0][0][5])
		self.assertIn("sudo -n", runner.calls[1][0][5])

	def test_a_failing_command_returns_its_exit_code_and_output(self) -> None:
		remote, _ = remote_with(completed(3, b"boom\n"))
		result = remote.run(Command.argv("false", mutates=False))
		self.assertEqual((result.exit_code, result.output, result.ok, result.timed_out), (3, "boom\n", False, False))

	def test_a_timeout_sets_timed_out_and_keeps_the_partial_output(self) -> None:
		remote, _ = remote_with(subprocess.TimeoutExpired(["docker"], 5, output=b"part"))
		result = remote.run(Command.argv("sleep", "9", mutates=False, timeout_s=5))
		self.assertEqual((result.exit_code, result.output, result.timed_out, result.ok), (None, "part", True, False))

	def test_output_past_the_limit_is_cut_and_marked(self) -> None:
		remote, _ = remote_with(completed(0, b"x" * 100))
		result = remote.run(Command.argv("yes", mutates=False, max_output_bytes=10))
		self.assertEqual((len(result.output), result.truncated), (10, True))

	def test_invalid_utf8_is_replaced_not_raised(self) -> None:
		remote, _ = remote_with(completed(0, b"a\xffb"))
		self.assertEqual(remote.run(Command.argv("cat", "f", mutates=False)).output, "a�b")

	def test_the_history_tells_which_commands_could_change_the_host(self) -> None:
		remote, _ = remote_with(completed(0), completed(0))
		remote.run(Command.argv("ls", mutates=False))
		remote.run(Command.argv("touch", "/x", mutates=True))
		self.assertEqual([command.head for command in remote.mutating], ["touch"])
		self.assertEqual(remote.displays(), ["ls", "touch /x"])

	def test_the_tab_is_a_connected_ssh_terminal_and_cannot_be_interrupted(self) -> None:
		remote, _ = remote_with()
		self.assertIsNone(remote.tab_facts().problem(mutating=True))
		self.assertFalse(remote.interrupt())


class ExecUiTests(unittest.TestCase):
	def test_confirm_is_accepted_unless_the_script_declines(self) -> None:
		self.assertTrue(ExecUi().confirm("Go?"))
		self.assertFalse(ExecUi(accept=False).confirm("Go?"))

	def test_a_typed_confirmation_is_answered_with_the_phrase_its_pattern_asks_for(self) -> None:
		self.assertEqual(ExecUi().text("Type it", pattern=r"^vg\-data\.1$"), "vg-data.1")

	def test_scripted_answers_are_used_in_order_then_the_defaults(self) -> None:
		options = [Choice("a"), Choice("b", checked=True), Choice("c", checked=True)]
		ui = ExecUi(selects=["c"], checklists=[["a"]], texts=["typed"])
		self.assertEqual(ui.select("Pick", options), "c")
		self.assertEqual(ui.select("Pick", options, default="b"), "b")
		self.assertEqual(ui.select("Pick", options), "a")
		self.assertEqual(ui.checklist("Tick", options), ["a"])
		self.assertEqual(ui.checklist("Tick", options), ["b", "c"])
		self.assertEqual(ui.text("Name", default="d"), "typed")
		self.assertEqual(ui.text("Name", default="d"), "d")
		self.assertIsNone(ui.text("Name"))

	def test_a_checklist_ticks_the_named_options_that_are_offered_and_nothing_else(self) -> None:
		ui = ExecUi(tick=frozenset({"a", "gone"}), checklists=[["b"]])
		options = [Choice("a"), Choice("b", checked=True)]
		self.assertEqual(ui.checklist("Tick", options), ["b"])
		self.assertEqual(ui.checklist("Tick", options), ["a"])

	def test_every_dialog_is_recorded_with_its_answer(self) -> None:
		ui = ExecUi()
		ui.confirm("Go?")
		ui.text("Name")
		self.assertEqual([(dialog.kind, dialog.answer) for dialog in ui.dialogs], [("confirm", True), ("text", None)])
		self.assertEqual(len(ui.asked("confirm")), 1)

	def test_the_offered_values_of_a_select_and_a_checklist_are_recorded(self) -> None:
		ui = ExecUi()
		ui.select("Pick", [Choice("a"), Choice("b")])
		ui.checklist("Tick", [Choice("c")])
		self.assertEqual([dialog.options for dialog in ui.dialogs], [("a", "b"), ("c",)])

	def test_a_secret_is_never_given(self) -> None:
		self.assertIsNone(ExecUi().secret("sudo password"))


# endregion
