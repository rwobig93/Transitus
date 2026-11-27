# region Imports

# Python native packages
import unittest

# Local packages
from transitus_sysadmin import Command, CommandResult, ExitCode, PrivilegeMode
from transitus_sysadmin.testing import (
	CommandTable,
	EventLog,
	FakeRemote,
	FakeUi,
	Harness,
	HarnessError,
	Invocation,
	UnexpectedCommand,
	assert_nothing_applied_after_decline,
	assert_pure_before_confirm,
)

from ._samples import WriteFileTask

# endregion

# region Globals

OK = CommandResult(0, "")

# endregion


# region Classes


class CommandTableTests(unittest.TestCase):
	def test_a_command_missing_from_a_strict_table_raises_and_names_it(self) -> None:
		remote = FakeRemote(CommandTable().add("^uname", CommandResult(0, "Linux")))
		self.assertEqual(remote.run(Command.argv("uname", "-r", mutates=False)).output, "Linux")
		with self.assertRaises(UnexpectedCommand) as caught:
			remote.run(Command.argv("rm", "/etc/passwd", mutates=True))
		self.assertIn("rm /etc/passwd", str(caught.exception))

	def test_a_lenient_table_answers_success_to_anything(self) -> None:
		remote = FakeRemote(CommandTable(strict=False))
		self.assertTrue(remote.run(Command.argv("anything", mutates=False)).ok)

	def test_the_first_matching_rule_wins_and_a_callable_sees_the_match(self) -> None:
		table = (
			CommandTable()
			.add(r"^cat /etc/(\w+)$", lambda invocation: CommandResult(0, f"file {invocation.match.group(1)}" if invocation.match else ""))
			.add("^cat", CommandResult(1, "other"))
		)
		remote = FakeRemote(table)
		self.assertEqual(remote.run(Command.argv("cat", "/etc/motd", mutates=False)).output, "file motd")
		self.assertEqual(remote.run(Command.argv("cat", "/var/x", mutates=False)).exit_code, 1)

	def test_matching_ignores_the_environment_prefix_and_sudo(self) -> None:
		remote = FakeRemote(CommandTable().add_exact("systemctl restart nginx.service", OK))
		remote.run(Command.argv("systemctl", "restart", "nginx.service", mutates=True, needs_root=True), mode=PrivilegeMode.SUDO_CACHED)
		self.assertTrue(remote.calls[0].line.startswith("command sudo -n env LC_ALL=C"))
		self.assertEqual(remote.calls[0].display, "systemctl restart nginx.service")

	def test_every_call_is_recorded_with_its_flags_and_log_position(self) -> None:
		remote = FakeRemote(CommandTable().add("^dnf", OK).add("^ls", OK))
		remote.run(Command.argv("dnf", "check-update", mutates=False, refresh=True))
		remote.run(Command.argv("ls", mutates=False))
		self.assertEqual([(call.display, call.mutates, call.refresh, call.position) for call in remote.calls], [("dnf check-update", False, True, 0), ("ls", False, False, 1)])

	def test_a_declared_mutates_must_agree_with_the_command(self) -> None:
		remote = FakeRemote(CommandTable().add("^lvextend", OK, mutates=True))
		with self.assertRaises(HarnessError):
			remote.run(Command.argv("lvextend", "-t", "x", mutates=False))

	def test_a_handler_may_decline_a_command(self) -> None:
		def only_whoami(invocation: Invocation) -> None:
			return None

		remote = FakeRemote(CommandTable().add_handler(only_whoami))
		with self.assertRaises(UnexpectedCommand):
			remote.run(Command.argv("whoami", mutates=False))


class OrderingTests(unittest.TestCase):
	def setUp(self) -> None:
		self.log = EventLog()
		self.ui = FakeUi(log=self.log)
		self.remote = FakeRemote(CommandTable().add("^(cat|dnf|systemctl)", OK), log=self.log)

	def read(self) -> None:
		self.remote.run(Command.argv("cat", "/etc/os-release", mutates=False))

	def change(self) -> None:
		self.remote.run(Command.argv("systemctl", "restart", "nginx.service", mutates=True))

	def test_reads_and_refreshes_before_the_confirm_pass(self) -> None:
		self.ui.answer("confirm", True)
		self.read()
		self.remote.run(Command.argv("dnf", "check-update", mutates=False, refresh=True))
		self.ui.confirm("go?")
		self.change()
		assert_pure_before_confirm(self.log)

	def test_a_mutating_command_before_the_confirm_fails(self) -> None:
		self.ui.answer("confirm", True)
		self.change()
		self.ui.confirm("go?")
		with self.assertRaises(HarnessError):
			assert_pure_before_confirm(self.log)

	def test_a_declined_confirm_does_not_open_the_gate(self) -> None:
		self.ui.answer("confirm", False)
		self.ui.confirm("go?")
		self.change()
		with self.assertRaises(HarnessError):
			assert_pure_before_confirm(self.log)

	def test_without_any_confirm_only_reads_may_have_run(self) -> None:
		self.read()
		assert_pure_before_confirm(self.log)
		self.change()
		with self.assertRaises(HarnessError):
			assert_pure_before_confirm(self.log)

	def test_a_mutating_command_after_a_declined_confirm_fails(self) -> None:
		self.ui.answer("confirm", False)
		self.read()
		self.ui.confirm("go?")
		assert_nothing_applied_after_decline(self.log)
		self.change()
		with self.assertRaises(HarnessError):
			assert_nothing_applied_after_decline(self.log)

	def test_a_dismissed_typed_confirmation_counts_as_a_decline(self) -> None:
		self.ui.answer("text", None)
		self.ui.text("type sda", pattern="^sda$")
		self.change()
		with self.assertRaises(HarnessError):
			assert_nothing_applied_after_decline(self.log)

	def test_the_decline_check_needs_a_decline(self) -> None:
		self.read()
		with self.assertRaises(HarnessError):
			assert_nothing_applied_after_decline(self.log)

	def test_commands_and_dialogs_share_one_sequence(self) -> None:
		self.ui.answer("confirm", True)
		self.read()
		self.ui.confirm("go?")
		self.change()
		self.assertEqual([(event.kind, event.position) for event in self.log.events], [("run", 0), ("prompt", 1), ("run", 2)])

	def test_the_real_runner_keeps_both_promises(self) -> None:
		accepted = Harness()
		accepted.table.add("^cat /etc/", OK, mutates=False).add("^sh -c 'umask", OK, mutates=True).with_sudo_cached()
		accepted.ui.answer("confirm", True)
		self.assertEqual(accepted.run(WriteFileTask("a")), ExitCode.OK)
		accepted.log.assert_pure_before_confirm()
		declined = Harness()
		declined.table.add("^cat /etc/", OK, mutates=False).add("^sh -c 'umask", OK, mutates=True).with_sudo_cached()
		declined.ui.answer("confirm", False)
		self.assertEqual(declined.run(WriteFileTask("a")), ExitCode.DECLINED)
		declined.log.assert_nothing_applied_after_decline()
		self.assertEqual([event.mutates for event in declined.log.runs() if event.mutates], [])


# endregion
