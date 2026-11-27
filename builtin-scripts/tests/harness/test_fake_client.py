# region Imports

# Python native packages
import dataclasses
import unittest
from typing import Any, cast

# Non-native packages
from transitus import RpcError, TransitusClient

# Local packages
from transitus_sysadmin import Command, CommandResult, ExitCode, PrivilegeMode, RefusedError, SysadminRunner
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.testing import (
	CODE_TAB_OUT_OF_SCOPE,
	SENTINEL,
	SSH_TAB,
	SUDO_PROMPT_TEXT,
	CommandTable,
	FakeTransitusClient,
	FakeUi,
	HarnessError,
	LineParser,
)

from ._samples import WriteFileTask

# endregion

# region Globals

SHELL = {"completion": "marker"}
COMMANDS = [
	Command.argv("systemctl", "restart", "nginx.service", mutates=True, needs_root=True),
	Command.argv("printf", "%s\\n", "a b", "it's", "$(x)", mutates=False),
	Command.sh('df -B1 "$1" | tail -n 1', "/", mutates=False),
	Command.write_file("/etc/motd", ["# managed"], "0644"),
]

# endregion


# region Classes


class LineParserTests(unittest.TestCase):
	def test_it_is_the_inverse_of_render(self) -> None:
		for command in COMMANDS:
			for mode in PrivilegeMode:
				with self.subTest(command=command.head, mode=mode):
					display, used = LineParser.split(command.render(mode))
					self.assertEqual(display, command.display())
					self.assertEqual(used is not None, command.needs_root and mode is not PrivilegeMode.ROOT)

	def test_a_line_without_the_standard_prefix_is_refused(self) -> None:
		with self.assertRaises(HarnessError):
			LineParser.split("ls -l")


class FakeClientTests(unittest.TestCase):
	def setUp(self) -> None:
		self.ui = FakeUi()
		self.table = CommandTable().add("^uptime", CommandResult(0, "up 3 days"), mutates=False)
		self.client = FakeTransitusClient(self.table, self.ui)
		self.binding = SdkBinding(cast(TransitusClient, self.client), SSH_TAB.tab)

	def run_command(self, tab: int, **overrides: Any) -> Any:
		params: dict[str, Any] = {"tab": tab, "command": Command.argv("uptime", mutates=False).render(PrivilegeMode.NONE), "mode": "shell", "shell": SHELL, "timeout_ms": 5000}
		return self.client.tabs.run_command(**{**params, **overrides})

	def test_the_real_binding_runs_commands_through_the_table(self) -> None:
		result = self.binding.remote.run(Command.argv("uptime", mutates=False))
		self.assertEqual((result.exit_code, result.output), (0, "up 3 days"))
		self.assertEqual(self.client.terminal.calls[0].display, "uptime")
		self.assertEqual(self.client.calls[0][0], "tabs.run_command")

	def test_the_tab_facts_come_from_the_tab_and_session_lists(self) -> None:
		facts = self.binding.remote.tab_facts()
		self.assertEqual((facts.exists, facts.kind, facts.state, facts.session, facts.protocol), (True, "terminal", "connected", "s-1", "Ssh"))
		self.client.tab = dataclasses.replace(SSH_TAB, exists=False)
		self.assertFalse(self.binding.remote.tab_facts().exists)

	def test_a_call_naming_another_tab_gets_the_out_of_scope_error(self) -> None:
		with self.assertRaises(RpcError) as caught:
			self.run_command(6)
		self.assertEqual((caught.exception.code, caught.exception.kind), (CODE_TAB_OUT_OF_SCOPE, "tab_out_of_scope"))
		with self.assertRaises(RpcError):
			self.client.tabs.send_keys(tab=6, keys=["ctrl-c"])
		self.assertEqual(self.client.terminal.calls, [])
		other = SdkBinding(cast(TransitusClient, self.client), 6)
		with self.assertRaises(RefusedError):
			other.remote.run(Command.argv("uptime", mutates=False))
		self.assertFalse(other.remote.interrupt())

	def test_only_shell_mode_with_marker_completion_is_accepted(self) -> None:
		for overrides in ({"mode": "exec"}, {"shell": {"completion": "auto"}}, {"shell": None}):
			with self.subTest(overrides=overrides), self.assertRaises(HarnessError):
				self.run_command(SSH_TAB.tab, **overrides)

	def test_a_command_that_does_not_finish_is_the_timeout_error(self) -> None:
		self.table.add("^sleep", CommandResult(None, "", timed_out=True), mutates=False)
		self.assertTrue(self.binding.remote.run(Command.argv("sleep", "999", mutates=False)).timed_out)

	def test_ctrl_c_is_recorded_as_an_interrupt(self) -> None:
		self.assertTrue(self.binding.remote.interrupt())
		self.assertEqual(self.client.terminal.interrupts, 1)

	def test_dialogs_use_the_scripted_answers_and_result_shapes(self) -> None:
		self.ui.answer("confirm", True).answer("text", None).answer("secret", True)
		self.assertEqual(self.client.ui.confirm(message="go?", title="T", danger=True), {"confirmed": True})
		self.assertEqual(self.client.ui.input(message="name?"), {"submitted": False, "value": None})
		answer = self.client.ui.secret(message="password", label="Password")
		self.assertTrue(answer["submitted"])
		self.assertNotIn(SENTINEL, repr(self.client.calls))

	def test_a_secret_handle_is_resolved_to_the_secret_and_never_leaks(self) -> None:
		self.table.with_sudo_password()
		self.ui.answer("secret", True)
		reference = self.binding.ui.secret("sudo password")
		assert reference is not None
		result = self.binding.remote.run(Command.argv("sudo", "-v", "-p", SUDO_PROMPT_TEXT, mutates=False), secret=reference, secret_prompt=r"^\[transitus-sudo\] password: $")
		self.assertTrue(result.ok)
		self.assertTrue(self.client.terminal.calls[0].secret_fed)
		self.assertNotIn(SENTINEL, repr(self.client.calls) + repr(self.client.terminal.calls))

	def test_an_unknown_secret_handle_is_not_found(self) -> None:
		with self.assertRaises(RpcError) as caught:
			self.run_command(SSH_TAB.tab, secret_input={"handle": "sec_" + "0" * 32, "prompt": "^x$"})
		self.assertEqual(caught.exception.kind, "not_found")

	def test_connect_learns_the_bound_tab_from_run_info(self) -> None:
		binding = SdkBinding.connect(cast(TransitusClient, self.client))
		self.assertEqual(self.client.calls[0], ("run.info", {}))
		self.assertEqual(binding.remote.tab, SSH_TAB.tab)

	def test_progress_and_result_are_recorded_with_the_real_parameter_names(self) -> None:
		self.client.run.set_progress(fraction=0.5, message="x")
		self.client.run.set_progress(message="y")
		self.client.run.set_result(status="info", summary="s", rows=[{"label": "a", "value": "b"}])
		self.assertEqual(
			self.client.calls,
			[
				("run.set_progress", {"fraction": 0.5, "message": "x"}),
				("run.set_progress", {"message": "y"}),
				("run.set_result", {"status": "info", "summary": "s", "rows": [{"label": "a", "value": "b"}]}),
			],
		)


class FakeSdkRunTests(unittest.TestCase):
	"""A whole task through the real runner, the real binding and the fake SDK client."""

	def test_a_change_with_a_sudo_password_runs_end_to_end(self) -> None:
		table = CommandTable().with_sudo_password().add("^cat /etc/", CommandResult(0, ""), mutates=False).add("^sh -c 'umask", CommandResult(0, ""), mutates=True)
		ui = FakeUi().answer("confirm", True).answer("secret", True)
		client = FakeTransitusClient(table, ui)
		lines: list[str] = []
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=[], out=lines.append).run(WriteFileTask("a"))
		self.assertEqual(code, ExitCode.OK)
		self.assertEqual(client.terminal.interrupts, 0)
		client.log.assert_pure_before_confirm()
		self.assertEqual([call.display.split()[0] for call in client.terminal.calls if call.secret_fed], ["sudo"])
		self.assertEqual([call.display for call in client.terminal.calls][-1], "sudo -k")
		self.assertEqual(sum(1 for call in client.terminal.calls if call.mutates), 1)
		client.vault.assert_absent("\n".join(lines) + repr(client.calls), "the run log or the SDK calls")
		self.assertTrue(client.closed)

	def test_a_declined_plan_through_the_fake_sdk_applies_nothing(self) -> None:
		table = CommandTable().with_sudo_cached().add("^cat /etc/", CommandResult(0, ""), mutates=False)
		client = FakeTransitusClient(table, FakeUi().answer("confirm", False))
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=[], out=lambda text: None).run(WriteFileTask("a"))
		self.assertEqual(code, ExitCode.DECLINED)
		client.log.assert_nothing_applied_after_decline()


# endregion
