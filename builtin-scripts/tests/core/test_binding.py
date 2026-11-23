# region Imports

# Python native packages
import re
import unittest
from pathlib import Path
from typing import Any, cast

# Local packages
from transitus import RpcError, SecretHandle, TransitusClient, TransitusError
from transitus_sysadmin import CancelledError, Choice, Command, PrivilegeMode, RefusedError, ResultRow, ResultSection, ResultStatus, RunResult, SecretRef, StepFailedError
from transitus_sysadmin._binding import SdkBinding

from ._stubs import FakeClient, rpc_error

# endregion

# region Globals

TAB = 7
HANDLE = "sec_0123456789abcdef0123456789abcdef"
OUTPUT = {"completed_by": "marker", "exit_status": 0, "mode": "shell", "stdout": "done", "stderr": "", "truncated": False}
TABS = [
	{"id": 6, "kind": "terminal", "state": {"state": "connected"}, "title": "other", "session": "s-0"},
	{"id": TAB, "kind": "terminal", "state": {"state": "connected"}, "title": "web", "session": "s-1"},
]
SESSION = {"id": "s-1", "name": "web", "tags": [], "protocol": {"protocol": "Ssh", "host": "web"}}
# Names only the SDK client has; none of them may appear outside _binding.py.
SDK_NAMES = re.compile(
	r"\brun_command\b|\bsend_keys\b|\btabs\.list\b|\bsessions\.get\b|\brun\.info\b|\bui\.input\b|\bTransitusClient\b|^\s*(from|import) transitus\b", re.MULTILINE
)
PACKAGE = Path(__file__).resolve().parents[2] / "lib" / "transitus_sysadmin"

# endregion


# region Classes


class BindingTests(unittest.TestCase):
	def binding(self, replies: dict[str, Any]) -> tuple[SdkBinding, FakeClient]:
		client = FakeClient({"tabs.run_command": OUTPUT, **replies})
		return SdkBinding(cast(TransitusClient, client), TAB), client

	def test_commands_always_run_in_shell_mode_with_marker_completion(self) -> None:
		binding, client = self.binding({})
		command = Command.argv("systemctl", "is-active", "nginx.service", mutates=False, timeout_s=30, max_output_bytes=4096, needs_root=True)
		result = binding.remote.run(command, mode=PrivilegeMode.SUDO_CACHED)
		self.assertEqual(
			client.calls,
			[
				(
					"tabs.run_command",
					{
						"tab": TAB,
						"command": command.render(PrivilegeMode.SUDO_CACHED),
						"mode": "shell",
						"shell": {"completion": "marker"},
						"strip_ansi": True,
						"max_output_bytes": 4096,
						"timeout_ms": 30000,
					},
				)
			],
		)
		self.assertTrue(result.ok)
		self.assertEqual(result.output, "done")

	def test_a_secret_goes_only_as_the_handle_with_its_prompt(self) -> None:
		binding, client = self.binding({"ui.secret": {"submitted": True, "handle": SecretHandle(HANDLE)}})
		ref = binding.ui.secret("sudo password for alice", title="sudo")
		assert ref is not None
		self.assertIsInstance(ref, SecretRef)
		self.assertNotIn(HANDLE, repr(ref) + str(ref))
		binding.remote.run(Command.argv("sudo", "-v", mutates=False), secret=ref, secret_prompt="^x: $")
		method, params = client.calls[-1]
		self.assertEqual(method, "tabs.run_command")
		self.assertEqual(params["secret_input"], {"handle": HANDLE, "prompt": "^x: $"})
		self.assertEqual(client.calls[0], ("ui.secret", {"message": "sudo password for alice", "title": "sudo", "label": "Password"}))
		self.assertEqual(binding.redactor.redact(f"echo {HANDLE}"), "echo <secret>")

	def test_a_foreign_secret_reference_is_refused(self) -> None:
		binding, client = self.binding({})
		with self.assertRaises(RefusedError):
			binding.remote.run(Command.argv("sudo", "-v", mutates=False), secret=SecretRef(), secret_prompt="^x$")
		self.assertEqual(client.calls, [])

	def test_a_dismissed_secret_dialog_gives_none(self) -> None:
		binding, _ = self.binding({"ui.secret": {"submitted": False}})
		self.assertIsNone(binding.ui.secret("sudo password"))

	def test_binding_errors_become_refusals_without_the_command_line(self) -> None:
		for kind in ("tab_out_of_scope", "tab_not_bound", "tab_gone", "unavailable", "permission_denied"):
			with self.subTest(kind=kind):
				binding, _ = self.binding({"tabs.run_command": rpc_error(kind, "not this tab")})
				with self.assertRaises(RefusedError) as caught:
					binding.remote.run(Command.argv("useradd", "-m", "bob-the-builder", mutates=True))
				self.assertIn("useradd", str(caught.exception))
				self.assertNotIn("bob-the-builder", str(caught.exception))
				self.assertNotIn("LC_ALL", str(caught.exception))

	def test_a_timeout_is_a_timed_out_result(self) -> None:
		binding, _ = self.binding({"tabs.run_command": rpc_error("timeout", "timed out")})
		result = binding.remote.run(Command.argv("sleep", "999", mutates=False))
		self.assertTrue(result.timed_out)
		self.assertFalse(result.ok)

	def test_other_errors_are_failures(self) -> None:
		binding, _ = self.binding({"tabs.run_command": rpc_error("invalid_request", "bad")})
		with self.assertRaises(StepFailedError):
			binding.remote.run(Command.argv("true", mutates=False))

	def test_stderr_and_exit_status_come_back(self) -> None:
		binding, _ = self.binding({"tabs.run_command": {**OUTPUT, "exit_status": 2, "stdout": "a", "stderr": "b", "truncated": True}})
		result = binding.remote.run(Command.argv("false", mutates=False))
		self.assertEqual((result.exit_code, result.output, result.truncated), (2, "a\nb", True))

	def test_interrupt_sends_ctrl_c_to_the_bound_tab(self) -> None:
		binding, client = self.binding({"tabs.send_keys": None})
		self.assertTrue(binding.remote.interrupt())
		self.assertEqual(client.calls, [("tabs.send_keys", {"tab": TAB, "keys": ["ctrl-c"]})])
		failing, _ = self.binding({"tabs.send_keys": rpc_error("permission_denied")})
		self.assertFalse(failing.remote.interrupt())

	def test_tab_facts_read_the_tab_list_and_the_session(self) -> None:
		binding, client = self.binding({"tabs.list": TABS, "sessions.get": SESSION})
		facts = binding.remote.tab_facts()
		self.assertEqual((facts.tab, facts.exists, facts.kind, facts.state, facts.session, facts.protocol), (TAB, True, "terminal", "connected", "s-1", "Ssh"))
		self.assertEqual([call[0] for call in client.calls], ["tabs.list", "sessions.get"])
		self.assertEqual(client.calls[1][1], {"id": "s-1"})
		closed, _ = self.binding({"tabs.list": TABS[:1]})
		self.assertFalse(closed.remote.tab_facts().exists)
		deleted, _ = self.binding({"tabs.list": TABS, "sessions.get": rpc_error("not_found")})
		self.assertIsNone(deleted.remote.tab_facts().protocol)

	def test_dialogs_map_to_the_ui_methods(self) -> None:
		binding, client = self.binding(
			{
				"ui.confirm": {"confirmed": True},
				"ui.select": {"submitted": True, "value": "b"},
				"ui.checklist": {"submitted": True, "values": ["a"]},
				"ui.input": {"submitted": False},
			}
		)
		self.assertTrue(binding.ui.confirm("go?", title="T", danger=True))
		self.assertEqual(binding.ui.select("pick", [Choice("a"), Choice("b", "B", "the b")]), "b")
		self.assertEqual(binding.ui.checklist("check", [Choice("a", checked=True)], minimum=1), ["a"])
		self.assertIsNone(binding.ui.text("type", pattern="^x$"))
		self.assertEqual([call[0] for call in client.calls], ["ui.confirm", "ui.select", "ui.checklist", "ui.input"])
		self.assertEqual(client.calls[0][1], {"message": "go?", "title": "T", "danger": True})
		self.assertEqual(client.calls[1][1]["options"], [{"value": "a"}, {"value": "b", "label": "B", "description": "the b"}])
		self.assertEqual(client.calls[2][1]["options"], [{"value": "a", "checked": True}])
		self.assertEqual(client.calls[3][1]["pattern"], "^x$")

	def test_a_disabled_choice_is_sent_as_disabled_and_an_enabled_one_sends_no_key(self) -> None:
		binding, client = self.binding({"ui.select": {"submitted": True, "value": "a"}, "ui.checklist": {"submitted": True, "values": ["a"]}})
		options = [Choice("a", "A"), Choice("b", "B", "not on this host", disabled=True)]
		binding.ui.select("pick", options)
		binding.ui.checklist("check", [Choice("a", checked=True), Choice("b", "B", "not on this host", disabled=True)])
		self.assertEqual(client.calls[0][1]["options"], [{"value": "a", "label": "A"}, {"value": "b", "label": "B", "description": "not on this host", "disabled": True}])
		self.assertEqual(
			client.calls[1][1]["options"], [{"value": "a", "checked": True}, {"value": "b", "checked": False, "label": "B", "description": "not on this host", "disabled": True}]
		)

	def test_a_long_label_and_description_are_clipped_to_200_characters_and_a_long_value_is_refused(self) -> None:
		binding, client = self.binding({"ui.select": {"submitted": True, "value": "a"}, "ui.checklist": {"submitted": True, "values": ["a"]}})
		long = Choice("a", "l" * 250, "d" * 250)
		binding.ui.select("pick", [long])
		binding.ui.checklist("check", [long])
		for call in client.calls:
			option = call[1]["options"][0]
			self.assertEqual((option["label"], option["description"]), ("l" * 197 + "...", "d" * 197 + "..."))
			self.assertEqual(len(option["label"]), 200)
		fits = Choice("a", "l" * 200, "d" * 200)
		binding.ui.select("pick", [fits])
		self.assertEqual(client.calls[-1][1]["options"][0]["label"], "l" * 200)
		for dialog in (binding.ui.select, binding.ui.checklist):
			with self.assertRaises(RefusedError):
				dialog("pick", [Choice("v" * 201)])

	def test_an_unanswerable_dialog_is_a_refusal_and_a_cancel_is_a_cancel(self) -> None:
		binding, _ = self.binding({"ui.confirm": rpc_error("unavailable", "no window")})
		with self.assertRaises(RefusedError):
			binding.ui.confirm("go?")
		cancelled, _ = self.binding({"ui.confirm": rpc_error("cancelled")})
		with self.assertRaises(CancelledError):
			cancelled.ui.confirm("go?")

	def test_connect_learns_the_bound_tab_from_run_info(self) -> None:
		client = FakeClient({"run.info": {"tab": TAB, "any_tab": False, "attended": True}, "tabs.send_keys": None})
		binding = SdkBinding.connect(cast(TransitusClient, client))
		binding.remote.interrupt()
		self.assertEqual(client.calls[-1][1]["tab"], TAB)

	def test_an_unbound_run_is_refused_and_closed(self) -> None:
		for info in ({"tab": None, "any_tab": False, "attended": True}, {"any_tab": True, "attended": False}):
			with self.subTest(info=info):
				client = FakeClient({"run.info": info})
				with self.assertRaises(RefusedError):
					SdkBinding.connect(cast(TransitusClient, client))
				self.assertTrue(client.closed)

	def test_no_sdk_method_is_named_outside_the_binding(self) -> None:
		for path in sorted(PACKAGE.glob("*.py")):
			if path.name in ("_binding.py", "testing.py"):
				continue
			with self.subTest(module=path.name):
				self.assertIsNone(SDK_NAMES.search(path.read_text(encoding="utf-8")))


class ReporterTests(unittest.TestCase):
	def binding(self, replies: dict[str, Any]) -> tuple[SdkBinding, FakeClient]:
		client = FakeClient(replies)
		return SdkBinding(cast(TransitusClient, client), TAB), client

	def test_progress_sends_only_the_fields_that_are_set(self) -> None:
		binding, client = self.binding({"run.set_progress": None})
		binding.reporter.progress(0.5, "half")
		binding.reporter.progress(None, "working")
		binding.reporter.progress(0.2, None)
		binding.reporter.progress(None, None)
		self.assertEqual(
			client.calls,
			[
				("run.set_progress", {"fraction": 0.5, "message": "half"}),
				("run.set_progress", {"message": "working"}),
				("run.set_progress", {"fraction": 0.2}),
				("run.set_progress", {}),
			],
		)

	def test_a_progress_message_is_one_line_cut_to_the_limit(self) -> None:
		binding, client = self.binding({"run.set_progress": None})
		binding.reporter.progress(None, "a\nb")
		binding.reporter.progress(None, "m" * 201)
		self.assertEqual(client.calls[0][1], {"message": "a b"})
		message = client.calls[1][1]["message"]
		self.assertEqual((len(message), message.endswith(" [cut]")), (200, True))

	def test_a_result_sends_the_fields_of_run_set_result(self) -> None:
		binding, client = self.binding({"run.set_result": None})
		full = RunResult(ResultStatus.SUCCESS, "done", (ResultRow("a", "1"),), (ResultSection("S", "text", (ResultRow("k", "v"),), True), ResultSection("T")))
		self.assertIsNone(binding.reporter.result(full))
		self.assertIsNone(binding.reporter.result(RunResult()))
		self.assertEqual(
			client.calls,
			[
				(
					"run.set_result",
					{
						"status": "success",
						"summary": "done",
						"rows": [{"label": "a", "value": "1"}],
						"sections": [{"title": "S", "text": "text", "rows": [{"label": "k", "value": "v"}], "monospace": True}, {"title": "T"}],
					},
				),
				("run.set_result", {}),
			],
		)

	def test_an_older_transitus_turns_the_reporter_off_for_the_rest_of_the_run(self) -> None:
		binding, client = self.binding({"run.set_progress": rpc_error("unknown_method", "no method"), "run.set_result": None})
		binding.reporter.progress(0.1, "a")
		binding.reporter.progress(0.2, "b")
		self.assertIsNone(binding.reporter.result(RunResult(summary="x")))
		self.assertEqual([call[0] for call in client.calls], ["run.set_progress"])

	def test_the_method_not_found_code_also_turns_it_off(self) -> None:
		binding, client = self.binding({"run.set_result": RpcError(-32601, "no method", None)})
		self.assertIsNone(binding.reporter.result(RunResult(summary="x")))
		self.assertIsNone(binding.reporter.result(RunResult(summary="y")))
		self.assertEqual(len(client.calls), 1)

	def test_another_error_is_swallowed_for_progress_and_a_note_for_a_result(self) -> None:
		def closed(params: dict[str, Any]) -> None:
			raise TransitusError("closed")

		binding, client = self.binding({"run.set_progress": rpc_error("invalid_request", "bad fraction"), "run.set_result": rpc_error("invalid_request", "too long")})
		binding.reporter.progress(0.1, "a")
		binding.reporter.progress(0.2, "b")
		note = binding.reporter.result(RunResult(summary="x"))
		self.assertEqual(note, "Transitus did not take the report: too long (invalid_request)")
		self.assertEqual(len(client.calls), 3, "a failure does not turn it off")
		lost, _ = self.binding({"run.set_result": closed})
		self.assertEqual(lost.reporter.result(RunResult(summary="x")), "Transitus did not take the report: the connection failed (TransitusError)")

	def test_registered_secrets_are_redacted_in_progress_and_in_every_text_of_the_result(self) -> None:
		binding, client = self.binding({"run.set_progress": None, "run.set_result": None})
		binding.redactor.register("hunter2")
		binding.reporter.progress(0.5, "pw hunter2")
		binding.reporter.result(RunResult(None, "pw hunter2", (ResultRow("hunter2", f"v {HANDLE}"),), (ResultSection("hunter2 title", "hunter2", (ResultRow("k", "hunter2"),)),)))
		self.assertNotIn("hunter2", repr(client.calls))
		self.assertNotIn(HANDLE, repr(client.calls))
		self.assertEqual(client.calls[0][1], {"fraction": 0.5, "message": "pw <secret>"})
		self.assertEqual(client.calls[1][1]["summary"], "pw <secret>")

	def test_a_busy_tab_is_a_refusal(self) -> None:
		binding, _ = self.binding({"tabs.run_command": rpc_error("tab_busy", "another script holds this tab")})
		with self.assertRaises(RefusedError) as caught:
			binding.remote.run(Command.argv("uptime", mutates=False))
		self.assertIn("tab_busy", str(caught.exception))


# endregion
