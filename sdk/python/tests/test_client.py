"""Tests of the transitus client against a real local API server.

The server is the `rpc_fixture` example of the transitus-script crate (a real RpcServer over a throwaway store); set TRANSITUS_RPC_FIXTURE to its
binary, or run scripts/python-client-tests.sh, which builds it. Run from the sdk/python directory (or after `pip install ./sdk/python`).
"""

# region Imports

# Python native packages
import json
import os
import pickle
import re
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar
from unittest import mock

# Local packages
import transitus
from transitus import (
	Api,
	ConnectionClosedError,
	ErrorKind,
	Field,
	FieldType,
	Folders,
	NotRunningError,
	Option,
	Outcome,
	Progress,
	ResultStatus,
	RpcError,
	Run,
	SecretHandle,
	Sessions,
	Tabs,
	TransitusClient,
	Ui,
	UntrustedServerError,
)
from transitus._default import DefaultClient
from transitus._transport import Channel, open_channel

# endregion

# region Globals

NIL_UUID = "00000000-0000-0000-0000-000000000000"
FIXTURE_ENV = "TRANSITUS_RPC_FIXTURE"
PYTHON_DIR = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = PYTHON_DIR.parent.parent / "examples" / "python"
STUB_SOURCE = PYTHON_DIR.parent.parent / "crates" / "transitus-script" / "typings" / "api.pyi"
SSH_PROTOCOL: dict[str, Any] = {
	"protocol": "Ssh",
	"host": "10.0.0.2",
	"port": 22,
	"auth_method": "Password",
	"algorithm_profile": None,
	"credential": None,
	"proxy": None,
}

# endregion


# region Classes


class FixtureServer:
	"""Runs the fixture binary and reads its endpoint and tokens; closing its stdin stops it."""

	def __init__(self, binary: str) -> None:
		self.__process = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
		assert self.__process.stdout is not None
		self.info: dict[str, Any] = json.loads(self.__process.stdout.readline())

	def stop(self) -> None:
		assert self.__process.stdin is not None
		self.__process.stdin.close()
		self.__process.wait(timeout=30)
		assert self.__process.stdout is not None
		self.__process.stdout.close()


class ServerTestCase(unittest.TestCase):
	server: FixtureServer

	@classmethod
	def setUpClass(cls) -> None:
		binary = os.environ.get(FIXTURE_ENV)
		if not binary:
			raise unittest.SkipTest(f"{FIXTURE_ENV} is not set; build the rpc_fixture example and point it at the binary")
		cls.server = FixtureServer(binary)

	@classmethod
	def tearDownClass(cls) -> None:
		cls.server.stop()

	def connect(self, token_key: str = "owner_token", endpoint_key: str = "endpoint") -> TransitusClient:
		client = TransitusClient.connect(self.server.info[endpoint_key], self.server.info[token_key])
		self.addCleanup(client.close)
		return client

	def run_example(self, script: str, token_key: str) -> "subprocess.CompletedProcess[str]":
		"""Runs an example script as a child process that reaches the fixture with the token `token_key` through a token file."""
		with tempfile.TemporaryDirectory() as directory:
			token_file = Path(directory) / "token"
			token_file.write_text(self.server.info[token_key], encoding="utf-8")
			if sys.platform != "win32":
				token_file.chmod(0o600)
			environment = {**os.environ, transitus.ENDPOINT_ENV: self.server.info["endpoint"], transitus.TOKEN_FILE_ENV: str(token_file)}
			installed_in = str(Path(transitus.__file__).resolve().parent.parent)
			environment["PYTHONPATH"] = os.pathsep.join(filter(None, [installed_in, environment.get("PYTHONPATH")]))

			return subprocess.run([sys.executable, str(EXAMPLES_DIR / script)], env=environment, capture_output=True, text=True, timeout=60, check=False)


class ApiRoundTripTests(ServerTestCase):
	def test_the_owner_token_reports_every_scope_and_the_version_matches(self) -> None:
		client = self.connect()

		self.assertEqual(
			client.scopes,
			[
				"sessions:read",
				"sessions:write",
				"profiles:write",
				"tabs:read",
				"tabs:write",
				"tabs:exec",
				"vault:list",
				"credentials:write",
				"credentials:assign",
				"secrets:read",
				"secrets:write",
				"export:write",
				"import:write",
				"tabs:forward",
				"ui:prompt",
				"tabs:any",
				"tabs:local",
			],
		)
		self.assertEqual(client.api.version(), {"major": 1, "minor": 8})

	def test_vault_find_maps_labels_to_ids_or_a_reason(self) -> None:
		client = self.connect()

		found = client.vault.find(labels=["netops-ro", "shared", "nothing"])

		self.assertEqual(
			found,
			{
				"matches": [
					{"label": "netops-ro", "id": "00000000-0000-0000-0000-6e65746f7073"},
					{"label": "shared", "id": None, "reason": "ambiguous"},
					{"label": "nothing", "id": None, "reason": "missing"},
				]
			},
		)

	def test_list_sessions_returns_the_fixture_sessions(self) -> None:
		client = self.connect()

		sessions = client.sessions.list()
		in_folder = client.sessions.list(folder=self.server.info["folder"])

		self.assertEqual(sorted(session["name"] for session in sessions), ["core-sw1", "core-sw2"])
		self.assertEqual(sessions, in_folder)
		self.assertEqual([folder["name"] for folder in client.folders.list()], ["Lab"])

	def test_a_session_is_created_updated_and_deleted(self) -> None:
		client = self.connect()

		created = client.sessions.create(folder=self.server.info["folder"], name="edge1", protocol=SSH_PROTOCOL, tags=["lab"])
		updated = client.sessions.update(session={**created, "name": "edge1-renamed"})
		fetched = client.sessions.get(id=created["id"])
		client.sessions.delete(id=created["id"])

		self.assertEqual(created["tags"], ["lab"])
		self.assertEqual(updated["name"], "edge1-renamed")
		self.assertEqual(fetched, updated)
		self.assertNotIn(created["id"], [session["id"] for session in client.sessions.list()])

	def test_a_profile_is_created_updated_and_deleted_and_a_keepalive_profile_has_no_default(self) -> None:
		client = self.connect()
		profile = {"kind": "keepalive", "id": NIL_UUID, "name": "Idle", "schema_version": 1, "protocol_keepalive": {"secs": 30, "nanos": 0}}

		created = client.profiles.create(kind="keepalive", profile=profile)
		updated = client.profiles.update(kind="keepalive", id=created["id"], profile={**created, "protocol_keepalive": {"secs": 45, "nanos": 0}})
		with self.assertRaises(RpcError) as no_default:
			client.profiles.set_default(kind="keepalive", id=created["id"])
		fetched = client.profiles.get(kind="keepalive", id=created["id"])
		with self.assertRaises(RpcError) as duplicate:
			client.profiles.create(kind="keepalive", profile=profile)
		deleted = client.profiles.delete(kind="keepalive", id=created["id"])

		self.assertNotEqual(created["id"], NIL_UUID)
		self.assertEqual(updated["protocol_keepalive"], {"secs": 45, "nanos": 0})
		self.assertEqual(fetched, updated)
		self.assertEqual(duplicate.exception.kind, "invalid_request")
		self.assertEqual(no_default.exception.kind, "invalid_request")
		self.assertEqual(deleted, {"reassigned": 0})
		self.assertEqual([p for p in client.profiles.list(kind="keepalive") if not p.get("builtin")], [])

	def test_a_protocol_profile_is_the_default_of_its_protocol_and_get_effective_names_where_values_come_from(self) -> None:
		client = self.connect()

		profile = client.profiles.create(kind="protocol_ssh", profile={"kind": "protocol_ssh", "name": "Team", "endpoint": {"port": 2200}, "login": {"username": "ops"}})
		client.profiles.set_default(kind="protocol_ssh", id=profile["id"])
		session = client.sessions.create(name="edge2", protocol={"protocol": "Ssh", "host": "10.0.0.3"})
		effective = client.sessions.get_effective(id=session["id"])
		client.sessions.update(session={**session, "protocol_profile": profile["id"]})
		named = client.sessions.get_effective(id=session["id"])
		client.sessions.delete(id=session["id"])
		deleted = client.profiles.delete(kind="protocol_ssh", id=profile["id"])

		self.assertEqual(client.profiles.get_default(kind="protocol_ssh"), None)
		self.assertNotIn("port", session["protocol"])
		self.assertEqual(effective["settings"]["endpoint"]["port"], 2200)
		self.assertEqual(effective["sources"]["endpoint.port"], {"source": "default_profile", "id": profile["id"], "name": "Team"})
		self.assertEqual(named["parent"], {"kind": "profile", "id": profile["id"], "name": "Team"})
		self.assertEqual(deleted, {"reassigned": 0})

	def test_a_server_error_carries_its_code_and_kind(self) -> None:
		client = self.connect()

		with self.assertRaises(RpcError) as missing:
			client.sessions.get(id="00000000-0000-0000-0000-000000000000")
		with self.assertRaises(RpcError) as unknown:
			client.call("sessions.nope")
		with self.assertRaises(RpcError) as invalid:
			client.call("sessions.get", {"wrong": 1})

		self.assertEqual((missing.exception.code, missing.exception.kind), (-32003, "not_found"))
		self.assertEqual(unknown.exception.code, -32601)
		self.assertEqual(invalid.exception.code, -32602)
		self.assertEqual(client.api.version(), {"major": 1, "minor": 8}, "the connection survives a method error")

	def test_wait_for_requires_a_timeout(self) -> None:
		client = self.connect()

		with self.assertRaises(RpcError) as raised:
			client.tabs.wait_for(tab=1, pattern="$ ")

		self.assertEqual(raised.exception.kind, "invalid_request")

	def test_run_command_requires_a_timeout_and_returns_the_full_result(self) -> None:
		client = self.connect()

		with self.assertRaises(RpcError) as missing:
			client.tabs.run_command(tab=1, command="uptime")
		with self.assertRaises(RpcError) as exec_with_shell:
			client.tabs.run_command(tab=1, command="uptime", timeout_ms=1000, mode="exec", shell={"completion": "idle"})
		result = client.tabs.run_command(tab=1, command="uptime", timeout_ms=1000)
		shell = client.tabs.run_command(tab=2, command="uptime", timeout_ms=1000, mode="shell")

		self.assertEqual(missing.exception.kind, "invalid_request")
		self.assertEqual(exec_with_shell.exception.kind, "invalid_request")
		self.assertEqual(result, {"mode": "exec", "stdout": "ran: uptime", "stderr": "", "exit_status": 0, "signal": None, "truncated": False, "completed_by": "exit"})
		self.assertEqual(shell["mode"], "shell")
		self.assertIsNone(shell["exit_status"])
		self.assertEqual(shell["completed_by"], "prompt")

	def test_the_fixture_has_two_open_terminal_tabs(self) -> None:
		client = self.connect()

		tabs = client.tabs.list()

		self.assertEqual([(tab["id"], tab["kind"], tab["state"]["state"]) for tab in tabs], [(1, "terminal", "connected"), (2, "terminal", "connected")])

	def test_read_text_checks_its_limits_and_needs_a_host_that_reads_tabs(self) -> None:
		client = self.connect()

		with self.assertRaises(RpcError) as too_many:
			client.tabs.read_text(tab=1, max_lines=10001)
		with self.assertRaises(RpcError) as headless:
			client.tabs.read_text(tab=1, from_line=0, max_lines=10, include_screen=True)

		self.assertEqual(too_many.exception.kind, "invalid_request")
		self.assertEqual(headless.exception.kind, "unavailable")


class ScopeAndAuthTests(ServerTestCase):
	def test_a_read_only_token_is_refused_a_write_by_the_server(self) -> None:
		client = self.connect("read_only_token")

		self.assertEqual(client.scopes, ["sessions:read"])
		self.assertEqual(len(client.sessions.list()), 2)
		with self.assertRaises(RpcError) as raised:
			client.sessions.create(folder=self.server.info["folder"], name="blocked", protocol=SSH_PROTOCOL)

		self.assertEqual((raised.exception.code, raised.exception.kind), (-32002, "permission_denied"))
		self.assertEqual(len(client.sessions.list()), 2, "nothing was created")

	def test_the_import_namespace_is_reached_with_a_trailing_underscore(self) -> None:
		client = self.connect("read_only_token")

		with self.assertRaises(RpcError) as raised:
			client.import_.apply(path=str(Path(tempfile.gettempdir()) / "backup.txexport"), passphrase=SecretHandle("sec_00000000000000000000000000000000"))

		self.assertEqual((raised.exception.code, raised.exception.kind), (-32002, "permission_denied"))
		self.assertIn("import:write", raised.exception.message)

	def test_a_read_only_token_is_refused_run_command_by_the_server(self) -> None:
		client = self.connect("read_only_token")

		with self.assertRaises(RpcError) as raised:
			client.tabs.run_command(tab=1, command="uptime", timeout_ms=1000)

		self.assertEqual((raised.exception.code, raised.exception.kind), (-32002, "permission_denied"))
		self.assertIn("tabs:exec", raised.exception.message)

	def test_a_read_only_token_is_refused_read_text_by_the_server(self) -> None:
		client = self.connect("read_only_token")

		with self.assertRaises(RpcError) as raised:
			client.tabs.read_text(tab=1)

		self.assertEqual((raised.exception.code, raised.exception.kind), (-32002, "permission_denied"))
		self.assertIn("tabs:read", raised.exception.message)

	def test_a_token_bound_to_a_tab_is_refused_every_other_tab(self) -> None:
		client = self.connect("bound_token")

		with self.assertRaises(RpcError) as other:
			client.tabs.send_text(tab=2, text="x")
		with self.assertRaises(RpcError) as other_command:
			client.tabs.run_command(tab=2, command="uptime", timeout_ms=1000)
		with self.assertRaises(RpcError) as current:
			client.broadcast.send(target={"kind": "current_tab"}, text="x")
		own = client.tabs.run_command(tab=1, command="uptime", timeout_ms=1000)

		self.assertEqual((other.exception.code, other.exception.kind), (-32014, "tab_out_of_scope"))
		self.assertIn("tabs:any", other.exception.message)
		self.assertEqual(other_command.exception.kind, "tab_out_of_scope")
		self.assertEqual(current.exception.kind, "tab_out_of_scope")
		self.assertEqual(own["stdout"], "ran: uptime", "its own tab is reachable")

	def test_a_token_with_the_any_tab_scope_reaches_every_tab(self) -> None:
		client = self.connect("any_tab_token")

		client.tabs.send_text(tab=2, text="x")
		output = client.tabs.run_command(tab=2, command="uptime", timeout_ms=1000)

		self.assertIn("tabs:any", client.scopes)
		self.assertEqual(output["stdout"], "ran: uptime")

	def test_run_info_reports_the_binding_of_the_token_without_a_scope(self) -> None:
		bound = self.connect("bound_token").run.info()
		any_tab = self.connect("any_tab_token").run.info()
		unattended = self.connect("unattended_token").run.info()

		self.assertEqual(bound, {"tab": 1, "any_tab": False, "attended": True, "label": "bound.py"})
		self.assertEqual(any_tab, {"tab": None, "any_tab": True, "attended": True, "label": "any.py"})
		self.assertEqual(unattended, {"tab": None, "any_tab": False, "attended": False, "label": "unattended.py"})

	def test_a_run_reports_progress_and_a_result_without_a_scope(self) -> None:
		client = self.connect("bound_token")

		progress = client.run.set_progress(fraction=0.5, message="x")
		result = client.run.set_result(status="success", summary="done", rows=[{"label": "a", "value": "1"}])

		self.assertIsNone(progress)
		self.assertIsNone(result)

	def test_a_read_only_token_is_refused_a_profile_write_by_the_server(self) -> None:
		client = self.connect("read_only_token")
		profile = {"kind": "keepalive", "id": NIL_UUID, "name": "Blocked", "schema_version": 1}

		with self.assertRaises(RpcError) as raised:
			client.profiles.create(kind="keepalive", profile=profile)

		self.assertEqual((raised.exception.code, raised.exception.kind), (-32002, "permission_denied"))
		self.assertEqual([p for p in client.profiles.list(kind="keepalive") if not p.get("builtin")], [], "nothing was created")

	def test_a_wrong_token_is_rejected_and_the_connection_closed(self) -> None:
		with self.assertRaises(RpcError) as raised:
			TransitusClient.connect(self.server.info["endpoint"], "0" * 64)

		self.assertEqual((raised.exception.code, raised.exception.kind), (-32001, "permission_denied"))

	def test_a_request_before_authenticating_closes_the_connection(self) -> None:
		channel = open_channel(self.server.info["endpoint"])
		self.addCleanup(channel.close)
		channel.send_line(b'{"jsonrpc":"2.0","id":1,"method":"sessions.list","params":{}}')

		self.assertEqual(json.loads(channel.read_line())["error"]["code"], -32001)
		with self.assertRaises(ConnectionClosedError):
			channel.read_line()

	@unittest.skipUnless(sys.platform == "win32", "the Windows check compares the pipe server's user SID")
	def test_a_pipe_served_by_another_user_is_not_trusted(self) -> None:
		with mock.patch("transitus._transport.WindowsIdentity.current_user_sid", return_value="S-1-5-18"), self.assertRaises(UntrustedServerError):
			TransitusClient.connect(self.server.info["endpoint"], self.server.info["owner_token"])

	def test_the_endpoint_and_token_file_come_from_the_environment(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			token_file = Path(directory) / "token"
			token_file.write_text(self.server.info["read_only_token"] + "\n", encoding="utf-8")
			if sys.platform != "win32":
				token_file.chmod(0o600)
			environment = {transitus.ENDPOINT_ENV: self.server.info["endpoint"], transitus.TOKEN_FILE_ENV: str(token_file)}

			with mock.patch.dict(os.environ, environment), TransitusClient.connect() as client:
				self.assertEqual(client.scopes, ["sessions:read"])

	@unittest.skipIf(sys.platform == "win32", "file modes are a POSIX concept")
	def test_a_token_file_other_users_can_read_is_refused(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			token_file = Path(directory) / "token"
			token_file.write_text(self.server.info["owner_token"], encoding="utf-8")
			token_file.chmod(0o640)

			with mock.patch.dict(os.environ, {transitus.TOKEN_FILE_ENV: str(token_file)}), self.assertRaises(transitus.TransitusError) as raised:
				TransitusClient.connect(self.server.info["endpoint"])

		self.assertIn("owner-only", str(raised.exception))

	def test_the_list_sessions_example_prints_the_fixture_sessions(self) -> None:
		result = self.run_example("example_list_sessions.py", "read_only_token")

		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertEqual(sorted(line.split("\t")[0] for line in result.stdout.splitlines()), ["core-sw1", "core-sw2"])

	def test_the_prompt_example_prints_the_checked_options_and_the_field_defaults(self) -> None:
		result = self.run_example("example_prompt.py", "prompt_token")

		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertEqual(result.stdout.splitlines(), ["checks: disk, load", "folder=Lab dry_run=True"])

	def test_the_errors_example_reports_a_missing_session_as_not_found(self) -> None:
		result = self.run_example("example_errors.py", "read_only_token")

		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertTrue(result.stdout.startswith("no such session: "), result.stdout)

	def test_the_tab_command_example_asks_to_start_from_a_tab_when_the_run_has_none(self) -> None:
		result = self.run_example("example_tab_command.py", "owner_token")

		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertEqual(result.stdout.strip(), "start this script from a terminal tab")


class PromptTests(ServerTestCase):
	def test_a_confirm_and_a_select_round_trip_to_the_host_that_answers(self) -> None:
		client = self.connect()
		options = [{"value": "off", "label": "Off", "disabled": True}, {"value": "lab", "label": "Lab"}, {"value": "prod"}]

		confirmed = client.ui.confirm(message="ok?")
		picked = client.ui.select(options=options)

		self.assertEqual(confirmed, {"confirmed": True})
		self.assertEqual(picked, {"submitted": True, "value": "lab"}, "the first option that is not disabled")

	def test_a_form_and_a_checklist_return_what_the_host_accepted(self) -> None:
		client = self.connect()

		checked = client.ui.checklist(options=[{"value": "a", "checked": True}, {"value": "b"}])
		form = client.ui.form(fields=[{"name": "dry_run", "type": "boolean", "default": True}, {"name": "note", "type": "string", "default": "x"}])

		self.assertEqual(checked, {"submitted": True, "values": ["a"]})
		self.assertEqual(form, {"submitted": True, "values": {"dry_run": True, "note": "x"}})

	def test_an_unattended_token_gets_the_default_or_an_unavailable_error(self) -> None:
		client = self.connect("unattended_token")

		with self.assertRaises(RpcError) as without_default:
			client.ui.confirm(message="ok?")
		with self.assertRaises(RpcError) as secret:
			client.ui.secret(label="password")
		defaulted = client.ui.confirm(message="ok?", default=True)
		selected = client.ui.select(options=[{"value": "a"}, {"value": "b"}], default="b")

		self.assertEqual(without_default.exception.kind, "unavailable")
		self.assertEqual(secret.exception.kind, "unavailable")
		self.assertEqual(defaulted, {"confirmed": True})
		self.assertEqual(selected, {"submitted": True, "value": "b"})

	def test_an_invalid_question_is_refused_before_the_host_sees_it(self) -> None:
		client = self.connect()

		with self.assertRaises(RpcError) as raised:
			client.ui.select(options=[{"value": "a"}], default="missing")

		self.assertEqual(raised.exception.kind, "invalid_request")

	def test_a_token_without_the_prompt_scope_is_refused_ui(self) -> None:
		client = self.connect("read_only_token")

		with self.assertRaises(RpcError) as raised:
			client.ui.confirm(message="ok?")

		self.assertEqual(raised.exception.kind, "permission_denied")
		self.assertIn("ui:prompt", raised.exception.message)


class SecretRoundTripTests(ServerTestCase):
	def test_ui_secret_returns_a_handle_that_never_shows_and_reaches_run_command_only_by_the_server(self) -> None:
		client = self.connect("any_tab_token")

		answer = client.ui.secret(label="sudo password")
		handle = answer["handle"]
		output = client.tabs.run_command(tab=1, mode="shell", timeout_ms=1000, command="sudo -S true", secret_input={"handle": handle, "prompt": "^pw: $"})

		self.assertTrue(answer["submitted"])
		self.assertIsInstance(handle, SecretHandle)
		for shown in [str(handle), repr(handle), f"{handle}", repr(answer), str(answer)]:
			self.assertIn("<secret>", shown)
			self.assertNotIn("sec_", shown)
		with self.assertRaises(TypeError):
			pickle.dumps(handle)
		self.assertTrue(json.loads(json.dumps({"handle": handle}))["handle"].startswith("sec_"))
		self.assertEqual(output["stdout"], f"ran: sudo -S true [typed {self.server.info['typed_secret_len']} bytes after ^pw: $]")

	def test_a_secret_form_field_is_a_handle_too(self) -> None:
		client = self.connect("any_tab_token")

		answer = client.ui.form(fields=[{"name": "user", "type": "string", "default": "root"}, {"name": "pw", "type": "secret"}])

		self.assertEqual(answer["values"]["user"], "root")
		self.assertIsInstance(answer["values"]["pw"], SecretHandle)

	def test_a_handle_of_another_run_is_unknown(self) -> None:
		first = self.connect("any_tab_token")
		second = self.connect("bound_token")
		handle = first.ui.secret(label="password")["handle"]

		with self.assertRaises(RpcError) as raised:
			second.tabs.run_command(tab=1, mode="shell", timeout_ms=1000, command="sudo -S true", secret_input={"handle": handle, "prompt": "^pw: $"})

		self.assertEqual(raised.exception.kind, "invalid_request")
		self.assertIn("unknown secret handle", raised.exception.message)

	def test_a_handle_is_refused_as_text_to_type(self) -> None:
		client = self.connect("any_tab_token")
		handle = client.ui.secret(label="password")["handle"]

		with self.assertRaises(RpcError) as raised:
			client.tabs.send_text(tab=1, text=handle)

		self.assertEqual(raised.exception.kind, "invalid_request")


class ScriptSecretTests(ServerTestCase):
	def refused(self, client: TransitusClient, name: str) -> RpcError:
		with self.assertRaises(RpcError) as raised:
			client.secrets.get(name=name)
		return raised.exception

	def test_a_listed_and_allowed_script_reads_its_secret(self) -> None:
		secrets = self.server.info["script_secrets"]

		netbox = self.connect("netbox_sync_token").secrets.get(name="netbox")
		nautobot = self.connect("nautobot_sync_token").secrets.get(name="nautobot")

		self.assertEqual(netbox, {"value": secrets["netbox"]})
		self.assertTrue(netbox["value"].startswith("nbt_"))
		self.assertEqual(nautobot, {"value": secrets["nautobot"]})

	def test_a_name_the_manifest_does_not_list_is_refused(self) -> None:
		error = self.refused(self.connect("netbox_sync_token"), "nautobot")

		self.assertEqual(error.kind, "permission_denied")
		self.assertIn("not listed in this script's manifest", error.message)

	def test_a_script_the_secret_does_not_allow_is_refused(self) -> None:
		error = self.refused(self.connect("other_script_token"), "netbox")

		self.assertEqual(error.kind, "permission_denied")
		self.assertIn("script `tools/other.py` is not allowed to use script secret `netbox`", error.message)

	def test_a_token_without_the_scope_or_a_script_learns_nothing(self) -> None:
		no_scope = self.refused(self.connect("prompt_token"), "netbox")
		owner = self.refused(self.connect(), "netbox")

		self.assertEqual(no_scope.kind, "permission_denied")
		self.assertIn("secrets:read", no_scope.message)
		self.assertNotIn("netbox", no_scope.message)
		self.assertIn("only a script run", owner.message)

	def test_a_locked_vault_is_unavailable(self) -> None:
		error = self.refused(self.connect("locked_netbox_sync_token", "locked_endpoint"), "netbox")

		self.assertEqual(error.kind, "unavailable")

	def test_a_missing_secret_is_not_found_until_a_listed_script_writes_it(self) -> None:
		client = self.connect("other_script_token")

		missing = self.refused(client, "missing")
		created = client.secrets.set(name="missing", value="written-by-other")
		replaced = client.secrets.set(name="missing", value="written-again")
		read = client.secrets.get(name="missing")
		with self.assertRaises(RpcError) as swapped:
			client.secrets.set(name="netbox", value="swapped")

		self.assertEqual((missing.code, missing.kind), (-32003, "not_found"))
		self.assertIn("no script secret `missing`", missing.message)
		self.assertEqual(created, {"created": True})
		self.assertEqual(replaced, {"created": False})
		self.assertEqual(read, {"value": "written-again"})
		self.assertEqual(swapped.exception.kind, "permission_denied")


class EndpointTrustTests(unittest.TestCase):
	def test_an_endpoint_nobody_serves_is_not_running(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			if sys.platform == "win32":
				endpoint = rf"\\.\pipe\transitus-test-absent-{Path(directory).name}"
			else:
				os.chmod(directory, 0o700)
				endpoint = os.path.join(directory, "api.sock")

			with self.assertRaises(NotRunningError):
				TransitusClient.connect(endpoint, "token")

	@unittest.skipIf(sys.platform == "win32", "the Windows check compares the pipe server's user SID")
	def test_a_socket_in_a_directory_others_can_enter_is_not_trusted(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			os.chmod(directory, 0o755)

			with self.assertRaises(UntrustedServerError):
				TransitusClient.connect(os.path.join(directory, "api.sock"), "token")


class ScriptedChannel(Channel):
	"""A channel whose server answers each request with the next canned reply: an error code (None for a success) with its kind."""

	def __init__(self, replies: list[tuple[int | None, str | None]]) -> None:
		super().__init__()
		self.replies = replies
		self.requests: list[dict[str, Any]] = []
		self.__pending = b""

	def _send(self, data: bytes) -> None:
		request = json.loads(data)
		self.requests.append(request)
		code, kind = self.replies.pop(0)
		if code is None:
			reply: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"], "result": {"ok": True}}
		else:
			reply = {"jsonrpc": "2.0", "id": request["id"], "error": {"code": code, "message": "too many requests, slow down", "data": {"kind": kind}}}
		self.__pending = json.dumps(reply).encode() + b"\n"

	def _recv(self, size: int) -> bytes:
		data, self.__pending = self.__pending[:size], self.__pending[size:]
		return data

	def close(self) -> None:
		pass


class RateLimitRetryTests(unittest.TestCase):
	LIMITED = (-32010, "resource_limit")

	def client(self, replies: list[tuple[int | None, str | None]]) -> tuple[TransitusClient, ScriptedChannel]:
		channel = ScriptedChannel(replies)
		return TransitusClient(channel, []), channel

	def test_a_request_the_rate_limit_refused_is_sent_again_until_it_is_answered(self) -> None:
		client, channel = self.client([self.LIMITED, self.LIMITED, (None, None)])

		with mock.patch("transitus.client.time.sleep") as sleep:
			result = client.call("run.set_progress", {"fraction": 0.5})

		self.assertEqual(result, {"ok": True})
		self.assertEqual(len(channel.requests), 3)
		self.assertEqual([call.args[0] for call in sleep.call_args_list], [0.05, 0.1])
		self.assertEqual(len({request["id"] for request in channel.requests}), 3)

	def test_the_pause_doubles_up_to_one_second_and_the_error_is_raised_after_eight_tries(self) -> None:
		client, channel = self.client([self.LIMITED] * 8)

		with mock.patch("transitus.client.time.sleep") as sleep, self.assertRaises(RpcError) as refused:
			client.call("sessions.list")

		self.assertEqual((refused.exception.code, refused.exception.kind), self.LIMITED)
		self.assertEqual(len(channel.requests), 8)
		self.assertEqual([call.args[0] for call in sleep.call_args_list], [0.05, 0.1, 0.2, 0.4, 0.8, 1.0, 1.0])

	def test_any_other_error_is_raised_at_once(self) -> None:
		client, channel = self.client([(-32004, "not_found")])

		with mock.patch("transitus.client.time.sleep") as sleep, self.assertRaises(RpcError):
			client.call("sessions.get", {"id": NIL_UUID})

		self.assertEqual(len(channel.requests), 1)
		sleep.assert_not_called()


class SecretHandleTests(unittest.TestCase):
	HANDLE = "sec_00112233445566778899aabbccddeeff"

	def test_a_handle_never_prints_and_cannot_be_pickled_or_joined(self) -> None:
		handle = SecretHandle(self.HANDLE)

		for shown in [str(handle), repr(handle), f"{handle}", f"{handle!r}", "%s" % handle, format(handle, ">10")]:  # noqa: UP031 - %-formatting is one of the paths under test
			self.assertNotIn(self.HANDLE, shown)
			self.assertIn("<secret>", shown)
		self.assertNotIn(self.HANDLE, repr({"handle": handle}))
		for attempt in [lambda: handle + "x", lambda: "x" + handle, lambda: pickle.dumps(handle)]:
			with self.assertRaises(TypeError):
				attempt()

	def test_json_sends_the_handle_itself(self) -> None:
		self.assertEqual(json.dumps({"handle": SecretHandle(self.HANDLE)}), json.dumps({"handle": self.HANDLE}))

	def test_call_wraps_the_handles_of_ui_secret_and_the_secret_fields_of_ui_form(self) -> None:
		client = TransitusClient(mock.Mock(), [])
		form = {"fields": [{"name": "user", "type": "string"}, {"name": "pw", "type": "secret"}]}
		answers = {
			"ui.secret": {"submitted": True, "handle": self.HANDLE},
			"ui.form": {"submitted": True, "values": {"user": self.HANDLE, "pw": self.HANDLE}},
			"tabs.list": [{"title": self.HANDLE}],
		}

		with mock.patch.object(TransitusClient, "_TransitusClient__exchange", side_effect=lambda _c, _i, method, _p: answers[method]):
			secret = client.ui.secret(label="sudo password")
			values = client.ui.form(**form)["values"]
			tabs = client.tabs.list()

		self.assertIsInstance(secret["handle"], SecretHandle)
		self.assertEqual(str(secret["handle"]), "<secret>")
		self.assertIsInstance(values["pw"], SecretHandle)
		self.assertNotIsInstance(values["user"], SecretHandle)
		self.assertNotIsInstance(tabs[0]["title"], SecretHandle)


class DefaultEnvironmentTestCase(ServerTestCase):
	def use_environment(self, token_key: str = "owner_token") -> None:
		"""Points the environment at the fixture the way the script runner does, and closes the shared client when the test ends."""
		directory = tempfile.TemporaryDirectory()
		self.addCleanup(directory.cleanup)
		token_file = Path(directory.name) / "token"
		token_file.write_text(self.server.info[token_key], encoding="utf-8")
		if sys.platform != "win32":
			token_file.chmod(0o600)
		patcher = mock.patch.dict(os.environ, {transitus.ENDPOINT_ENV: self.server.info["endpoint"], transitus.TOKEN_FILE_ENV: str(token_file)})
		patcher.start()
		self.addCleanup(patcher.stop)
		self.addCleanup(DefaultClient.close)
		DefaultClient.close()


class DefaultClientTests(DefaultEnvironmentTestCase):
	def test_importing_the_namespace_classes_connects_to_nothing(self) -> None:
		environment = {**os.environ, transitus.ENDPOINT_ENV: str(Path(tempfile.gettempdir()) / "transitus-absent-endpoint"), transitus.TOKEN_FILE_ENV: ""}
		installed_in = str(Path(transitus.__file__).resolve().parent.parent)
		environment["PYTHONPATH"] = os.pathsep.join(filter(None, [installed_in, environment.get("PYTHONPATH")]))

		result = subprocess.run(
			[sys.executable, "-c", "import transitus; from transitus import Sessions, Tabs, Ui, Run; print('imported')"],
			env=environment,
			capture_output=True,
			text=True,
			timeout=60,
			check=False,
		)

		self.assertEqual((result.returncode, result.stdout.strip()), (0, "imported"), result.stderr)

	def test_the_first_call_connects_and_every_namespace_shares_that_one_connection(self) -> None:
		self.use_environment()

		with mock.patch.object(TransitusClient, "connect", wraps=TransitusClient.connect) as connect:
			self.assertFalse(DefaultClient.is_connected())
			sessions = Sessions.list()
			folders = Folders.list()
			version = Api.version()

		self.assertEqual(sorted(session["name"] for session in sessions), ["core-sw1", "core-sw2"])
		self.assertEqual([folder["name"] for folder in folders], ["Lab"])
		self.assertEqual(version, {"major": 1, "minor": 8})
		self.assertEqual(connect.call_count, 1)
		self.assertTrue(DefaultClient.is_connected())

	def test_the_connection_is_closed_by_the_function_registered_for_exit(self) -> None:
		self.use_environment()

		with mock.patch("transitus._default.atexit.register") as register, mock.patch.object(DefaultClient, "_DefaultClient__registered", False):
			Sessions.list()
			Tabs.list()
			registered = register.call_args.args[0]
			register.assert_called_once()
			self.assertTrue(DefaultClient.is_connected())

			registered()

		self.assertFalse(DefaultClient.is_connected())

	def test_an_explicit_client_is_independent_of_the_shared_one(self) -> None:
		self.use_environment()
		explicit = self.connect()

		Sessions.list()
		explicit.close()
		DefaultClient.close()

		self.assertEqual(len(Sessions.list()), 2, "the shared client connects again after it was closed")
		self.assertEqual(self.connect().api.version(), {"major": 1, "minor": 8})

	def test_threads_share_one_connection_on_first_use(self) -> None:
		self.use_environment()
		results: list[int] = []

		def work() -> None:
			results.append(len(Sessions.list()))

		with mock.patch.object(TransitusClient, "connect", wraps=TransitusClient.connect) as connect:
			threads = [threading.Thread(target=work) for _ in range(8)]
			for thread in threads:
				thread.start()
			for thread in threads:
				thread.join()

		self.assertEqual(results, [2] * 8)
		self.assertEqual(connect.call_count, 1)

	def test_a_child_process_does_not_reuse_the_parent_connection(self) -> None:
		self.use_environment()
		Sessions.list()

		with mock.patch("transitus._default.os.getpid", return_value=os.getpid() + 1), self.assertRaises(ConnectionClosedError):
			Sessions.list()

	def test_a_mistyped_function_is_an_unknown_method_error_and_a_private_name_is_not_a_function(self) -> None:
		self.use_environment()

		with self.assertRaises(transitus.UnknownMethodError) as raised:
			Sessions.lst()
		with self.assertRaises(AttributeError):
			Sessions._private  # noqa: B018

		self.assertIn("did you mean `sessions.list`?", raised.exception.message)


class DialogHelperTests(DefaultEnvironmentTestCase):
	def test_a_submitted_dialog_is_truthy_and_carries_its_value(self) -> None:
		self.use_environment()

		confirmed = Ui.confirm("ok?")
		chosen = Ui.choose([Option("off", "Off", disabled=True), Option("lab", "Lab"), Option("prod")])
		checked = Ui.checklist([Option("a", checked=True), Option("b")])
		form = Ui.form([Field("dry_run", FieldType.BOOLEAN, default=True), Field("note", default="x")])

		self.assertEqual((confirmed.outcome, bool(confirmed), confirmed.confirmed), (Outcome.SUBMITTED, True, True))
		self.assertEqual((chosen.outcome, chosen.value, bool(chosen)), (Outcome.SUBMITTED, "lab", True))
		self.assertEqual((checked.outcome, checked.values, bool(checked)), (Outcome.SUBMITTED, ("a",), True))
		self.assertEqual((form.outcome, dict(form.values), bool(form)), (Outcome.SUBMITTED, {"dry_run": True, "note": "x"}, True))

	def test_a_cancelled_dialog_is_falsy_and_does_not_raise(self) -> None:
		self.use_environment()
		answers = {
			"ui.confirm": {"confirmed": False},
			"ui.input": {"submitted": False},
			"ui.select": {"submitted": False},
			"ui.checklist": {"submitted": False},
			"ui.form": {"submitted": False},
		}

		with mock.patch.object(DefaultClient, "call", side_effect=lambda method, _params=None: answers[method]):
			results: list[Any] = [Ui.confirm("ok?"), Ui.ask("name?"), Ui.choose([Option("a")]), Ui.checklist([Option("a")]), Ui.form([Field("x")])]

		for result in results:
			with self.subTest(result=type(result).__name__):
				self.assertEqual(result.outcome, Outcome.CANCELLED)
				self.assertFalse(result)
		text, choice, checklist, form = results[1:]
		self.assertEqual((text.value, choice.value, checklist.values, form.values), (None, None, (), {}))

	def test_an_unattended_run_gets_the_default_or_the_host_error_propagates(self) -> None:
		self.use_environment("unattended_token")

		defaulted = Ui.confirm("ok?", default=True)
		selected = Ui.choose([Option("a"), Option("b")], default="b")
		with self.assertRaises(RpcError) as without_default:
			Ui.confirm("ok?")

		self.assertTrue(defaulted)
		self.assertEqual(selected.value, "b")
		self.assertEqual(without_default.exception.kind, "unavailable")

	def test_ask_sends_the_text_options_and_reads_the_value(self) -> None:
		self.use_environment()

		with mock.patch.object(DefaultClient, "call", return_value={"submitted": True, "value": "edge1"}) as call:
			answer = Ui.ask("Host?", label="Name", default="x", multiline=True)

		self.assertEqual(answer.value, "edge1")
		call.assert_called_once_with("ui.input", {"message": "Host?", "label": "Name", "default": "x", "multiline": True})

	def test_raw_dict_input_and_raw_calls_still_work(self) -> None:
		self.use_environment("any_tab_token")

		checked = Ui.checklist([{"value": "a", "checked": True}, {"value": "b"}])
		form = Ui.form([{"name": "pw", "type": "secret"}])

		self.assertEqual(checked.values, ("a",))
		self.assertIsInstance(form.values["pw"], SecretHandle)
		self.assertTrue(Ui.secret(label="password")["submitted"])

	def test_builders_check_the_host_limits_before_any_call(self) -> None:
		self.use_environment()
		cases: list[tuple[str, Callable[[], object]]] = [
			("title is 121 characters long; at most 120", lambda: Ui.confirm("ok?", title="t" * 121)),
			("message is 4001 characters long; at most 4000", lambda: Ui.confirm("m" * 4001)),
			("label of option `a` is 201 characters long; at most 200", lambda: Option("a", "l" * 201)),
			("field name is 65 characters long; at most 64", lambda: Field("n" * 65)),
			("label of field `x` is 201 characters long; at most 200", lambda: Field("x", label="l" * 201)),
			("options has 0 entries; 1 to 200", lambda: Ui.choose([])),
			("options has 201 entries; 1 to 200", lambda: Ui.checklist([Option(str(index)) for index in range(201)])),
			("fields has 33 entries; 1 to 32", lambda: Ui.form([Field(f"f{index}") for index in range(33)])),
		]

		with mock.patch.object(DefaultClient, "call") as call:
			for expected, action in cases:
				with self.subTest(expected=expected), self.assertRaises(ValueError) as raised:
					action()
				self.assertIn(expected, str(raised.exception))

		call.assert_not_called()

	def test_builders_serialize_only_what_is_set(self) -> None:
		self.assertEqual(Option("a").to_dict(), {"value": "a"})
		self.assertEqual(Option("a", "A", "d", disabled=True, checked=True).to_dict(), {"value": "a", "label": "A", "description": "d", "disabled": True})
		self.assertEqual(Option("a", checked=True).to_dict(checkable=True), {"value": "a", "checked": True})
		self.assertEqual(
			Field("mode", FieldType.CHOICE, "Mode", default="a", choices=[Option("a", "A"), Option("b")]).to_dict(),
			{"name": "mode", "type": "choice", "label": "Mode", "default": "a", "choices": [{"value": "a", "label": "A"}, {"value": "b"}]},
		)

	def test_the_field_types_match_the_stub_literal(self) -> None:
		stub = (PYTHON_DIR / "transitus" / "api.pyi").read_text(encoding="utf-8")
		match = re.search(r"^FormFieldType: TypeAlias = Literal\[(.*)\]$", stub, re.MULTILINE)
		assert match is not None

		self.assertEqual({field_type.value for field_type in FieldType}, set(re.findall(r'"([a-z]+)"', match.group(1))))


class RunHelperTests(DefaultEnvironmentTestCase):
	def test_progress_clamps_the_fraction_and_sends_only_what_is_given(self) -> None:
		with mock.patch.object(DefaultClient, "call") as call:
			Run.progress(1.7, "Checking")
			Run.progress(-0.2)
			Run.progress(message="Working")

		self.assertEqual(
			[item.args for item in call.call_args_list],
			[("run.set_progress", {"fraction": 1.0, "message": "Checking"}), ("run.set_progress", {"fraction": 0.0}), ("run.set_progress", {"message": "Working"})],
		)

	def test_progress_and_result_reach_the_host_without_a_scope(self) -> None:
		self.use_environment("bound_token")

		self.assertIsNone(Run.progress(0.5, "x"))
		self.assertIsNone(
			Run.result(status=ResultStatus.WARNING, summary="done", rows=[{"label": "a", "value": "1"}], sections=[{"title": "Log", "text": "ok", "monospace": True}])
		)
		self.assertEqual(Run.info()["label"], "bound.py")

	def test_result_forwards_the_status_as_its_text_and_leaves_out_what_is_empty(self) -> None:
		with mock.patch.object(DefaultClient, "call") as call:
			Run.result(status=ResultStatus.SUCCESS, summary="done")
			Run.result(status="info", rows=[{"label": "a", "value": "1"}])

		self.assertEqual(
			[item.args for item in call.call_args_list],
			[("run.set_result", {"status": "success", "summary": "done"}), ("run.set_result", {"status": "info", "rows": [{"label": "a", "value": "1"}]})],
		)

	def test_over_limit_progress_and_results_fail_before_any_call(self) -> None:
		row = {"label": "a", "value": "1"}
		cases: list[tuple[str, Callable[[], object]]] = [
			("message is 201 characters long; at most 200", lambda: Run.progress(0.5, "m" * 201)),
			("summary is 4001 characters long; at most 4000", lambda: Run.result(summary="s" * 4001)),
			("a label in rows is 81 characters long; at most 80", lambda: Run.result(rows=[{"label": "l" * 81, "value": "v"}])),
			("the value of `a` in rows is 1001 characters long; at most 1000", lambda: Run.result(rows=[{"label": "a", "value": "v" * 1001}])),
			("rows has 41 entries; at most 40", lambda: Run.result(rows=[row] * 41)),
			("sections has 17 entries; at most 16", lambda: Run.result(sections=[{"title": "t"}] * 17)),
			("a section title is 121 characters long; at most 120", lambda: Run.result(sections=[{"title": "t" * 121}])),
			("the text of section `t` is 65537 characters long; at most 65536", lambda: Run.result(sections=[{"title": "t", "text": "x" * 65537}])),
			("the rows of section `t` has 41 entries; at most 40", lambda: Run.result(sections=[{"title": "t", "rows": [row] * 41}])),
		]

		with mock.patch.object(DefaultClient, "call") as call:
			for expected, action in cases:
				with self.subTest(expected=expected), self.assertRaises(ValueError) as raised:
					action()
				self.assertIn(expected, str(raised.exception))

		call.assert_not_called()

	def test_an_unknown_status_is_refused(self) -> None:
		with self.assertRaises(ValueError):
			Run.result(status="fine")


class ProgressTests(unittest.TestCase):
	class Recorder:
		def __init__(self) -> None:
			self.now = 0.0
			self.sent: list[tuple[float | None, str | None]] = []

		def clock(self) -> float:
			return self.now

		def send(self, fraction: float | None, message: str | None) -> None:
			self.sent.append((fraction, message))

	def progress(self, recorder: "ProgressTests.Recorder") -> Progress:
		return Progress("Syncing", min_interval=1.0, clock=recorder.clock, send=recorder.send)

	def test_the_first_and_the_final_update_are_always_sent_and_the_ones_between_are_throttled(self) -> None:
		recorder = self.Recorder()

		with self.progress(recorder) as progress:
			progress.update(0.1)
			recorder.now = 0.4
			progress.update(0.2)
			recorder.now = 1.1
			progress.update(0.5, "Half")
			recorder.now = 1.5
			progress.update(0.6)

		self.assertEqual(recorder.sent, [(0.1, "Syncing"), (0.5, "Half"), (1.0, "Half")])

	def test_a_clean_exit_without_any_update_still_sends_the_final_one(self) -> None:
		recorder = self.Recorder()

		with self.progress(recorder):
			pass

		self.assertEqual(recorder.sent, [(1.0, "Syncing")])

	def test_an_exception_sends_no_final_update_and_is_not_swallowed(self) -> None:
		recorder = self.Recorder()

		with self.assertRaises(KeyError), self.progress(recorder) as progress:
			progress.update(0.3)
			raise KeyError("boom")

		self.assertEqual(recorder.sent, [(0.3, "Syncing")])


class VersionTests(unittest.TestCase):
	def test_the_version_equals_the_one_in_pyproject(self) -> None:
		project = tomllib.loads((PYTHON_DIR / "pyproject.toml").read_text(encoding="utf-8"))

		self.assertEqual(transitus.__version__, project["project"]["version"])

	def test_the_api_version_matches_the_header_of_the_bundled_stubs(self) -> None:
		header = (PYTHON_DIR / "transitus" / "api.pyi").read_text(encoding="utf-8").splitlines()[0]
		match = re.match(r"# Transitus automation API (\d+)\.(\d+) ", header)
		assert match is not None

		self.assertEqual(transitus.API_VERSION, (int(match.group(1)), int(match.group(2))))


class TypedErrorTests(unittest.TestCase):
	MAPPED: ClassVar[dict[str, type[RpcError]]] = {
		"not_found": transitus.NotFoundError,
		"permission_denied": transitus.PermissionDeniedError,
		"cancelled": transitus.CancelledError,
		"timeout": transitus.RpcTimeoutError,
		"unknown_method": transitus.UnknownMethodError,
		"tab_out_of_scope": transitus.TabOutOfScopeError,
		"tab_not_bound": transitus.TabNotBoundError,
		"tab_gone": transitus.TabGoneError,
		"tab_busy": transitus.TabBusyError,
	}

	def test_each_mapped_kind_raises_its_subclass_that_is_still_an_rpc_error(self) -> None:
		for kind, error_class in self.MAPPED.items():
			with self.subTest(kind=kind):
				error = RpcError.make(-32000, "failed", kind)

				self.assertIs(type(error), error_class)
				self.assertIsInstance(error, RpcError)
				self.assertIs(error.kind, ErrorKind(kind))
				self.assertEqual(error.kind, kind)

	def test_a_kind_without_a_class_is_a_plain_rpc_error(self) -> None:
		for kind in ["invalid_request", "storage", "script", "unavailable", "resource_limit"]:
			with self.subTest(kind=kind):
				error = RpcError.make(-32000, "failed", kind)

				self.assertIs(type(error), RpcError)
				self.assertEqual(error.kind, kind)

	def test_an_unknown_kind_is_the_unknown_member_and_keeps_the_raw_text(self) -> None:
		error = RpcError.make(-32000, "failed", "from_the_future")

		self.assertIs(type(error), RpcError)
		self.assertIs(error.kind, ErrorKind.UNKNOWN)
		self.assertEqual(error.raw_kind, "from_the_future")

	def test_a_missing_kind_stays_none(self) -> None:
		error = RpcError.make(-32000, "failed", None)

		self.assertIsNone(error.kind)
		self.assertIsNone(error.raw_kind)

	def test_the_enum_lists_exactly_the_kinds_of_the_stub_literal(self) -> None:
		stub = (PYTHON_DIR / "transitus" / "api.pyi").read_text(encoding="utf-8")
		match = re.search(r"^ErrorKind: TypeAlias = Literal\[(.*)\]$", stub, re.MULTILINE)
		assert match is not None
		literal = set(re.findall(r'"([a-z_]+)"', match.group(1)))

		self.assertEqual({kind.value for kind in ErrorKind} - {"unknown"}, literal)

	def test_a_mistyped_namespace_or_function_names_the_closest_valid_one(self) -> None:
		client = TransitusClient(ScriptedChannel([(-32601, "unknown_method")] * 3), [])

		with self.assertRaises(transitus.UnknownMethodError) as namespace:
			client.call("session.list")
		with self.assertRaises(RpcError) as function:
			client.call("sessions.lst")
		with self.assertRaises(RpcError) as unrelated:
			client.call("zzzzzz.qqqqqq")

		self.assertIn("did you mean `sessions.list`?", namespace.exception.message)
		self.assertIn("did you mean `sessions.list`?", function.exception.message)
		self.assertNotIn("did you mean", unrelated.exception.message)

	def test_a_closed_connection_says_what_to_do(self) -> None:
		class EmptyChannel(Channel):
			def _recv(self, size: int) -> bytes:
				return b""

		with self.assertRaises(ConnectionClosedError) as raised:
			EmptyChannel().read_line()

		self.assertIn("run the script again", str(raised.exception))

	@unittest.skipIf(sys.platform == "win32", "the directory check is a POSIX one")
	def test_an_untrusted_server_says_that_no_token_was_sent(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			os.chmod(directory, 0o755)

			with self.assertRaises(UntrustedServerError) as raised:
				TransitusClient.connect(os.path.join(directory, "api.sock"), "token")

		self.assertIn("no token was sent", str(raised.exception))

	def test_a_run_without_a_token_points_at_the_script_runner(self) -> None:
		with mock.patch.dict(os.environ, clear=False) as environment:
			environment.pop(transitus.TOKEN_FILE_ENV, None)

			with self.assertRaises(NotRunningError) as raised:
				TransitusClient.connect("unused")

		self.assertIn("transitus-cli run-script", str(raised.exception))


class StubSyncTests(unittest.TestCase):
	def test_the_bundled_stubs_equal_the_generated_typings(self) -> None:
		if not STUB_SOURCE.exists():
			self.skipTest("the generated typings are not next to this package (installed copy)")

		bundled = (PYTHON_DIR / "transitus" / "api.pyi").read_text(encoding="utf-8").replace("\r\n", "\n")
		generated = STUB_SOURCE.read_text(encoding="utf-8").replace("\r\n", "\n")

		self.assertEqual(bundled, generated, "run scripts/regenerate-api.sh and commit sdk/python/transitus/api.pyi")


# endregion

if __name__ == "__main__":
	unittest.main()
