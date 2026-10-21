"""Tests of the transitus client against a real local API server.

The server is the `rpc_fixture` example of the transitus-script crate (a real RpcServer over a throwaway store); set TRANSITUS_RPC_FIXTURE to its
binary, or run scripts/python-client-tests.sh, which builds it. Run from the examples/python directory (or after `pip install ./examples/python`).
"""

# region Imports

# Python native packages
import json
import os
import pickle
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

# Local packages
import transitus
from transitus import ConnectionClosedError, NotRunningError, RpcError, SecretHandle, TransitusClient, UntrustedServerError
from transitus._transport import open_channel

# endregion

# region Globals

NIL_UUID = "00000000-0000-0000-0000-000000000000"
FIXTURE_ENV = "TRANSITUS_RPC_FIXTURE"
PYTHON_DIR = Path(__file__).resolve().parent.parent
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
		self.info: dict[str, str] = json.loads(self.__process.stdout.readline())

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

	def connect(self, token_key: str = "owner_token") -> TransitusClient:
		client = TransitusClient.connect(self.server.info["endpoint"], self.server.info[token_key])
		self.addCleanup(client.close)
		return client


class ApiRoundTripTests(ServerTestCase):
	def test_the_owner_token_reports_every_scope_and_the_version_matches(self) -> None:
		client = self.connect()

		self.assertEqual(client.scopes, ["sessions:read", "sessions:write", "profiles:write", "tabs:read", "tabs:write", "tabs:exec", "vault:list", "ui:prompt", "tabs:any"])
		self.assertEqual(client.api.version(), {"major": 1, "minor": 1})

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
		self.assertEqual(client.profiles.list(kind="keepalive"), [])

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
		self.assertEqual(client.api.version(), {"major": 1, "minor": 1}, "the connection survives a method error")

	def test_wait_for_requires_a_timeout(self) -> None:
		client = self.connect()

		with self.assertRaises(RpcError) as raised:
			client.tabs.wait_for(tab=1, pattern="$ ")

		self.assertEqual(raised.exception.kind, "invalid_request")

	def test_run_command_requires_a_timeout_and_a_host_that_runs_commands(self) -> None:
		client = self.connect()

		with self.assertRaises(RpcError) as missing:
			client.tabs.run_command(tab=1, command="uptime")
		with self.assertRaises(RpcError) as headless:
			client.tabs.run_command(tab=1, command="uptime", timeout_ms=1000)

		self.assertEqual(missing.exception.kind, "invalid_request")
		self.assertEqual(headless.exception.kind, "unavailable")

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
		owner = self.connect()
		issued = owner.call("rpc.issue_token", {"scopes": ["tabs:write"], "ttl_secs": 60, "label": "bound.py", "tab": 1})
		client = TransitusClient.connect(self.server.info["endpoint"], issued["token"])
		self.addCleanup(client.close)

		with self.assertRaises(RpcError) as other:
			client.tabs.send_text(tab=2, text="x")
		with self.assertRaises(RpcError) as current:
			client.broadcast.send(target={"kind": "current_tab"}, text="x")

		self.assertEqual((other.exception.code, other.exception.kind), (-32014, "tab_out_of_scope"))
		self.assertIn("tabs:any", other.exception.message)
		self.assertEqual(current.exception.kind, "tab_out_of_scope")

	def test_a_read_only_token_is_refused_a_profile_write_by_the_server(self) -> None:
		client = self.connect("read_only_token")
		profile = {"kind": "keepalive", "id": NIL_UUID, "name": "Blocked", "schema_version": 1}

		with self.assertRaises(RpcError) as raised:
			client.profiles.create(kind="keepalive", profile=profile)

		self.assertEqual((raised.exception.code, raised.exception.kind), (-32002, "permission_denied"))
		self.assertEqual(client.profiles.list(kind="keepalive"), [], "nothing was created")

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
		with tempfile.TemporaryDirectory() as directory:
			token_file = Path(directory) / "token"
			token_file.write_text(self.server.info["read_only_token"], encoding="utf-8")
			if sys.platform != "win32":
				token_file.chmod(0o600)
			environment = {**os.environ, transitus.ENDPOINT_ENV: self.server.info["endpoint"], transitus.TOKEN_FILE_ENV: str(token_file)}
			installed_in = str(Path(transitus.__file__).resolve().parent.parent)
			environment["PYTHONPATH"] = os.pathsep.join(filter(None, [installed_in, environment.get("PYTHONPATH")]))

			result = subprocess.run([sys.executable, str(PYTHON_DIR / "example_list_sessions.py")], env=environment, capture_output=True, text=True, timeout=60, check=False)

		self.assertEqual(result.returncode, 0, result.stderr)
		self.assertEqual(sorted(line.split("\t")[0] for line in result.stdout.splitlines()), ["core-sw1", "core-sw2"])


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


class SecretHandleTests(unittest.TestCase):
	HANDLE = "sec_00112233445566778899aabbccddeeff"

	def test_a_handle_never_prints_and_cannot_be_pickled_or_joined(self) -> None:
		handle = SecretHandle(self.HANDLE)

		for shown in [str(handle), repr(handle), f"{handle}", f"{handle!r}", "%s" % handle, format(handle, ">10")]:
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


class StubSyncTests(unittest.TestCase):
	def test_the_bundled_stubs_equal_the_generated_typings(self) -> None:
		if not STUB_SOURCE.exists():
			self.skipTest("the generated typings are not next to this package (installed copy)")

		bundled = (PYTHON_DIR / "transitus" / "api.pyi").read_text(encoding="utf-8").replace("\r\n", "\n")
		generated = STUB_SOURCE.read_text(encoding="utf-8").replace("\r\n", "\n")

		self.assertEqual(bundled, generated, "run scripts/regenerate-api.sh and commit examples/python/transitus/api.pyi")


# endregion

if __name__ == "__main__":
	unittest.main()
