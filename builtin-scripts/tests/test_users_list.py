"""Tests of `linux/12-users-list.py` against a simulated host: the human accounts with fingerprints and lock state on every distribution, never a key
body, passwords read as root, files read as their user, a non-default sshd key file named, and nothing changed."""

# region Imports

# Python native packages
import dataclasses
from pathlib import Path
from types import ModuleType
from typing import cast

# Local packages
from transitus_sysadmin import ExitCode
from transitus_sysadmin.command import MAX_LINE_BYTES
from transitus_sysadmin.testing import ScriptLoader

from ._users_host import AS_USER, DISTROS, ED1, ED1_DIGEST, ED2_DIGEST, ROOT_MODES, RSA1, RSA1_DIGEST, HostCase, HostRun, KeyMath, StoppedRemote

# endregion

# region Globals

SCRIPT: ModuleType = ScriptLoader.load("users-list")

# endregion


# region Classes


class UsersRun(HostRun):
	factory = SCRIPT.UsersListTask


class UsersCase(HostCase):
	run_class = UsersRun


class CommandCountTests(UsersCase):
	def test_listing_every_account_takes_five_commands_and_one_batch_per_home(self) -> None:
		run = self.run_with(self.host())
		self.assertEqual(run.code, ExitCode.OK, run.text)
		# root, alice, bob and carol have a home the key files are read in; the fifth account does not.
		self.assertEqual(len(run.remote.calls), 5 + 4, [call.display for call in run.remote.calls])
		self.assertGreater(len(run.displays()), 20)

	def test_listing_one_account_takes_six_commands(self) -> None:
		run = self.run_with(self.host(), "user=bob")
		self.assertEqual(len(run.remote.calls), 6, [call.display for call in run.remote.calls])


class BatchTests(UsersCase):
	def test_twelve_accounts_are_listed_in_bounded_batches(self) -> None:
		host = self.host()
		names = [f"user{number:02}" for number in range(12)]
		for number, name in enumerate(names):
			host.passwd[name] = f"{name}:x:{2000 + number}:{2000 + number}::/home/{name}:/bin/bash"
			host.groups[name] = [name]
			host.locked[name] = False
			host.homes.add(f"/home/{name}")
		host.fixtures = {**host.fixtures, "getent-passwd": dataclasses.replace(host.fixtures["getent-passwd"], output="\n".join(host.passwd.values()) + "\n")}
		run = self.run_with(host)
		self.assertEqual(run.code, ExitCode.OK, run.text)
		for name in names:
			self.assertRegex(run.text, rf"(?m)^{name} .*no file")
		for call in run.remote.calls:
			self.assertLessEqual(len(call.line.encode()), MAX_LINE_BYTES)
			# What a user's process prints is only read for that user: no batch holds another account's parts or a root read besides.
			matches = [AS_USER.match(display) for display in run.parts(call)]
			users = {match.group(1) if match else None for match in matches}
			self.assertTrue(users == {None} or (len(users) == 1), users)

	def test_a_failing_runuser_is_listed_as_could_not_read_not_as_no_file(self) -> None:
		host = self.host()
		host.blocked_users.add("alice")
		run = self.run_with(host)
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertRegex(run.text, r"(?m)^alice .* could not read as user")
		self.assertNotRegex(run.text, r"(?m)^alice .*no file")
		self.assertIn("Note: alice: could not read as user", run.text)
		self.assertIn(RSA1_DIGEST, run.text)

	def test_a_user_who_stops_their_own_batch_is_the_only_one_not_read(self) -> None:
		ends = (("killed after the first section", 1, 137), ("timed out later", 3, 124), ("before any section", 0, 137), ("silenced", 0, 0), ("one program killed", 5, 0))
		for name, sections, code in ends:
			with self.subTest(name):
				run = UsersRun(self.host())
				run.remote = StoppedRemote(run, "alice", sections, code)
				run.run()
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertRegex(run.text, r"(?m)^alice .* could not read as user")
				self.assertIn("Note: alice: could not read as user", run.text)
				self.assertRegex(run.text, r"(?m)^bob .* 1$")
				self.assertRegex(run.text, r"(?m)^carol .*no file")
				self.assertIn(RSA1_DIGEST, run.text)


class ListTests(UsersCase):
	def test_the_list_shows_human_accounts_with_fingerprints_and_never_a_key_body(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				host = self.host(distro)
				run = self.run_with(host)
				self.assertEqual(run.code, ExitCode.OK, run.text)
				for name in ("root", "alice", "bob", "carol", "svc-backup"):
					self.assertRegex(run.text, rf"(?m)^{name} ")
				for left_out in ("olduser", "daemon", "nobody", "bin "):
					self.assertNotRegex(run.text, rf"(?m)^{left_out}")
				self.assertRegex(run.text, r"(?m)^bob +1001 .* locked ")
				self.assertRegex(run.text, r"(?m)^alice +1000 .* open +.*(wheel|sudo).* 2$")
				for digest in (ED1_DIGEST, ED2_DIGEST, RSA1_DIGEST):
					self.assertIn(digest, run.text)
				for body in (ED1.split(" ")[1], RSA1.split(" ")[1][:40]):
					self.assertNotIn(body, run.text)
				self.assertEqual(run.changes(), [])
				self.assertEqual(run.ui.prompts, [])
				self.assertIn("nothing to do", run.text)
				run.assert_clean()

	def test_list_of_one_user(self) -> None:
		run = self.run_with(self.host(), "user=bob")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertIn(RSA1_DIGEST, run.text)
		self.assertIn("Human accounts (1)", run.text)

	def test_passwords_are_read_as_root_and_files_as_their_user(self) -> None:
		run = self.run_with(self.host())
		for call in run.remote.calls:
			if any(display.startswith("passwd -S") for display in run.parts(call)):
				self.assertIn(call.mode, ROOT_MODES, call.display)
		below = [display for display in run.displays() if "/home/" in display or "/root" in display]
		self.assertGreater(len(below), 10)
		for display in below:
			self.assertRegex(display, AS_USER.pattern + r"(test|ssh-keygen) ")

	def test_the_fixture_output_of_ssh_keygen_equals_what_the_simulator_computes(self) -> None:
		for distro in DISTROS:
			host = self.host(distro)
			for user in ("alice", "bob"):
				with self.subTest(distro=distro, user=user):
					expected = host.fixtures[f"ssh-keygen-{user}"].output
					computed = "".join(cast(str, KeyMath.fingerprint(line)) + "\n" for line in host.keys_of(user).splitlines())
					self.assertEqual(computed, expected)

	def test_the_lock_flags_of_every_distribution_are_read(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				run = self.run_with(self.host(distro), "user=bob")
				self.assertRegex(run.text, r"(?m)^bob +1001 .* locked ")

	def test_the_list_names_a_non_default_authorizedkeysfile(self) -> None:
		host = self.host()
		host.key_files = "/etc/ssh/authorized_keys/%u"
		run = self.run_with(host, "user=bob")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertIn("Note: bob: sshd reads /etc/ssh/authorized_keys/%u, not ~/.ssh/authorized_keys", run.text)
		default = self.run_with(self.host(), "user=bob")
		self.assertNotIn("sshd reads", default.text)

	def test_hostile_and_unknown_users_are_refused_before_anything_is_read_from_a_home(self) -> None:
		for argument in ("user=bob;reboot", "user=$(id)", "user=../etc", "user=-r", "user=" + "a" * 33):
			with self.subTest(argument=argument):
				run = self.run_with(self.host(), argument)
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertFalse([display for display in run.displays() if display.startswith(("getent", "passwd"))])
		for user in ("nosuchuser", "daemon", "nobody"):
			with self.subTest(user=user):
				self.assertEqual(self.run_with(self.host(), f"user={user}").code, ExitCode.REFUSED)

	def test_the_script_never_changes_the_host_and_asks_nothing(self) -> None:
		run = self.run_with(self.host())
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.ui.prompts, [])
		run.assert_no_forbidden()

	def test_the_user_parameter_says_that_empty_lists_every_account(self) -> None:
		source = Path(__file__).resolve().parents[1].joinpath("linux", "12-users-list.py").read_text(encoding="utf-8")
		self.assertIn("leave it empty to list all human accounts", source)
		run = self.run_with(self.host(), "user=")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertIn("Human accounts (5)", run.text)

	def test_the_old_action_parameter_is_unknown(self) -> None:
		run = self.run_with(self.host(), "action=list")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("unknown parameter `action`", run.text)


# endregion
