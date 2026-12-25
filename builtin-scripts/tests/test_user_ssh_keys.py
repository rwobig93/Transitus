"""Tests of `linux/13-user-ssh-keys.py` against a simulated host: key validation (never a private key, never options), idempotent append with
the owner and mode of existing files kept, SELinux relabel only when enforcing, removal with a backup and the lock-out guards, hostile values,
a pure dry run and a run through the fake SDK client."""

# region Imports

# Python native packages
import unittest
from pathlib import Path
from types import ModuleType
from typing import cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import ExitCode, ResultStatus, SysadminRunner, ValidationError
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.command import MAX_LINE_BYTES
from transitus_sysadmin.testing import SSH_TAB, CommandTable, FakeTransitusClient, FakeUi, ProbeOutput, ResultReview, ScriptLoader

from ._users_host import (
	DISTROS,
	EC1,
	EC1_DIGEST,
	ED1,
	ED1_DIGEST,
	ED2,
	ED2_DIGEST,
	ED3,
	RSA1,
	RSA8192,
	SENTINEL_BODY,
	SSH_ENVIRONMENT,
	STAMP,
	HostCase,
	HostDir,
	HostFile,
	HostRun,
	StoppedRemote,
	UnattendedUi,
)

# endregion

# region Globals

SCRIPT: ModuleType = ScriptLoader.load("user-ssh-keys")

# endregion


# region Classes


class UsersRun(HostRun):
	factory = SCRIPT.UserSshKeysTask


class UsersCase(HostCase):
	run_class = UsersRun


class KeyLineTests(unittest.TestCase):
	def parse(self, text: str) -> object:
		return SCRIPT.PublicKeyLine.parse(text)

	def refused(self, text: str) -> str:
		with self.assertRaises(ValidationError) as caught:
			SCRIPT.PublicKeyLine.parse(text)
		return str(caught.exception)

	def test_every_accepted_key_type_parses(self) -> None:
		for line in (ED1, RSA1, EC1, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL8ECyXGXZ3IhenJX/vD6a8kbgI15Mw18opfmeQTDMDP"):
			with self.subTest(line=line[:30]):
				self.assertEqual(SCRIPT.PublicKeyLine.parse(line).text, line)

	def test_a_private_key_is_refused_and_never_shown(self) -> None:
		for text in (
			f"-----BEGIN OPENSSH PRIVATE KEY----- {SENTINEL_BODY}",
			f"-----BEGIN RSA PRIVATE KEY-----\nMIIEow{SENTINEL_BODY}\n-----END RSA PRIVATE KEY-----",
			f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL8ECyXGXZ3IhenJX/vD6a8kbgI15Mw18opfmeQTDMDP {SENTINEL_BODY} PRIVATE KEY",
		):
			with self.subTest(text=text[:25]):
				message = self.refused(text)
				self.assertIn("private key", message)
				self.assertNotIn(SENTINEL_BODY, message)
				self.assertNotIn("-----BEGIN", message)

	def test_a_value_with_options_a_wrong_type_or_a_line_break_is_refused(self) -> None:
		blob = ED1.split(" ")[1]
		for text in (
			f'command="reboot" {ED1}',
			f'from="10.0.0.1" {ED1}',
			f"no-pty {ED1}",
			f"ssh-dss {blob} x",
			f"ssh-ed25519-cert-v01@openssh.com {blob}",
			f"ssh-rsa {blob} mismatch",
			"ssh-ed25519 !!notbase64!! x",
			"ssh-ed25519 AAAA",
			ED1 + "\n" + ED2,
			ED1 + "\n",
			ED1 + "\x1b[2J",
			ED1 + "\u202e",
			"",
			"   ",
			ED1 + " " * 3,
			" " + ED1,
		):
			with self.subTest(text=text[:30]):
				self.refused(text)

	def test_an_over_long_key_is_refused(self) -> None:
		self.assertIn("at most", self.refused("ssh-rsa " + "A" * 1200))

	def test_an_unknown_type_is_named_but_other_text_is_not_echoed(self) -> None:
		self.assertIn("ssh-dss", self.refused(f"ssh-dss {ED1.split(' ')[1]}"))
		self.assertNotIn("rm -rf", self.refused("rm -rf / ; echo"))

	def test_homes_with_dots_or_outside_home_are_refused(self) -> None:
		for home, problem in (("/home/../etc", True), ("/etc/x", True), ("/home/a b", True), ("home/alice", True), ("/home", True), ("/home/alice", False), ("/root", False)):
			with self.subTest(home=home):
				account = SCRIPT.Account("alice", 1000, 1000, home, "/bin/bash")
				self.assertEqual(account.home_problem is not None, problem)


class AddKeyTests(UsersCase):
	def test_a_fresh_add_creates_the_folder_and_file_in_order_and_relabels_on_selinux(self) -> None:
		host = self.host("rhel9")
		run = self.answered(host, "action=add", "user=carol", f"public_key={EC1}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.steps(), ["install-dir", "install-file", "append", "chmod", "restorecon"])
		self.assertEqual(run.changes()[0], "runuser -u carol -- install -d -m 700 /home/carol/.ssh")
		self.assertEqual(run.changes()[1], "runuser -u carol -- install -m 600 /dev/null /home/carol/.ssh/authorized_keys")
		self.assertEqual(run.changes()[3], "runuser -u carol -- chmod 600 /home/carol/.ssh/authorized_keys")
		self.assertEqual(run.changes()[4], "restorecon -- /home/carol/.ssh /home/carol/.ssh/authorized_keys")
		made = host.files["/home/carol/.ssh/authorized_keys"]
		self.assertEqual((made.content, made.mode, made.owner, made.group), (EC1 + "\n", "600", "carol", "carol"))
		self.assertEqual((host.dirs["/home/carol/.ssh"].mode, host.dirs["/home/carol/.ssh"].owner), ("700", "carol"))
		self.assertEqual(made.context, SSH_ENVIRONMENT)
		self.assertIn(EC1_DIGEST, run.text)
		self.assertIn("applied", run.text)
		(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
		self.assertFalse(confirm.danger)
		run.assert_clean()

	def test_a_new_folder_gets_the_primary_group_of_its_user_on_suse(self) -> None:
		host = self.host("sles15")
		run = self.answered(host, "action=add", "user=carol", f"public_key={EC1}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.steps(), ["install-dir", "install-file", "append", "chmod"])
		self.assertEqual(host.dirs["/home/carol/.ssh"].group, "users")

	def test_an_add_to_an_existing_file_only_appends_and_keeps_owner_mode_and_context(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				host = self.host(distro)
				path = "/home/alice/.ssh/authorized_keys"
				host.files[path].mode = "640"
				host.dirs["/home/alice/.ssh"].mode = "750"
				run = self.answered(host, "action=add", "user=alice", f"public_key={ED3}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertEqual(run.steps(), ["append", "restorecon"] if distro == "rhel9" else ["append"])
				found = host.files[path]
				self.assertEqual(found.content, ED1 + "\n" + ED2 + "\n" + ED3 + "\n")
				self.assertEqual((found.mode, found.owner, found.group), ("640", "alice", host.primary("alice")))
				self.assertEqual((host.dirs["/home/alice/.ssh"].mode, host.dirs["/home/alice/.ssh"].owner), ("750", "alice"))
				self.assertEqual([step for step in run.steps() if step in ("install-dir", "install-file", "chmod", "chown")], [])
				run.assert_clean()

	def test_a_duplicate_add_is_a_no_op(self) -> None:
		host = self.host()
		run = UsersRun(host)
		self.assertEqual(run.run("action=add", "user=alice", f"public_key={ED1}"), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.steps(), [])
		self.assertEqual(run.ui.prompts, [])
		self.assertTrue([display for display in run.displays() if display.startswith("runuser -u alice -- grep -qxF -- ")])
		self.assertIn("nothing to do", run.text)
		self.assertIn("already done", run.text)
		self.assertEqual(host.keys_of("alice"), ED1 + "\n" + ED2 + "\n")
		run.assert_clean()

	def test_the_same_key_with_another_comment_is_added_and_noted(self) -> None:
		host = self.host()
		other = ED1.rsplit(" ", 1)[0] + " renamed@laptop"
		run = self.answered(host, "action=add", "user=alice", f"public_key={other}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertIn("already in the file as another line", run.text)
		self.assertEqual(host.keys_of("alice").splitlines()[-1], other)

	def test_the_default_authorizedkeysfile_of_every_distribution_adds_and_removes_as_before(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				host = self.host(distro)
				run = self.answered(host, "action=add", "user=alice", f"public_key={EC1}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertIn("sshd -T -C user=alice,host=localhost,addr=127.0.0.1", run.displays())
				self.assertNotIn("was not read", run.text)
				self.assertEqual(host.keys_of("alice").splitlines()[-1], EC1)
		host = self.host()
		run = UsersRun(host, login="carol")
		run.ui.answer("checklist", ["1"]).answer("confirm", True)
		self.assertEqual(run.run("action=remove", "user=alice"), ExitCode.OK, run.text)
		self.assertEqual(host.keys_of("alice"), ED1 + "\n")

	def test_another_authorizedkeysfile_refuses_add_and_remove_and_changes_nothing(self) -> None:
		for setting in ("/etc/ssh/authorized_keys/%u", ".ssh/authorized_keys /etc/ssh/extra", ".ssh/authorized_keys3", "none"):
			for argv in (("action=add", "user=alice", f"public_key={EC1}"), ("action=remove", "user=alice")):
				with self.subTest(setting=setting, action=argv[0]):
					host = self.host()
					host.key_files = setting
					before = host.keys_of("alice")
					run = UsersRun(host, login="carol")
					self.assertEqual(run.run(*argv), ExitCode.REFUSED, run.text)
					self.assertIn(f"sshd reads {setting} for `alice`, not ~/.ssh/authorized_keys; edit that file by hand", run.text)
					self.assertEqual(run.changes(), [])
					self.assertEqual(run.ui.prompts, [])
					self.assertEqual(host.keys_of("alice"), before)

	def test_the_second_default_file_alone_or_with_the_first_is_the_default(self) -> None:
		for setting in (".ssh/authorized_keys", ".ssh/authorized_keys .ssh/authorized_keys2", ".ssh/authorized_keys2 .ssh/authorized_keys"):
			with self.subTest(setting=setting):
				host = self.host()
				host.key_files = setting
				run = self.answered(host, "action=add", "user=alice", f"public_key={EC1}")
				self.assertEqual(run.code, ExitCode.OK, run.text)

	def test_a_missing_or_failing_sshd_keeps_the_standard_file_and_the_old_note(self) -> None:
		for exit_code in (255, 127):
			with self.subTest(exit_code=exit_code):
				host = self.host()
				host.sshd_exit = exit_code
				run = self.answered(host, "action=add", "user=alice", f"public_key={EC1}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertIn("sshd_config (AuthorizedKeysFile) was not read", run.text)
				self.assertEqual(host.keys_of("alice").splitlines()[-1], EC1)

	def test_a_file_without_a_final_line_break_gets_the_key_on_its_own_line(self) -> None:
		host = self.host()
		host.files["/home/alice/.ssh/authorized_keys"].content = ED1
		run = self.answered(host, "action=add", "user=alice", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(host.keys_of("alice"), ED1 + "\n" + ED3 + "\n")

	def test_restorecon_runs_only_when_selinux_enforces_and_the_tool_exists(self) -> None:
		cases: tuple[tuple[str, str, str | None, bool | None], ...] = (
			("enforcing", "rhel9", "Enforcing", None),
			("permissive", "rhel9", "Permissive", None),
			("disabled", "rhel9", "Disabled", None),
			("no restorecon", "rhel9", "Enforcing", False),
			("apparmor debian", "debian12", None, None),
			("apparmor ubuntu", "ubuntu2404", None, None),
			("apparmor suse", "sles15", None, None),
		)
		for label, distro, selinux, restorecon in cases:
			with self.subTest(case=label):
				host = self.host(distro, selinux=selinux, restorecon=restorecon)
				run = self.answered(host, "action=add", "user=alice", f"public_key={ED3}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				issued = [display for display in run.changes() if display.startswith("restorecon")]
				self.assertEqual(issued, ["restorecon -- /home/alice/.ssh /home/alice/.ssh/authorized_keys"] if label == "enforcing" else [], label)

	def test_the_dry_run_is_pure_and_shows_the_fingerprint_and_commands(self) -> None:
		host = self.host()
		run = self.run_with(host, "action=add", "user=carol", f"public_key={EC1}", "dry_run_only=true")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.ui.prompts, [])
		self.assertIn("dry run only, nothing was changed", run.text)
		self.assertIn(f"Key to add: {EC1_DIGEST} ECDSA 256 bits carol@phone", run.text)
		self.assertIn("runuser -u carol -- install -d -m 700 /home/carol/.ssh", run.text)
		self.assertNotIn("/home/carol/.ssh/authorized_keys", "\n".join(host.files))
		run.assert_clean()

	def test_a_declined_confirmation_applies_nothing(self) -> None:
		host = self.host()
		run = self.answered(host, "action=add", "user=carol", f"public_key={EC1}", confirm=False)
		self.assertEqual(run.code, ExitCode.DECLINED, run.text)
		self.assertEqual(run.changes(), [])
		self.assertIn("declined", run.text)
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(host.mutations, [])

	def test_a_failing_append_stops_before_chmod_and_fails_the_run(self) -> None:
		host = self.host(append_exit=1)
		run = self.answered(host, "action=add", "user=carol", f"public_key={EC1}")
		self.assertEqual(run.code, ExitCode.FAILED, run.text)
		self.assertEqual(run.steps(), ["install-dir", "install-file", "append"])

	def test_the_key_must_be_accepted_by_the_host_too(self) -> None:
		host = self.host()
		# Passes the local check (the blob names its type) but holds no key data, so the host's ssh-keygen refuses it.
		truncated = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 truncated"
		self.assertEqual(SCRIPT.PublicKeyLine.parse(truncated).text, truncated)
		run = self.answered(host, "action=add", "user=carol", f"public_key={truncated}")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("ssh-keygen on the host does not accept", run.text)
		self.assertEqual(run.changes(), [])

	def test_a_key_can_be_added_to_root(self) -> None:
		host = self.host()
		run = self.answered(host, "action=add", "user=root", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(host.files["/root/.ssh/authorized_keys"].content, ED3 + "\n")
		self.assertEqual(run.changes()[0], "runuser -u root -- install -d -m 700 /root/.ssh")


class RefusalTests(UsersCase):
	def test_a_private_key_never_reaches_a_command_a_dialog_or_the_log(self) -> None:
		for text in (
			f"-----BEGIN OPENSSH PRIVATE KEY----- {SENTINEL_BODY}",
			f"-----BEGIN RSA PRIVATE KEY-----\nMIIEow{'A' * 60}{SENTINEL_BODY}\n-----END RSA PRIVATE KEY-----",
			f"{ED1} -----BEGIN {SENTINEL_BODY}",
		):
			with self.subTest(text=text[:25]):
				run = self.run_with(self.host(), "action=add", "user=alice", f"public_key={text}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				everything = "\n".join([run.text, *[call.line for call in run.remote.calls], *run.ui.texts()])
				self.assertNotIn(SENTINEL_BODY, everything)
				self.assertEqual(run.changes(), [])
				self.assertFalse([display for display in run.displays() if "ssh-keygen" in display])

	def test_options_an_unknown_type_and_a_multi_line_value_are_refused_before_any_key_command(self) -> None:
		for text in (f'command="reboot" {ED1}', "ssh-dss AAAAB3NzaC1kc3MAAACB x", ED1 + "\n" + ED2):
			with self.subTest(text=text[:20]):
				run = self.run_with(self.host(), "action=add", "user=alice", f"public_key={text}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertFalse([display for display in run.displays() if "ssh-keygen" in display or display.startswith("getent")])
				self.assertEqual(run.changes(), [])

	def test_hostile_user_values_are_refused_before_any_host_command(self) -> None:
		for argument in ("user=bob;reboot", "user=bob && id", "user=$(id)", "user=`id`", "user=../etc", "user=-r", "user=bob\nroot", "user=ro ot", "user=" + "a" * 33):
			with self.subTest(argument=argument):
				run = self.run_with(self.host(), "action=remove", argument)
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertFalse([display for display in run.displays() if display.startswith(("getent", "usermod", "passwd"))])
				self.assertEqual(run.changes(), [])

	def test_missing_unknown_and_system_accounts_are_refused(self) -> None:
		for user in ("nosuchuser", "daemon", "nobody"):
			with self.subTest(user=user):
				run = self.run_with(self.host(), "action=remove", f"user={user}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertEqual(run.changes(), [])
		run = self.run_with(self.host(), "action=remove")
		self.assertEqual(run.code, ExitCode.REFUSED)
		self.assertIn("`user` is required", run.text)

	def test_an_add_without_a_public_key_is_refused_before_any_host_command(self) -> None:
		run = self.run_with(self.host(), "action=add", "user=alice")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("parameter `public_key` is required when `action` is `add`", run.text)
		self.assertEqual(run.changes(), [])

	def test_the_old_action_names_are_not_accepted(self) -> None:
		for action in ("add_key", "remove_key", "list", "lock"):
			with self.subTest(action=action):
				run = self.run_with(self.host(), f"action={action}", "user=alice")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertIn("one of add, remove", run.text)

	def test_an_account_whose_home_is_not_under_home_or_root_gets_no_key_changes(self) -> None:
		run = self.answered(self.host(), "action=add", "user=svc-backup", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("not under /home or /root", run.text)
		self.assertEqual(run.changes(), [])

	def test_a_missing_home_directory_is_refused(self) -> None:
		run = self.answered(self.host(), "action=add", "user=olduser", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("does not exist", run.text)

	def test_a_symlinked_ssh_folder_or_key_file_is_refused_as_not_a_plain_path(self) -> None:
		for link, target in (("/home/alice/.ssh", "/etc"), ("/home/alice/.ssh/authorized_keys", "/etc/passwd")):
			with self.subTest(link=link):
				host = self.host()
				host.links[link] = target
				run = self.answered(host, "action=add", "user=alice", f"public_key={ED3}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertIn("it is not a plain path inside the home", run.text)
				self.assertEqual(run.changes(), [])

	def test_a_symlinked_home_that_stays_consistent_is_accepted(self) -> None:
		host = self.host()
		host.links["/home"] = "/var/home"
		run = self.answered(host, "action=add", "user=alice", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.OK, run.text)

	def test_no_command_ever_creates_users_or_sets_passwords(self) -> None:
		for arguments in (
			("action=add", "user=carol", f"public_key={EC1}"),
			("action=remove", "user=bob"),
		):
			with self.subTest(arguments=arguments[0]):
				run = UsersRun(self.host())
				run.ui.answer("confirm", True).answer("select", "0")
				run.run(*arguments)
				run.assert_no_forbidden()
		source = Path(__file__).resolve().parents[1].joinpath("linux", "13-user-ssh-keys.py").read_text(encoding="utf-8")
		for word in ("useradd", "userdel", "chpasswd", "newusers", "adduser", "deluser", "usermod -p"):
			self.assertNotIn(word, source)


class RemoveKeyTests(UsersCase):
	def test_removing_a_key_of_another_user_backs_up_and_keeps_owner_and_mode(self) -> None:
		host = self.host()
		host.files["/home/alice/.ssh/authorized_keys"].mode = "640"
		run = UsersRun(host, login="carol")
		run.ui.answer("checklist", ["1"]).answer("confirm", True)
		code = run.run("action=remove", "user=alice")
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.steps(), ["cp", "replace"])
		file = "/home/alice/.ssh/authorized_keys"
		self.assertTrue(run.changes()[0].startswith("runuser -u alice -- sh -c "), run.changes()[0])
		self.assertTrue(run.changes()[0].endswith(f"transitus-sh {file} {file}.transitus-bak-{STAMP}"), run.changes()[0])
		self.assertIn(f"sudo runuser -u alice -- cp -p {file}.transitus-bak-{STAMP} {file}", run.text)
		found = host.files["/home/alice/.ssh/authorized_keys"]
		self.assertEqual(found.content, ED1 + "\n")
		self.assertEqual((found.mode, found.owner, found.group), ("640", "alice", "alice"))
		self.assertEqual(host.files[f"/home/alice/.ssh/authorized_keys.transitus-bak-{STAMP}"].content, ED1 + "\n" + ED2 + "\n")
		run.assert_clean()

	def test_the_checklist_lists_fingerprints_with_line_numbers_and_the_confirm_is_a_danger_confirm(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("checklist", ["0"]).answer("text", "REMOVE MY OWN KEY alice")
		run.run("action=remove", "user=alice")
		(select,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "checklist"]
		self.assertEqual(
			[option.label for option in select.options], [f"line 1: {ED1_DIGEST} ED25519 256 bits alice@laptop", f"line 2: {ED2_DIGEST} ED25519 256 bits alice@workstation"]
		)
		(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "text"]
		self.assertEqual(confirm.pattern, "^REMOVE MY OWN KEY alice$")
		for body in (ED1.split(" ")[1], ED2.split(" ")[1]):
			self.assertNotIn(body, "\n".join([run.text, *run.ui.texts()]))

	def test_a_key_of_another_user_needs_no_typed_confirmation(self) -> None:
		host = self.host()
		host.files["/home/bob/.ssh/authorized_keys"].content = RSA1 + "\n" + ED3 + "\n"
		run = UsersRun(host)
		run.ui.answer("checklist", ["0"]).answer("confirm", True)
		self.assertEqual(run.run("action=remove", "user=bob"), ExitCode.OK, run.text)
		self.assertEqual(run.ui.prompts[-1].dialog, "confirm")
		self.assertEqual(host.keys_of("bob"), ED3 + "\n")
		run.assert_clean()

	def test_the_last_key_of_another_user_may_be_removed_and_leaves_an_empty_file(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", "0").answer("confirm", True)
		self.assertEqual(run.run("action=remove", "user=bob"), ExitCode.OK, run.text)
		found = host.files["/home/bob/.ssh/authorized_keys"]
		self.assertEqual((found.content, found.mode, found.owner), ("", "600", "bob"))

	def test_the_login_users_own_key_needs_a_typed_confirmation(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("checklist", ["0"]).answer("confirm", True).answer("text", "REMOVE MY OWN KEY alice")
		self.assertEqual(run.run("action=remove", "user=alice"), ExitCode.OK, run.text)
		(typed,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "text"]
		self.assertIn("Type REMOVE MY OWN KEY alice to go ahead", typed.text)
		self.assertEqual(host.keys_of("alice"), ED2 + "\n")

	def test_a_dismissed_typed_confirmation_removes_nothing(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("checklist", ["0"]).answer("confirm", True).answer("text", None)
		self.assertEqual(run.run("action=remove", "user=alice"), ExitCode.DECLINED, run.text)
		self.assertEqual(run.changes(), [])
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(host.keys_of("alice"), ED1 + "\n" + ED2 + "\n")

	def test_the_last_key_of_the_login_user_is_refused_before_any_dialog(self) -> None:
		host = self.host()
		host.files["/home/alice/.ssh/authorized_keys"].content = ED1 + "\n"
		run = self.run_with(host, "action=remove", "user=alice")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("last key", run.text)
		self.assertEqual(run.ui.prompts, [])
		self.assertEqual(run.changes(), [])

	def test_the_last_key_of_root_is_refused_when_root_is_the_login(self) -> None:
		host = self.host()
		host.dirs["/root/.ssh"] = HostDir("700", "root", "root")
		host.files["/root/.ssh/authorized_keys"] = HostFile(ED3 + "\n", "600", "root", "root")
		run = self.run_with(host, "action=remove", "user=root", login="root", uid=0)
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertEqual(run.changes(), [])

	def test_comments_blank_lines_and_option_lines_keep_their_line_numbers_and_stay(self) -> None:
		host = self.host()
		options = f'from="10.0.0.0/8",no-pty {ED2}'
		host.files["/home/alice/.ssh/authorized_keys"].content = f"# admin keys\n\n{ED1}\n# ci\n{options}\n{ED3}\n"
		run = UsersRun(host)
		run.ui.answer("checklist", ["1"]).answer("confirm", True).answer("text", "REMOVE MY OWN KEY alice")
		self.assertEqual(run.run("action=remove", "user=alice"), ExitCode.OK, run.text)
		(select,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "checklist"]
		self.assertEqual([option.label.split(":")[0] for option in select.options if option.label], ["line 3", "line 5", "line 6"])
		self.assertEqual(host.keys_of("alice"), f"# admin keys\n\n{ED1}\n# ci\n{ED3}\n")

	def test_a_file_ssh_keygen_cannot_pair_with_its_lines_is_refused(self) -> None:
		host = self.host()
		host.files["/home/alice/.ssh/authorized_keys"].content = ED1 + "\nnot a key line\n" + ED2 + "\n"
		run = self.run_with(host, "action=remove", "user=alice")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("edit the file by hand", run.text)

	def test_an_rsa_8192_key_and_a_line_with_long_options_are_removed(self) -> None:
		options = f'from="{",".join(f"10.0.{number}.0/24" for number in range(200))}" {ED2}'
		for index, line, given in ((0, RSA8192, ""), (0, RSA8192, RSA8192), (1, options, "")):
			with self.subTest(line=line[:20], given=bool(given)):
				host = self.host()
				host.files["/home/bob/.ssh/authorized_keys"].content = f"{RSA8192}\n{options}\n{ED3}\n"
				run = UsersRun(host)
				run.ui.answer("confirm", True)
				if not given:
					run.ui.answer("checklist", [str(index)])
				self.assertEqual(run.run("action=remove", "user=bob", f"public_key={given}"), ExitCode.OK, run.text)
				self.assertEqual(host.keys_of("bob").splitlines(), [kept for kept in (RSA8192, options, ED3) if kept != line])
				for call in run.remote.calls:
					self.assertLessEqual(len(call.line.encode()), MAX_LINE_BYTES)
				run.assert_clean()

	def test_a_dismissed_select_cancels_without_changes(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", None)
		self.assertEqual(run.run("action=remove", "user=bob"), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])

	def test_a_single_key_is_picked_with_a_select_and_several_with_a_checklist(self) -> None:
		single = UsersRun(self.host())
		single.ui.answer("select", "0").answer("confirm", True)
		single.run("action=remove", "user=bob")
		self.assertEqual([prompt.dialog for prompt in single.ui.prompts], ["select", "confirm"])
		several = UsersRun(self.host(), login="carol")
		several.ui.answer("checklist", ["0"]).answer("confirm", True)
		several.run("action=remove", "user=alice")
		self.assertEqual([prompt.dialog for prompt in several.ui.prompts], ["checklist", "confirm"])
		self.assertEqual(several.ui.prompts[0].text, "Remove which keys of alice?")

	def test_several_picked_keys_are_removed_after_one_backup(self) -> None:
		host = self.host()
		run = UsersRun(host, login="carol")
		run.ui.answer("checklist", ["0", "1"]).answer("confirm", True)
		self.assertEqual(run.run("action=remove", "user=alice"), ExitCode.OK, run.text)
		self.assertEqual(run.steps(), ["cp", "replace", "replace"])
		self.assertEqual(host.keys_of("alice"), "")
		self.assertEqual(host.files[f"/home/alice/.ssh/authorized_keys.transitus-bak-{STAMP}"].content, ED1 + "\n" + ED2 + "\n")
		for body in (ED1.split(" ")[1], ED2.split(" ")[1]):
			self.assertNotIn(body, "\n".join([run.text, *run.ui.texts()]))
		run.assert_clean()

	def test_picking_every_key_of_the_login_user_is_refused_before_the_confirmation(self) -> None:
		run = UsersRun(self.host())
		run.ui.answer("checklist", ["0", "1"])
		self.assertEqual(run.run("action=remove", "user=alice"), ExitCode.REFUSED, run.text)
		self.assertIn("removes every key of `alice`", run.text)
		self.assertEqual(run.changes(), [])
		self.assertEqual([prompt.dialog for prompt in run.ui.prompts], ["checklist"])

	def test_a_given_public_key_selects_its_line_without_a_list(self) -> None:
		host = self.host()
		run = UsersRun(host, login="carol")
		run.ui.answer("confirm", True)
		self.assertEqual(run.run("action=remove", "user=alice", f"public_key={ED1}"), ExitCode.OK, run.text)
		self.assertEqual([prompt.dialog for prompt in run.ui.prompts], ["confirm"])
		self.assertEqual(host.keys_of("alice"), ED2 + "\n")

	def test_a_given_public_key_that_is_not_in_the_file_is_refused(self) -> None:
		run = self.run_with(self.host(), "action=remove", "user=alice", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("is not in /home/alice/.ssh/authorized_keys", run.text)
		self.assertEqual(run.changes(), [])

	def test_remove_needs_no_public_key_and_an_unattended_run_names_the_parameter(self) -> None:
		run = UsersRun(self.host(), login="carol")
		run.ui = UnattendedUi(log=run.log, vault=run.vault)
		self.assertEqual(run.run("action=remove", "user=alice"), ExitCode.REFUSED, run.text)
		self.assertIn("`public_key` is empty and nobody can pick it in this run", run.text)
		self.assertIn("pass `public_key=...`", run.text)
		self.assertEqual(run.changes(), [])

	def test_no_file_or_no_key_means_nothing_to_remove(self) -> None:
		for user in ("carol", "root"):
			with self.subTest(user=user):
				run = self.run_with(self.host(), "action=remove", f"user={user}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertEqual(run.changes(), [])

	def test_a_declined_confirmation_removes_nothing(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", "0").answer("confirm", False)
		self.assertEqual(run.run("action=remove", "user=bob"), ExitCode.DECLINED, run.text)
		self.assertEqual(run.changes(), [])
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(host.mutations, [])


class TargetUserTests(UsersCase):
	KEY_FILE = "/home/alice/.ssh/authorized_keys"

	def test_every_command_below_a_home_runs_as_that_user(self) -> None:
		for distro in DISTROS:
			runs = (
				("carol", self.answered(self.host(distro), "action=add", "user=carol", f"public_key={EC1}")),
				("alice", self.answered(self.host(distro), "action=add", "user=alice", f"public_key={ED3}")),
				("root", self.answered(self.host(distro), "action=add", "user=root", f"public_key={ED3}")),
				("alice", self.answered(self.host(distro), "action=remove", "user=alice", f"public_key={ED1}", login="carol")),
			)
			for user, run in runs:
				with self.subTest(distro=distro, user=user):
					self.assertEqual(run.code, ExitCode.OK, run.text)
					below = [display for display in run.displays() if "/home/" in display or "/root/" in display]
					self.assertGreater(len(below), 5, run.displays())
					for display in below:
						if not display.startswith("restorecon -- "):
							self.assertTrue(display.startswith(f"runuser -u {user} -- "), display)

	def test_reads_the_user_stopped_end_the_run_without_a_change(self) -> None:
		run = UsersRun(self.host(), login="carol")
		run.remote = StoppedRemote(run, "alice", 1, 137)
		self.assertEqual(run.run("action=add", "user=alice", f"public_key={ED3}"), ExitCode.FAILED, run.text)
		self.assertIn("the files of `alice` could not be read", run.text)
		self.assertEqual(run.changes(), [])

	def test_a_planted_temporary_or_backup_link_is_not_written_as_root(self) -> None:
		host = self.host()
		for name in (".transitus-new", f".transitus-bak-{STAMP}0"):
			host.links[self.KEY_FILE + name] = "/etc/e2e-target"
		run = self.answered(host, "action=remove", "user=alice", f"public_key={ED1}", login="carol")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.steps(), ["cp", "replace"])
		for change in run.changes():
			self.assertTrue(change.startswith("runuser -u alice -- "), change)
			self.assertNotIn(f"{self.KEY_FILE}.transitus-new ", change + " ")

	def test_removal_refuses_an_existing_backup_name(self) -> None:
		host = self.host()
		host.links[f"{self.KEY_FILE}.transitus-bak-{STAMP}"] = "/etc/e2e-target"
		run = self.answered(host, "action=remove", "user=alice", f"public_key={ED1}", login="carol")
		self.assertEqual(run.code, ExitCode.FAILED, run.text)
		self.assertIn("already exists", run.text)
		self.assertEqual(run.steps(), ["cp"])
		self.assertEqual(host.keys_of("alice"), ED1 + "\n" + ED2 + "\n")

	def test_a_user_who_cannot_run_commands_is_refused_before_any_file_test(self) -> None:
		for argv in (("action=add", "user=alice", f"public_key={ED3}"), ("action=remove", "user=alice")):
			with self.subTest(action=argv[0]):
				host = self.host()
				host.blocked_users.add("alice")
				run = self.run_with(host, *argv, login="carol")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertIn("cannot run commands as `alice` on this host (runuser and setsid from util-linux and timeout from coreutils are needed)", run.text)
				self.assertFalse([display for display in run.displays() if "/home/" in display])
				self.assertEqual(run.changes(), [])

	def test_a_path_the_user_cannot_write_fails_the_step_and_never_falls_back_to_root(self) -> None:
		cases = (
			("action=add", "alice", self.KEY_FILE),
			("action=add", "carol", "/home/carol"),
			("action=remove", "alice", self.KEY_FILE),
			("action=remove", "alice", "/home/alice/.ssh"),
		)
		for action, user, path in cases:
			with self.subTest(action=action, path=path):
				host = self.host()
				host.unwritable.add(path)
				run = self.answered(host, action, f"user={user}", f"public_key={ED3 if action == 'action=add' else ED1}", login="root")
				self.assertEqual(run.code, ExitCode.FAILED, run.text)
				self.assertIn(f"{path} is not writable by {user}; edit it by hand", run.text)
				self.assertEqual(run.changes(), [])
				self.assertEqual(host.mutations, [])


class ResultTests(UsersCase):
	def test_an_added_key_reports_the_action_the_user_count_the_key_count_and_the_table(self) -> None:
		run = self.answered(self.host("rhel9"), "action=add", "user=carol", f"public_key={EC1}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		rows = run.rows()
		self.assertEqual({label: value for label, value in rows.items() if label not in ("Host", "Changes applied")}, {"Action": "add", "Users": "1"})
		self.assertEqual(ResultReview.repeats(run.result), [])
		after = next(section for section in run.result.sections if section.title == "After the change")
		self.assertTrue(after.monospace)
		self.assertRegex(after.text or "", r"User\s+Password\s+Groups\s+Keys")
		self.assertRegex(after.text or "", r"(?m)carol\s+\S+\s+.*1\s*$")
		for text in run.reporter.texts():
			run.vault.assert_absent(text, "the result")
			self.assertNotIn(EC1.split()[1], text)

	def test_a_declined_change_reports_information_and_no_after_table(self) -> None:
		run = self.answered(self.host("rhel9"), "action=add", "user=carol", f"public_key={EC1}", confirm=False)
		self.assertEqual(run.result.status, ResultStatus.INFO)
		self.assertNotIn("Users", run.rows())
		self.assertEqual([section.title for section in run.result.sections if section.title == "After the change"], [])


class SdkRunTests(UsersCase):
	def test_a_full_add_through_the_fake_sdk_client(self) -> None:
		host = self.host("debian12")
		table = CommandTable().with_sudo_cached().add_handler(host)
		ui = FakeUi().answer("confirm", True)
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("debian12", 1000))
		lines: list[str] = []
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=["action=add", "user=carol", f"public_key={EC1}"], out=lines.append).run(
			SCRIPT.UserSshKeysTask()
		)
		self.assertEqual(code, ExitCode.OK, lines)
		self.assertEqual(
			host.mutations,
			[
				("install-dir", "/home/carol/.ssh"),
				("install-file", "/home/carol/.ssh/authorized_keys"),
				("append", "/home/carol/.ssh/authorized_keys"),
				("chmod", "/home/carol/.ssh/authorized_keys"),
			],
		)
		self.assertEqual(host.files["/home/carol/.ssh/authorized_keys"].content, EC1 + "\n")
		self.assertTrue(client.closed)
		self.assertEqual(
			[
				method
				for method, _ in client.calls
				if method not in ("tabs.run_command", "tabs.list", "sessions.get", "run.info", "run.set_progress", "run.set_result", "ui.confirm")
			],
			[],
		)
		ui.assert_all_used()


# endregion
