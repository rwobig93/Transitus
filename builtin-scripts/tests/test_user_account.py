"""Tests of `linux/14-user-account.py` against a simulated host: lock and unlock on every distribution, the root and login-user guards, group
membership by distribution with the danger confirmation, hostile values, a pure dry run and the result."""

# region Imports

# Python native packages
from pathlib import Path
from types import ModuleType

# Local packages
from transitus_sysadmin import ExitCode, ResultStatus
from transitus_sysadmin.testing import ScriptLoader

from ._users_host import DISTROS, HostCase, HostRun, UnattendedUi

# endregion

# region Globals

SCRIPT: ModuleType = ScriptLoader.load("user-account")

# endregion


# region Classes


class UsersRun(HostRun):
	factory = SCRIPT.UserAccountTask


class UsersCase(HostCase):
	run_class = UsersRun


class RefusalTests(UsersCase):
	def test_hostile_user_and_group_values_are_refused_before_any_host_command(self) -> None:
		for argument in (
			"user=bob;reboot",
			"user=bob && id",
			"user=$(id)",
			"user=`id`",
			"user=../etc",
			"user=-r",
			"user=bob\nroot",
			"user=ro ot",
			"user=" + "a" * 33,
			"group=wheel;id",
			"group=$(id)",
			"group=-g",
			"group=a..b",
		):
			with self.subTest(argument=argument):
				action = "add_to_group" if argument.startswith("group=") else "unlock"
				extra = ("user=carol",) if argument.startswith("group=") else ()
				run = self.run_with(self.host(), f"action={action}", argument, *extra)
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertFalse([display for display in run.displays() if display.startswith(("getent", "usermod", "passwd"))])
				self.assertEqual(run.changes(), [])

	def test_missing_unknown_and_system_accounts_are_refused(self) -> None:
		for user in ("nosuchuser", "daemon", "nobody"):
			with self.subTest(user=user):
				run = self.run_with(self.host(), "action=unlock", f"user={user}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertEqual(run.changes(), [])
		run = self.run_with(self.host(), "action=unlock")
		self.assertEqual(run.code, ExitCode.REFUSED)
		self.assertIn("`user` is required", run.text)

	def test_no_command_ever_creates_users_or_sets_passwords(self) -> None:
		for arguments in (
			("action=lock", "user=carol"),
			("action=unlock", "user=bob"),
			("action=add_to_group", "user=carol", "group=developers"),
		):
			with self.subTest(arguments=arguments[0]):
				run = UsersRun(self.host())
				run.ui.answer("confirm", True).answer("select", "0")
				run.run(*arguments)
				run.assert_no_forbidden()
		source = Path(__file__).resolve().parents[1].joinpath("linux", "14-user-account.py").read_text(encoding="utf-8")
		for word in ("useradd", "userdel", "chpasswd", "newusers", "adduser", "deluser", "usermod -p", "ssh-keygen", "authorized_keys"):
			self.assertNotIn(word, source)

	def test_the_old_action_names_are_not_accepted(self) -> None:
		for action in ("add_key", "remove_key", "list", "add"):
			with self.subTest(action=action):
				run = self.run_with(self.host(), f"action={action}", "user=carol")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertIn("one of lock, unlock, add_to_group", run.text)


class ActionTests(UsersCase):
	def test_an_unattended_run_without_an_action_is_refused_and_names_the_allowed_values(self) -> None:
		run = UsersRun(self.host())
		run.ui = UnattendedUi(log=run.log, vault=run.vault)
		self.assertEqual(run.run("user=carol"), ExitCode.REFUSED, run.text)
		self.assertIn("parameter `action` is required: pass one of lock, unlock, add_to_group", run.text)
		self.assertEqual(run.changes(), [])

	def test_a_run_with_a_ui_asks_for_the_action_and_goes_on_with_the_pick(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", "lock").answer("confirm", True)
		self.assertEqual(run.run("user=carol"), ExitCode.OK, run.text)
		(select,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "select"]
		self.assertEqual([option.value for option in select.options], ["lock", "unlock", "add_to_group"])
		self.assertEqual(run.changes(), ["usermod -L carol"])
		self.assertTrue(host.locked["carol"])

	def test_no_action_is_assumed_when_the_dialog_is_closed(self) -> None:
		run = UsersRun(self.host())
		run.ui.answer("select", None)
		self.assertEqual(run.run("user=carol"), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertIn("no value was picked for `action`", run.text)

	def test_a_picked_add_to_group_still_needs_the_group(self) -> None:
		run = UsersRun(self.host())
		run.ui.answer("select", "add_to_group")
		self.assertEqual(run.run("user=carol"), ExitCode.REFUSED, run.text)
		self.assertIn("parameter `group` is required when `action` is `add_to_group`", run.text)
		self.assertEqual(run.changes(), [])

	def test_a_given_action_asks_no_question(self) -> None:
		run = self.answered(self.host(), "action=unlock", "user=bob")
		self.assertEqual([prompt.dialog for prompt in run.ui.prompts], ["confirm"])


class LockTests(UsersCase):
	def test_lock_and_unlock_on_every_distribution(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				host = self.host(distro)
				run = self.answered(host, "action=lock", "user=carol")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertEqual(run.changes(), ["usermod -L carol"])
				self.assertTrue(host.locked["carol"])
				(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
				self.assertTrue(confirm.danger)
				self.assertIn("locks the password only", run.text)
				self.assertRegex(run.text, r"(?m)^carol +(locked|open)")
				run.assert_clean()
				again = self.answered(host, "action=unlock", "user=carol")
				self.assertEqual(again.changes(), ["usermod -U carol"])
				self.assertFalse(host.locked["carol"])
				(plain,) = [prompt for prompt in again.ui.prompts if prompt.dialog == "confirm"]
				self.assertFalse(plain.danger)

	def test_root_and_the_login_user_are_never_locked(self) -> None:
		for user, login in (("root", "alice"), ("root", "root"), ("alice", "alice")):
			with self.subTest(user=user, login=login):
				host = self.host()
				run = self.answered(host, "action=lock", f"user={user}", login=login)
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertEqual(run.changes(), [])
				self.assertFalse(host.locked[user])

	def test_an_account_already_in_the_wanted_state_is_skipped(self) -> None:
		host = self.host()
		for action, user in (("lock", "bob"), ("unlock", "carol")):
			with self.subTest(action=action):
				run = UsersRun(host)
				self.assertEqual(run.run(f"action={action}", f"user={user}"), ExitCode.OK, run.text)
				self.assertEqual(run.changes(), [])
				self.assertEqual(run.ui.prompts, [])
				self.assertIn("nothing to do", run.text)

	def test_the_dry_run_changes_nothing(self) -> None:
		host = self.host()
		run = self.run_with(host, "action=lock", "user=carol", "dry_run_only=true")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertFalse(host.locked["carol"])
		self.assertIn("usermod -L carol", run.text)
		run.assert_clean()

	def test_a_declined_lock_changes_nothing(self) -> None:
		host = self.host()
		run = self.answered(host, "action=lock", "user=carol", confirm=False)
		self.assertEqual(run.changes(), [])
		run.log.assert_nothing_applied_after_decline()


class GroupTests(UsersCase):
	def test_an_admin_group_gets_the_danger_confirmation_on_every_distribution(self) -> None:
		for distro, group in (("rhel9", "wheel"), ("sles15", "wheel"), ("debian12", "sudo"), ("ubuntu2404", "sudo")):
			with self.subTest(distro=distro):
				host = self.host(distro)
				run = self.answered(host, "action=add_to_group", "user=carol", f"group={group}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertEqual(run.changes(), [f"usermod -aG {group} carol"])
				self.assertIn(group, host.groups["carol"])
				self.assertEqual(host.groups["carol"][0], host.primary("carol"))
				(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
				self.assertTrue(confirm.danger)
				run.assert_clean()

	def test_add_to_group_without_a_group_is_refused_before_any_host_command_and_names_the_action(self) -> None:
		run = self.run_with(self.host(), "action=add_to_group", "user=carol")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("parameter `group` is required when `action` is `add_to_group`", run.text)
		self.assertEqual(run.displays(), [])
		self.assertEqual(run.ui.prompts, [])

	def test_a_group_is_not_required_for_lock_and_unlock(self) -> None:
		for action in ("lock", "unlock"):
			with self.subTest(action=action):
				run = self.run_with(self.host(), f"action={action}", "user=carol", "dry_run_only=true")
				self.assertEqual(run.code, ExitCode.OK, run.text)

	def test_a_named_group_is_appended_with_a_plain_confirmation(self) -> None:
		host = self.host()
		run = self.answered(host, "action=add_to_group", "user=carol", "group=developers")
		self.assertEqual(run.changes(), ["usermod -aG developers carol"])
		(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
		self.assertFalse(confirm.danger)
		self.assertEqual(host.groups["carol"], ["carol", "developers"])

	def test_every_group_command_uses_the_append_flag(self) -> None:
		for group in ("developers", "sudo"):
			host = self.host("debian12")
			run = self.answered(host, "action=add_to_group", "user=carol", f"group={group}")
			for display in run.changes():
				self.assertTrue(display.startswith("usermod -aG "), display)

	def test_a_missing_group_is_refused_and_a_member_is_skipped(self) -> None:
		host = self.host()
		run = self.run_with(host, "action=add_to_group", "user=carol", "group=nosuchgroup")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertEqual(run.changes(), [])
		member = UsersRun(host)
		self.assertEqual(member.run("action=add_to_group", "user=alice", "group=wheel"), ExitCode.OK, member.text)
		self.assertEqual(member.changes(), [])
		self.assertIn("nothing to do", member.text)

	def test_a_dry_run_and_a_decline_change_nothing(self) -> None:
		host = self.host()
		dry = self.run_with(host, "action=add_to_group", "user=carol", "group=developers", "dry_run_only=true")
		self.assertEqual(dry.changes(), [])
		declined = self.answered(host, "action=add_to_group", "user=carol", "group=developers", confirm=False)
		self.assertEqual(declined.changes(), [])
		declined.log.assert_nothing_applied_after_decline()
		self.assertEqual(host.groups["carol"], ["carol"])


class ResultTests(UsersCase):
	def test_a_lock_reports_no_key_count(self) -> None:
		run = self.answered(self.host("rhel9"), "action=lock", "user=carol")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		rows = run.rows()
		self.assertEqual((rows["Action"], rows["Users"]), ("lock", "1"))
		notes = next(section for section in run.result.sections if section.title == "Notes")
		self.assertIn("usermod -L locks the password only", notes.text or "")

	def test_a_declined_change_reports_information_and_no_after_table(self) -> None:
		run = self.answered(self.host("rhel9"), "action=lock", "user=carol", confirm=False)
		self.assertEqual(run.result.status, ResultStatus.INFO)
		self.assertNotIn("Users", run.rows())
		self.assertEqual([section.title for section in run.result.sections if section.title == "After the change"], [])


# endregion
