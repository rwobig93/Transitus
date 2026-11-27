"""Tests of linux/11-ad-leave.py against a simulated host: typed confirmation, managed-file removal, authselect restore,
the computer-account password and a join-then-leave round trip."""

# region Imports

# Python native packages
import unittest
from collections.abc import Sequence
from typing import Any, cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import ExitCode, RefusedError, ResultStatus, SysadminRunner
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.testing import SSH_TAB, CommandTable, FakeTransitusClient, FakeUi, ProbeOutput, ResultReview

from ._ad_host import DOMAIN, JOIN, LEAVE, OTHER_DOMAIN, AdRun, HostFile, RecordingUi, SimulatedAdHost
from ._manifest import ScriptManifest

# endregion

# region Globals

SUDO_SECRET = "SUDO-S3NT1NEL-pa$$"
REMOVE_SECRET = "REMOVE-S3NT1NEL-pa$$"
SUDO_DIALOG = "^sudo password"
REMOVE_DIALOG = "^Password of the domain account"
BASE = f"domain={DOMAIN}"
SUDOERS_TEXT = "# managed by transitus\n%linux-admins@corp.example.com ALL=(ALL) ALL"

# endregion


# region Classes


class LeaveCase(unittest.TestCase):
	def joined(self, distro: str = "rhel9", *, record: bool = True) -> SimulatedAdHost:
		host = SimulatedAdHost.joined_host(distro)
		host.files[JOIN.SUDOERS] = HostFile(SUDOERS_TEXT, "0440")
		if record and distro == "rhel9":
			host.add_record("sssd", "with-silent-lastlog")
		return host

	def leave(
		self, host: SimulatedAdHost, *argv: str, typed: str | None = DOMAIN, restore: bool = True, remove_secret: str | None = None, domain: bool = True
	) -> tuple[AdRun, ExitCode]:
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("confirm", True).answer("text", typed)
		if remove_secret is not None:
			run.ui.answer("secret", remove_secret, matching=REMOVE_DIALOG)
		if restore:
			run.ui.answer("confirm", True, matching="^Select the authselect profile")
		code = run.run(LEAVE.AdLeaveTask(), *([BASE] if domain else []), *argv)
		return run, code


class LeaveFlowTests(LeaveCase):
	def test_a_local_leave_removes_only_the_managed_files_and_restores_authselect(self) -> None:
		host = self.joined("rhel9")
		host.files["/etc/sudoers.d/other"] = HostFile("%wheel ALL=(ALL) ALL", "0440")
		run, code = self.leave(host)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(
			run.changes(),
			[
				"realm leave corp.example.com",
				f"rm -f {JOIN.DROP_IN}",
				"systemctl try-restart sssd.service",
				f"rm -f {JOIN.SUDOERS}",
				"authselect select sssd with-silent-lastlog",
			],
		)
		self.assertFalse(host.joined)
		self.assertNotIn(JOIN.DROP_IN, host.files)
		self.assertNotIn(JOIN.SUDOERS, host.files)
		self.assertIn("/etc/sudoers.d/other", host.files)
		self.assertEqual((host.authselect_profile, host.authselect_features), ("sssd", ["with-silent-lastlog"]))
		self.assertEqual(len(run.log.prompts("secret")), 1)
		run.log.assert_pure_before_confirm()
		run.assert_no_secret_leaks()
		run.ui.assert_all_used()
		self.assertIn("Reboot: not required", run.text)

	def test_the_domain_must_be_typed_to_confirm(self) -> None:
		host = self.joined("rhel9")
		run, _ = self.leave(host)
		typed = run.ui.prompts[[prompt.dialog for prompt in run.ui.prompts].index("text")]
		self.assertIn("Type corp.example.com to go ahead", typed.text)
		self.assertEqual(typed.pattern, r"^corp\.example\.com$")

	def test_a_dismissed_typed_confirmation_applies_nothing(self) -> None:
		host = self.joined("rhel9")
		run, code = self.leave(host, typed=None, restore=False)
		self.assertEqual(code, ExitCode.DECLINED, run.text)
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(run.changes(), [])
		self.assertTrue(host.joined)
		self.assertIn(JOIN.DROP_IN, host.files)

	def test_a_declined_plan_applies_nothing(self) -> None:
		host = self.joined("ubuntu2404")
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("confirm", False)
		self.assertEqual(run.run(LEAVE.AdLeaveTask(), BASE), ExitCode.DECLINED)
		run.log.assert_pure_before_confirm()
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.log.prompts("text"), [])

	def test_dry_run_only_changes_nothing(self) -> None:
		host = self.joined("sles15")
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG)
		self.assertEqual(run.run(LEAVE.AdLeaveTask(), BASE, "dry_run_only=true"), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertIn("WILL CHANGE (destructive)", run.text)

	def test_removing_the_computer_account_types_the_password_at_realms_prompt(self) -> None:
		host = self.joined("ubuntu2404")
		run, code = self.leave(host, "remove_account=true", "join_user=svc-join", restore=False, remove_secret=REMOVE_SECRET)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.changes()[0], "realm leave -U svc-join --remove corp.example.com")
		secret, prompt = run.secret_of("realm leave")
		self.assertIs(secret, run.issued("Password of the domain account svc-join"))
		self.assertEqual(prompt, LEAVE.REALM_PASSWORD_PROMPT_REGEX)
		self.assertEqual([call.display.split()[0] for call in run.remote.calls if call.secret_fed], ["sudo", "realm"])
		confirm = next(event.position for event in run.log.prompts("text"))
		asked = next(event.position for event in run.log.prompts("secret") if event.text.startswith("Password of"))
		self.assertLess(confirm, asked)
		run.assert_no_secret_leaks()
		self.assertIn("pam-auth-update --disable mkhomedir", run.text)

	def test_a_dismissed_password_leaves_nothing(self) -> None:
		host = self.joined("ubuntu2404")
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("secret", None, matching=REMOVE_DIALOG).answer("confirm", True).answer("text", DOMAIN)
		self.assertEqual(run.run(LEAVE.AdLeaveTask(), BASE, "remove_account=true"), ExitCode.OK, run.text)
		self.assertIn("cancelled", run.text)
		self.assertTrue(host.joined)
		self.assertFalse(any(display.startswith("realm leave") for display in run.displays()))
		self.assertEqual(run.changes(), [])


class UnattendedUi(RecordingUi):
	"""Dialogs of a run nobody can answer: a select is refused like the host does."""

	def select(self, text: str, options: Sequence[Any], *, title: str | None = None, default: str | None = None) -> str | None:
		raise RefusedError("this run has no dialogs")


class DomainChoiceTests(LeaveCase):
	def test_the_manifest_leaves_the_domain_optional(self) -> None:
		manifest = ScriptManifest("ad-leave")
		self.assertEqual(manifest.names, ["domain", "remove_account", "join_user", "dry_run_only"])
		self.assertFalse(manifest.parameter("domain").get("required", False))
		self.assertFalse(next(spec for spec in LEAVE.AdLeaveTask().parameter_spec() if spec.name == "domain").required)

	def test_the_only_joined_domain_is_used_without_asking(self) -> None:
		host = SimulatedAdHost.with_realms(1)
		run, code = self.leave(host, restore=False, domain=False)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.log.prompts("select"), [])
		self.assertIn(f"Domain: {DOMAIN} (the only one this host is joined to)", run.text)
		self.assertEqual(run.changes()[0], f"realm leave {DOMAIN}")
		self.assertFalse(host.joined)
		self.assertIn("Type corp.example.com to go ahead", next(prompt.text for prompt in run.ui.prompts if prompt.dialog == "text"))

	def test_several_joined_domains_ask_which_one_and_only_that_one_is_left(self) -> None:
		host = SimulatedAdHost.with_realms(2)
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("select", DOMAIN, matching="Which domain").answer("confirm", True).answer("text", DOMAIN)
		self.assertEqual(run.run(LEAVE.AdLeaveTask()), ExitCode.OK, run.text)
		(asked,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "select"]
		self.assertEqual([option.value for option in asked.options], [DOMAIN, OTHER_DOMAIN])
		self.assertEqual(run.changes()[0], f"realm leave {DOMAIN}")
		self.assertFalse(host.joined)
		self.assertIn(f"also joined to {OTHER_DOMAIN}", run.text)
		run.ui.assert_all_used()

	def test_a_given_domain_skips_the_list_even_with_several_joined(self) -> None:
		run, code = self.leave(SimulatedAdHost.with_realms(2), restore=False)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.log.prompts("select"), [])

	def test_a_closed_domain_dialog_cancels_and_changes_nothing(self) -> None:
		host = SimulatedAdHost.with_realms(2)
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("select", None, matching="Which domain")
		code = run.run(LEAVE.AdLeaveTask())
		self.assertNotEqual(code, ExitCode.FAILED, run.text)
		self.assertIn("no value was picked for `domain`", run.text)
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.log.prompts("confirm"), [])
		self.assertTrue(host.joined)

	def test_an_unattended_run_with_several_joined_domains_is_refused_naming_the_parameter(self) -> None:
		host = SimulatedAdHost.with_realms(2)
		run = AdRun(host)
		run.ui = UnattendedUi(log=run.log, vault=run.vault)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG)
		self.assertEqual(run.run(LEAVE.AdLeaveTask()), ExitCode.REFUSED, run.text)
		self.assertIn("`domain` is empty and nobody can pick it in this run", run.text)
		self.assertIn("pass `domain=...`", run.text)
		self.assertEqual(run.changes(), [])
		self.assertTrue(host.joined)

	def test_a_host_joined_to_nothing_is_refused_without_a_list_when_no_domain_is_given(self) -> None:
		for host in (SimulatedAdHost.with_realms(0), SimulatedAdHost("rhel9")):
			with self.subTest(realmd_installed=host.packages_installed):
				run = AdRun(host)
				run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG)
				self.assertEqual(run.run(LEAVE.AdLeaveTask()), ExitCode.REFUSED, run.text)
				self.assertIn("this host is not joined to any domain", run.text)
				self.assertEqual((run.changes(), run.log.prompts("select"), run.log.prompts("confirm")), ([], [], []))


class ManagedFileTests(LeaveCase):
	def test_unmanaged_files_are_left_alone(self) -> None:
		host = self.joined("rhel9", record=False)
		host.files[JOIN.DROP_IN] = HostFile("[domain/corp.example.com]\nuse_fully_qualified_names = False", "0600")
		host.files[JOIN.SUDOERS] = HostFile("%admins ALL=(ALL) ALL", "0440")
		run, code = self.leave(host, restore=False)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.changes(), ["realm leave corp.example.com"])
		self.assertIn(JOIN.DROP_IN, host.files)
		self.assertIn(JOIN.SUDOERS, host.files)
		self.assertIn("is left alone", run.text)
		self.assertIn("no transitus backup records the authselect profile", run.text)

	def test_the_drop_in_of_another_domain_is_left_alone(self) -> None:
		host = self.joined("sles15")
		host.files[JOIN.DROP_IN] = HostFile("# managed by transitus\n[domain/other.example.org]\nuse_fully_qualified_names = True", "0600")
		run, code = self.leave(host, restore=False)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertNotIn(f"rm -f {JOIN.DROP_IN}", run.changes())
		self.assertIn(f"rm -f {JOIN.SUDOERS}", run.changes())
		self.assertIn("pam-config -d --mkhomedir", run.text)

	def test_a_host_that_is_not_joined_has_nothing_to_do(self) -> None:
		host = SimulatedAdHost("rhel9", packages_installed=True)
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG)
		self.assertEqual(run.run(LEAVE.AdLeaveTask(), BASE), ExitCode.OK, run.text)
		self.assertIn("nothing to do", run.text)
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.log.prompts("confirm"), [])

	def test_the_newest_record_is_restored_and_a_custom_profile_is_left_to_the_admin(self) -> None:
		host = self.joined("rhel9", record=False)
		host.add_record("minimal", stamp="20250101-000000")
		host.add_record("sssd", "with-faillock", stamp="20261001-120000")
		run, code = self.leave(host)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertIn("authselect select sssd with-faillock", run.changes())
		host = self.joined("rhel9", record=False)
		host.add_record("custom/corp")
		run, code = self.leave(host, restore=False)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertFalse(any(change.startswith("authselect") for change in run.changes()))
		self.assertIn("restore it by hand", run.text)


class ResultTests(LeaveCase):
	def test_a_local_leave_reports_the_domain_and_what_was_removed(self) -> None:
		run, code = self.leave(self.joined("rhel9"))
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.result.summary, f"Leave an Active Directory domain: applied\nLeft the domain {DOMAIN}")
		rows = run.rows()
		self.assertEqual([label for label in rows if label not in ("Host", "Changes applied")], ["Removed"])
		self.assertEqual(rows["Removed"], "2")
		self.assertEqual(run.section("Removed and left alone").text, "removed: Remove the SSSD drop-in\nremoved: Remove the sudoers drop-in")
		self.assertIn("Removed: Remove the SSSD drop-in, Remove the sudoers drop-in", run.text)
		self.assertNotIn("Notes", [section.title for section in run.result.sections], "the removed list is said once")
		self.assertEqual(ResultReview.repeats(run.result), [])
		run.assert_no_secret_leaks()

	def test_files_left_alone_are_listed_next_to_the_removed_count(self) -> None:
		host = self.joined("rhel9", record=False)
		host.files[JOIN.SUDOERS] = HostFile("%admins ALL=(ALL) ALL", "0440")
		run, code = self.leave(host, restore=False)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.rows()["Removed"], "1")
		self.assertEqual(
			run.section("Removed and left alone").text,
			f"removed: Remove the SSSD drop-in\nleft alone: {JOIN.SUDOERS} is left alone: it is not managed by transitus",
		)

	def test_a_host_that_is_not_joined_reports_it_and_has_no_section(self) -> None:
		run = AdRun(SimulatedAdHost("rhel9", packages_installed=True))
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG)
		self.assertEqual(run.run(LEAVE.AdLeaveTask(), BASE), ExitCode.OK, run.text)
		self.assertTrue((run.result.summary or "").endswith(f"\nThe host was not joined to {DOMAIN}"), run.result.summary)
		self.assertEqual(run.rows()["Removed"], "0")
		self.assertFalse([section for section in run.result.sections if section.title == "Removed and left alone"])

	def test_a_declined_plan_reports_information_and_no_leave(self) -> None:
		run = AdRun(self.joined("ubuntu2404"))
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("confirm", False)
		run.run(LEAVE.AdLeaveTask(), BASE)
		self.assertEqual(run.result.status, ResultStatus.INFO)
		self.assertNotIn("Removed", run.rows())
		self.assertNotIn("Left the domain", run.result.summary or "")

	def test_the_probe_reports_its_reads_in_order(self) -> None:
		run, _ = self.leave(self.joined("rhel9"))
		messages = [message for _, message in run.progress]
		wanted = ["Reading the domains this host is joined to", "Reading the files the join manages"]
		self.assertEqual([message for message in messages if message in wanted], wanted)

	def test_the_computer_account_password_never_reaches_the_result(self) -> None:
		run, code = self.leave(self.joined("ubuntu2404"), "remove_account=true", restore=False, remove_secret=REMOVE_SECRET)
		self.assertEqual(code, ExitCode.OK, run.text)
		run.assert_no_secret_leaks()


class RoundTripTests(unittest.TestCase):
	def test_join_then_leave_returns_the_host_to_where_it_was(self) -> None:
		host = SimulatedAdHost("rhel9")
		before = (host.authselect_profile, list(host.authselect_features))
		join = AdRun(host)
		join.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("secret", "JOIN-S3NT1NEL", matching=REMOVE_DIALOG).answer("confirm", True, True)
		self.assertEqual(join.run(JOIN.AdJoinTask(), BASE, "sudo_group=linux-admins"), ExitCode.OK, join.text)
		self.assertEqual(host.authselect_features, ["with-silent-lastlog", "with-mkhomedir"])
		leave = AdRun(host)
		leave.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("confirm", True, True).answer("text", DOMAIN)
		self.assertEqual(leave.run(LEAVE.AdLeaveTask(), BASE), ExitCode.OK, leave.text)
		self.assertFalse(host.joined)
		self.assertEqual((host.authselect_profile, host.authselect_features), before)
		self.assertNotIn(JOIN.DROP_IN, host.files)
		self.assertNotIn(JOIN.SUDOERS, host.files)


class FakeSdkTests(unittest.TestCase):
	def test_one_leave_through_the_real_binding_and_the_fake_sdk(self) -> None:
		host = SimulatedAdHost.joined_host("rhel9")
		table = CommandTable().with_sudo_password().add_handler(host)
		ui = FakeUi().answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("secret", REMOVE_SECRET, matching=REMOVE_DIALOG)
		ui.answer("confirm", True).answer("text", DOMAIN)
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("rhel9"))
		lines: list[str] = []
		binding = SdkBinding(cast(TransitusClient, client), SSH_TAB.tab)
		code = SysadminRunner(binding, argv=[BASE, "remove_account=true"], out=lines.append).run(LEAVE.AdLeaveTask())
		self.assertEqual(code, ExitCode.OK, "\n".join(lines))
		client.log.assert_pure_before_confirm()
		prompts = [params["secret_input"]["prompt"] for method, params in client.calls if method == "tabs.run_command" and params.get("secret_input")]
		self.assertEqual(prompts[-1], LEAVE.REALM_PASSWORD_PROMPT_REGEX)
		self.assertFalse(host.joined)
		client.vault.assert_absent("\n".join(lines) + repr(client.calls), "the run log or the SDK calls")


# endregion
