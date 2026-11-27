"""Tests of linux/10-ad-join.py against a simulated host: preflight, plan, secrets, per-family commands, drop-ins and reruns."""

# region Imports

# Python native packages
import re
import unittest
from typing import Any, cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import CommandResult, ExitCode, HostProbe, ResultStatus, SysadminRunner
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.params import DRY_RUN_DESCRIPTION, DRY_RUN_LABEL
from transitus_sysadmin.privilege import SUDO_PROMPT_REGEX
from transitus_sysadmin.testing import SSH_TAB, Answer, CommandTable, FakeTransitusClient, FakeUi, Invocation, ProbeOutput, ResultReview

from ._ad_host import DOMAIN, JOIN, STAMP, AdRun, HostFile, SimulatedAdHost
from ._manifest import ScriptManifest

# endregion

# region Globals

SUDO_SECRET = "SUDO-S3NT1NEL-pa$$"
JOIN_SECRET = "JOIN-S3NT1NEL-pa$$"
SUDO_DIALOG = "^sudo password"
JOIN_DIALOG = "^Password of the domain account"
BASE = f"domain={DOMAIN}"
TEMPORARY = f"/root/transitus-sudoers-{STAMP}.tmp"
PACKAGE_COMMANDS = {
	"rhel9": ["dnf install -y realmd sssd sssd-tools oddjob oddjob-mkhomedir adcli samba-common-tools krb5-workstation authselect"],
	"ubuntu2404": ["apt-get update", "apt-get install -y realmd sssd sssd-ad sssd-tools adcli libnss-sss libpam-sss samba-common-bin packagekit krb5-user"],
	"sles15": ["zypper -n install realmd adcli sssd sssd-tools sssd-ad samba-client krb5-client"],
}
HOME_COMMANDS = {
	"rhel9": ["authselect enable-feature with-mkhomedir", "systemctl enable --now oddjobd.service"],
	"ubuntu2404": ["pam-auth-update --enable mkhomedir"],
	"sles15": ["pam-config -a --mkhomedir"],
}

# endregion


# region Classes


class JoinCase(unittest.TestCase):
	def full_run(self, host: SimulatedAdHost, *argv: str, user: str = "alice") -> tuple[AdRun, ExitCode]:
		"""A join that answers every dialog yes: sudo password, plan, packages, join password."""
		run = AdRun(host, user=user)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("secret", JOIN_SECRET, matching=JOIN_DIALOG)
		run.ui.answer("confirm", True, True)
		code = run.run(JOIN.AdJoinTask(), BASE, *argv)
		return run, code

	def dry_run(self, host: SimulatedAdHost, *argv: str, user: str = "alice") -> tuple[AdRun, ExitCode]:
		run = AdRun(host, user=user)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG)
		code = run.run(JOIN.AdJoinTask(), BASE, "dry_run_only=true", *argv)
		return run, code

	def assertSafe(self, run: AdRun) -> None:
		run.assert_no_secret_leaks()
		run.assert_never_forbidden()
		run.log.assert_pure_before_confirm()

	def assertRow(self, run: AdRun, check: str, verdict: str) -> None:
		rows = [line for line in run.text.splitlines() if line.startswith(check)]
		self.assertTrue(rows, f"no preflight row {check!r} in:\n{run.text}")
		self.assertIn(f"  {verdict}  ", rows[0] + "  ", rows[0])


class JoinFlowTests(JoinCase):
	def test_a_fresh_host_of_each_family_runs_exactly_the_planned_commands(self) -> None:
		for distro in ("rhel9", "ubuntu2404", "sles15"):
			with self.subTest(distro=distro):
				host = SimulatedAdHost(distro)
				run, code = self.full_run(host)
				self.assertEqual(code, ExitCode.OK, run.text)
				self.assertSafe(run)
				changes = run.changes()
				for command in PACKAGE_COMMANDS[distro] + HOME_COMMANDS[distro]:
					self.assertIn(command, run.displays())
				self.assertIn("realm join --verbose -U Administrator corp.example.com", changes)
				self.assertLess(changes.index(PACKAGE_COMMANDS[distro][-1]), changes.index("realm join --verbose -U Administrator corp.example.com"))
				self.assertLess(changes.index("realm join --verbose -U Administrator corp.example.com"), changes.index(HOME_COMMANDS[distro][0]))
				self.assertEqual(changes[-2:], ["systemctl restart sssd.service", "sss_cache -E"])
				self.assertTrue(host.joined)
				self.assertEqual(host.backups, {f"/root/transitus-backup-{STAMP}": list(JOIN.BACKUP_FILES)})
				self.assertIn("Reboot: not required", run.text)
				self.assertIn(f"Backup of the files the join changes: /root/transitus-backup-{STAMP}", run.text)
				self.assertIn("in a second SSH session before you close this one", run.text)
				self.assertIn("Verify: realm list shows corp.example.com as kerberos-member: ok", run.text)

	def test_the_dialogs_come_in_order_and_the_join_password_only_after_the_confirm(self) -> None:
		run, code = self.full_run(SimulatedAdHost("rhel9"))
		self.assertEqual(code, ExitCode.OK)
		dialogs = [(event.dialog, event.text.split("\n")[0]) for event in run.log.prompts()]
		self.assertEqual([dialog for dialog, _ in dialogs], ["secret", "confirm", "confirm", "secret"])
		self.assertTrue(dialogs[0][1].startswith("sudo password"))
		self.assertTrue(dialogs[3][1].startswith("Password of the domain account Administrator"))
		sudo = run.log.prompts("secret")[0].position
		first_check = next(event.position for event in run.log.runs() if event.text.startswith("date "))
		self.assertLess(sudo, first_check, "the sudo password is asked for once, before the preflight")
		join = next(event.position for event in run.log.runs() if event.text.startswith("realm join"))
		self.assertEqual(max(event.position for event in run.log.prompts()), join - 1)
		run.ui.assert_all_used()

	def test_the_join_password_travels_only_as_the_handle_at_the_password_prompt(self) -> None:
		run, _ = self.full_run(SimulatedAdHost("ubuntu2404"))
		secret, prompt = run.secret_of("realm join")
		self.assertIsNotNone(secret)
		self.assertIs(secret, run.issued("Password of the domain account"))
		self.assertIsNot(secret, run.issued("sudo password"))
		self.assertEqual(prompt, JOIN.REALM_PASSWORD_PROMPT_REGEX)
		join_call = next(call for call in run.remote.calls if call.display.startswith("realm join"))
		self.assertTrue(join_call.secret_fed)
		self.assertNotIn("-p", join_call.display.split())
		self.assertNotIn("--password", join_call.line)
		self.assertEqual([call.display.split()[0] for call in run.remote.calls if call.secret_fed], ["sudo", "realm"])
		for sentinel in (SUDO_SECRET, JOIN_SECRET):
			self.assertNotIn(sentinel, run.text)
			self.assertNotIn(sentinel, repr(run.remote.calls))
		run.assert_no_secret_leaks()

	def test_the_prompt_regex_matches_realms_prompt_and_not_the_echoed_command(self) -> None:
		self.assertIsNotNone(re.search(JOIN.REALM_PASSWORD_PROMPT_REGEX, "Password for Administrator: "))
		self.assertIsNotNone(re.search(JOIN.REALM_PASSWORD_PROMPT_REGEX, "Password for admin@CORP.EXAMPLE.COM:"))
		echoed = "command sudo -n env LC_ALL=C realm join --verbose -U Administrator corp.example.com"
		self.assertIsNone(re.search(JOIN.REALM_PASSWORD_PROMPT_REGEX, echoed))

	def test_a_dismissed_join_password_joins_nothing(self) -> None:
		host = SimulatedAdHost("rhel9")
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("secret", None, matching=JOIN_DIALOG).answer("confirm", True, True)
		code = run.run(JOIN.AdJoinTask(), BASE)
		self.assertEqual(code, ExitCode.OK)
		self.assertIn("cancelled", run.text)
		self.assertFalse(host.joined)
		self.assertFalse(any(display.startswith("realm join") for display in run.displays()))
		self.assertNotIn("sss_cache -E", run.displays())

	def test_a_declined_plan_applies_nothing_and_asks_no_join_password(self) -> None:
		host = SimulatedAdHost("rhel9")
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("confirm", False)
		self.assertEqual(run.run(JOIN.AdJoinTask(), BASE), ExitCode.DECLINED)
		run.log.assert_pure_before_confirm()
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(run.changes(), [])
		self.assertEqual(len(run.log.prompts("secret")), 1)
		self.assertIn("declined, nothing was changed", run.text)

	def test_dry_run_only_prints_the_plan_and_changes_nothing(self) -> None:
		run, code = self.dry_run(SimulatedAdHost("sles15"))
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.log.prompts("confirm"), [])
		self.assertIn("Preflight:", run.text)
		self.assertIn("Plan (dry run):", run.text)
		self.assertIn("dry run only, nothing was changed", run.text)
		self.assertSafe(run)

	def test_root_needs_no_sudo_password(self) -> None:
		host = SimulatedAdHost("rhel9")
		run = AdRun(host, uid=0, user="root")
		run.ui.answer("confirm", True, True).answer("secret", JOIN_SECRET, matching=JOIN_DIALOG)
		self.assertEqual(run.run(JOIN.AdJoinTask(), BASE), ExitCode.OK, run.text)
		self.assertEqual(len(run.log.prompts("secret")), 1)
		self.assertNotIn("sudo -k", run.displays())


class RerunTests(JoinCase):
	def test_a_second_run_finds_everything_done(self) -> None:
		for distro in ("rhel9", "ubuntu2404", "sles15"):
			with self.subTest(distro=distro):
				host = SimulatedAdHost(distro)
				first, code = self.full_run(host, "sudo_group=linux-admins")
				self.assertEqual(code, ExitCode.OK, first.text)
				second = AdRun(host)
				second.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG)
				self.assertEqual(second.run(JOIN.AdJoinTask(), BASE, "sudo_group=linux-admins"), ExitCode.OK, second.text)
				self.assertEqual(second.changes(), [])
				self.assertEqual(second.log.prompts("confirm"), [])
				self.assertIn("nothing to do", second.text)
				self.assertEqual(len(host.join_words), 1)

	def test_an_already_joined_host_skips_the_join_and_the_packages(self) -> None:
		for distro in ("rhel9", "ubuntu2404", "sles15"):
			with self.subTest(distro=distro):
				host = SimulatedAdHost.joined_host(distro)
				run = AdRun(host)
				run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG)
				self.assertEqual(run.run(JOIN.AdJoinTask(), BASE), ExitCode.OK, run.text)
				self.assertIn("already joined to corp.example.com: the join is skipped", run.text)
				for title in ("Install the realmd and SSSD packages", "Join the domain"):
					rows = [line for line in run.text.splitlines() if title in line and "already done" in line]
					self.assertTrue(rows, f"{title} not skipped:\n{run.text}")
				self.assertFalse(any(display.startswith(("realm join", "realm discover", "dnf", "apt-get", "zypper")) for display in run.displays()))
				self.assertEqual(run.changes(), [])

	def test_a_joined_host_with_a_new_policy_changes_only_the_policy(self) -> None:
		host = SimulatedAdHost.joined_host("rhel9")
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("confirm", True)
		code = run.run(JOIN.AdJoinTask(), BASE, "login_policy=groups_users", "permit=group:linux-admins,group:dba,user:carol")
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(
			[change for change in run.changes() if not change.startswith("sh -c")],
			[f"realm permit -R {DOMAIN} -g linux-admins@corp.example.com dba@corp.example.com", f"realm permit -R {DOMAIN} carol@corp.example.com"],
		)
		self.assertEqual(host.policy, "allow-permitted-logins")
		self.assertEqual(len(run.log.prompts("secret")), 1)

	def test_permitting_everyone_names_the_joined_realm(self) -> None:
		host = SimulatedAdHost.joined_host("rhel9")
		host.policy, host.permitted_groups = "allow-permitted-logins", ["linux-admins@corp.example.com"]
		run = AdRun(host)
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("confirm", True)
		self.assertEqual(run.run(JOIN.AdJoinTask(), BASE), ExitCode.OK, run.text)
		self.assertEqual([change for change in run.changes() if not change.startswith("sh -c")], [f"realm permit -R {DOMAIN} --all"])
		self.assertEqual((host.policy, host.permitted_groups), ("allow-realm-logins", []))


class PreflightTests(JoinCase):
	def test_a_clock_more_than_300_s_off_fails_before_anything_changes(self) -> None:
		for distro in ("rhel9", "ubuntu2404"):
			with self.subTest(distro=distro):
				host = SimulatedAdHost(distro, skew_s=400.0)
				run, code = self.full_run(host)
				self.assertEqual(code, ExitCode.REFUSED, run.text)
				self.assertRow(run, "Clock offset", "fail")
				self.assertEqual(run.changes(), [])
				self.assertEqual(run.log.prompts("confirm"), [])
				self.assertIn("preflight failed (Clock offset)", run.text)

	def test_a_clock_90_s_off_only_warns(self) -> None:
		run, code = self.dry_run(SimulatedAdHost("sles15", skew_s=90.0))
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertRow(run, "Clock offset", "warn")

	def test_a_closed_port_to_the_dc_fails(self) -> None:
		run, code = self.full_run(SimulatedAdHost("rhel9", closed_ports={"88"}))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertRow(run, "Ports to the DC", "fail")
		self.assertIn("dc1.corp.example.com: closed or filtered 88", run.text)
		self.assertEqual(run.changes(), [])

	def test_every_port_is_checked_against_the_first_srv_target(self) -> None:
		run, _ = self.dry_run(SimulatedAdHost("rhel9"))
		ports = [display.split()[-1] for display in run.displays() if display.startswith("timeout 3 bash -c")]
		self.assertEqual(ports, list(JOIN.DC_PORTS))
		self.assertTrue(all(" dc1.corp.example.com " in display for display in run.displays() if display.startswith("timeout 3")))

	def test_missing_srv_records_fail(self) -> None:
		run, code = self.dry_run(SimulatedAdHost("rhel9", srv=False))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertRow(run, "SRV records", "fail")

	def test_dig_is_the_fallback_and_no_tool_only_warns(self) -> None:
		run, code = self.dry_run(SimulatedAdHost("rhel9", missing_tools={"host"}))
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertIn(f"dig +short SRV _ldap._tcp.dc._msdcs.{DOMAIN}", run.displays())
		self.assertRow(run, "SRV records", "pass")
		run, code = self.dry_run(SimulatedAdHost("rhel9", missing_tools={"host", "dig"}))
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertIn("cannot check SRV", run.text)
		self.assertRow(run, "Ports to the DC", "warn")

	def test_a_localhost_name_fails(self) -> None:
		run, code = self.dry_run(SimulatedAdHost("rhel9", hostname="localhost.localdomain"))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertRow(run, "Host name", "fail")

	def test_another_joined_domain_fails(self) -> None:
		run, code = self.dry_run(SimulatedAdHost("rhel9", packages_installed=True, other_domain="other.example.org"))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertIn("already joined to other.example.org", run.text)

	def test_discovery_must_find_active_directory(self) -> None:
		run, code = self.dry_run(SimulatedAdHost("rhel9", packages_installed=True, server_software=("ipa",)))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertRow(run, "Discovery", "fail")
		host = SimulatedAdHost("rhel9", packages_installed=True, server_software=("ipa", "active-directory"))
		run, code = self.full_run(host)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertIn("realm join --verbose -U Administrator --server-software=active-directory corp.example.com", run.changes())

	def test_an_unmanaged_drop_in_fails(self) -> None:
		host = SimulatedAdHost("rhel9")
		host.files[JOIN.DROP_IN] = HostFile("[domain/corp.example.com]\nuse_fully_qualified_names = False", "0600")
		run, code = self.dry_run(host)
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertRow(run, "SSSD drop-in", "fail")


class LockoutTests(JoinCase):
	def test_a_permit_list_without_the_current_domain_user_warns(self) -> None:
		host = SimulatedAdHost.joined_host("rhel9")
		host.login_groups = ["domain users@corp.example.com", "dba@corp.example.com"]
		run, code = self.dry_run(host, "login_policy=groups_users", "permit=group:linux-admins", user="bob@corp.example.com")
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertIn("lock yourself out", run.text)
		self.assertRow(run, "Lockout", "warn")

	def test_a_covered_or_local_user_does_not_warn(self) -> None:
		for argv, user in (
			(("permit=group:dba",), "bob@corp.example.com"),
			(("permit=user:bob",), "bob@corp.example.com"),
			(("permit=group:linux-admins",), "alice"),
		):
			with self.subTest(argv=argv, user=user):
				host = SimulatedAdHost.joined_host("rhel9")
				host.login_groups = ["domain users@corp.example.com", "dba@corp.example.com"]
				run, code = self.dry_run(host, "login_policy=groups_users", *argv, user=user)
				self.assertEqual(code, ExitCode.OK, run.text)
				self.assertNotIn("lock yourself out", run.text)

	def test_realm_deny_never_runs(self) -> None:
		for argv in ((), ("login_policy=groups_users", "permit=user:bob")):
			with self.subTest(argv=argv):
				run, code = self.full_run(SimulatedAdHost("ubuntu2404"), *argv)
				self.assertEqual(code, ExitCode.OK, run.text)
				run.assert_never_forbidden()
				self.assertFalse(any("deny" in display for display in run.displays()))


class ValidationTests(JoinCase):
	HOSTILE = (
		("domain", "corp.example.com;id"),
		("domain", "$(id).example.com"),
		("domain", "corp example.com"),
		("domain", "corp.example.com`id`"),
		("computer_ou", "OU=x;DC=example"),
		("computer_ou", "OU=$(id),DC=example"),
		("computer_ou", "OU=x ,DC=example"),
		("computer_name", "web01;id"),
		("computer_name", "a-very-long-computer-name"),
		("join_user", "admin;id"),
		("sudo_group", "wheel;id"),
		("sudo_group", "domain admins"),
		("probe_user", "$(id)"),
	)
	HOSTILE_LISTS = (
		("permit", "group:admins;id"),
		("permit", "group:$(id)"),
		("permit", "group:linux admins"),
		("permit", "group:a,group:b c"),
		("permit", "group:a,,group:b"),
		("permit", "user:bob;id"),
		("permit", "user:bob@corp.example.com"),
		("permit", "admins"),
		("permit", "host:web01"),
		("permit", "Group:admins"),
		("permit", "group:"),
	)

	def assertRefusedBeforeAnyCommand(self, argv: list[str], value: str, cause: str = "") -> None:
		run = AdRun(SimulatedAdHost("rhel9"))
		code = run.run(JOIN.AdJoinTask(), *argv)
		self.assertEqual(code, ExitCode.REFUSED, run.text)
		self.assertIn(cause, run.text)
		self.assertEqual([display for display in run.displays() if display != HostProbe.command().display()], [])
		self.assertEqual(run.log.prompts(), [])
		self.assertFalse(any(value in call.line for call in run.remote.calls))

	def test_hostile_values_are_refused_before_any_command_uses_them(self) -> None:
		for name, value in self.HOSTILE:
			with self.subTest(name=name, value=value):
				argv = [f"{name}={value}"] if name == "domain" else [BASE, f"{name}={value}"]
				self.assertRefusedBeforeAnyCommand(argv, value)

	def test_hostile_permit_lists_are_refused_before_the_sudo_password_is_asked(self) -> None:
		for name, value in self.HOSTILE_LISTS:
			with self.subTest(name=name, value=value):
				self.assertRefusedBeforeAnyCommand([BASE, "login_policy=groups_users", f"{name}={value}"], value)

	def test_a_permit_entry_in_neither_form_names_both_forms(self) -> None:
		self.assertRefusedBeforeAnyCommand([BASE, "login_policy=groups_users", "permit=admins"], "admins", "`admins` is not `group:<name>` or `user:<name>`")

	def test_a_groups_users_policy_without_permit_is_refused_naming_both_parameters(self) -> None:
		self.assertRefusedBeforeAnyCommand([BASE, "login_policy=groups_users"], "groups_users", "parameter `permit` is required when `login_policy` is `groups_users`")

	def test_permit_is_ignored_unless_the_policy_is_groups_users(self) -> None:
		for argv in (["permit=user:bob"], ["login_policy=all", "permit=group:dba"]):
			with self.subTest(argv=argv):
				host = SimulatedAdHost("rhel9")
				run, code = self.full_run(host, *argv)
				self.assertEqual(code, ExitCode.OK, run.text)
				self.assertEqual((host.permitted_groups, host.permitted_logins), ([], []))

	def test_the_removed_parameters_are_unknown(self) -> None:
		for argv in (["permit_groups=dba"], ["permit_users=bob"], ["home_pattern=/home/%u"]):
			with self.subTest(argv=argv):
				self.assertRefusedBeforeAnyCommand([BASE, *argv], argv[0].partition("=")[2], f"unknown parameter `{argv[0].partition('=')[0]}`")

	def test_a_dn_with_spaces_inside_a_value_is_accepted(self) -> None:
		host = SimulatedAdHost("rhel9")
		run, code = self.full_run(host, "computer_ou=OU=Linux Servers,DC=corp,DC=example,DC=com", "computer_name=WEB01")
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertIn(
			("realm", "join", "--verbose", "-U", "Administrator", "--computer-ou=OU=Linux Servers,DC=corp,DC=example,DC=com", "--computer-name=WEB01", DOMAIN), host.join_words
		)


class HomeDirectoryTests(JoinCase):
	def test_a_non_sssd_profile_is_selected_without_force(self) -> None:
		host = SimulatedAdHost("rhel9", authselect_profile="local")
		run, code = self.full_run(host)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertIn("authselect select sssd with-mkhomedir", run.changes())
		self.assertEqual(host.authselect_profile, "sssd")

	def test_an_unmanaged_pam_configuration_is_left_with_a_manual_step(self) -> None:
		host = SimulatedAdHost("rhel9", authselect_profile=None)
		run, code = self.full_run(host)
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertFalse(any(change.startswith("authselect") for change in run.changes()))
		self.assertIn("Next: PAM is not managed by authselect", run.text)
		run.assert_never_forbidden()

	def test_mkhomedir_off_plans_no_pam_change(self) -> None:
		run, code = self.full_run(SimulatedAdHost("ubuntu2404"), "mkhomedir=false")
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertNotIn("pam-auth-update --enable mkhomedir", run.displays())


class DropInTests(JoinCase):
	def test_the_sssd_drop_in_is_0600_with_the_managed_header(self) -> None:
		host = SimulatedAdHost("rhel9")
		run, code = self.full_run(host, "fqdn_usernames=false", "ad_gpo_permissive=true")
		self.assertEqual(code, ExitCode.OK, run.text)
		written = host.files[JOIN.DROP_IN]
		self.assertEqual(written.mode, "0600")
		self.assertEqual(
			written.content.split("\n"),
			["# managed by transitus", "[domain/corp.example.com]", "use_fully_qualified_names = False", "ad_gpo_access_control = permissive"],
		)
		self.assertIn("sssctl config-check", run.displays())
		self.assertFalse(any(display.endswith("/etc/sssd/sssd.conf") and display.startswith("sh -c 'umask 077; t=") for display in run.displays()))

	def test_gpo_enforcing_stays_the_default(self) -> None:
		host = SimulatedAdHost("rhel9")
		self.full_run(host)
		self.assertNotIn("ad_gpo_access_control", host.files[JOIN.DROP_IN].content)

	def test_a_failed_config_check_removes_the_drop_in(self) -> None:
		host = SimulatedAdHost("rhel9", config_check_ok=False)
		run, code = self.full_run(host)
		self.assertEqual(code, ExitCode.FAILED, run.text)
		self.assertNotIn(JOIN.DROP_IN, host.files)
		changes = run.changes()
		self.assertIn(f"rm -f {JOIN.DROP_IN}", changes)
		self.assertNotIn("systemctl restart sssd.service", changes)
		self.assertIn("was removed again", run.text)
		run.assert_no_secret_leaks()

	def test_sudoers_is_installed_only_after_visudo_accepts_it(self) -> None:
		host = SimulatedAdHost("rhel9")
		run, code = self.full_run(host, "sudo_group=linux-admins")
		self.assertEqual(code, ExitCode.OK, run.text)
		displays = run.displays()
		write = next(index for index, display in enumerate(displays) if display.startswith("sh -c 'umask 077; t=") and TEMPORARY in display)
		check = displays.index(f"visudo -cf {TEMPORARY}")
		install = displays.index(f"install -m 0440 -o root -g root {TEMPORARY} {JOIN.SUDOERS}")
		self.assertLess(write, check)
		self.assertLess(check, install)
		self.assertEqual(displays[install + 1], f"rm -f {TEMPORARY}")
		self.assertEqual(host.files[JOIN.SUDOERS].content, "# managed by transitus\n%linux-admins@corp.example.com ALL=(ALL) ALL")
		self.assertEqual(host.files[JOIN.SUDOERS].mode, "0440")
		self.assertNotIn(TEMPORARY, host.files)

	def test_short_names_give_a_short_sudoers_group(self) -> None:
		host = SimulatedAdHost("rhel9")
		self.full_run(host, "sudo_group=linux-admins", "fqdn_usernames=false")
		self.assertEqual(host.files[JOIN.SUDOERS].content.split("\n")[1], "%linux-admins ALL=(ALL) ALL")

	def test_a_refused_sudoers_line_is_never_installed(self) -> None:
		host = SimulatedAdHost("rhel9", visudo_ok=False)
		run, code = self.full_run(host, "sudo_group=linux-admins")
		self.assertEqual(code, ExitCode.FAILED, run.text)
		self.assertFalse(any(display.startswith("install -m") for display in run.displays()))
		self.assertNotIn(JOIN.SUDOERS, host.files)
		self.assertNotIn(TEMPORARY, host.files)


class ManifestTests(unittest.TestCase):
	ESSENTIALS = ("domain", "join_user", "computer_ou", "login_policy", "permit")

	def test_the_essentials_come_first_and_the_rest_is_marked_advanced(self) -> None:
		manifest = ScriptManifest("ad-join")
		self.assertEqual(tuple(manifest.names[:5]), self.ESSENTIALS)
		self.assertEqual(manifest.names[-1], "dry_run_only")
		for name in manifest.names[5:-1]:
			self.assertTrue(manifest.parameter(name)["description"].startswith("Advanced: "), name)
		for name in self.ESSENTIALS:
			self.assertFalse(manifest.parameter(name)["description"].startswith("Advanced:"), name)

	def test_the_parameter_spec_follows_the_manifest_order_and_relates_permit_to_the_policy(self) -> None:
		specs = JOIN.AdJoinTask().parameter_spec()
		self.assertEqual([spec.name for spec in specs], ScriptManifest("ad-join").names)
		permit = next(spec for spec in specs if spec.name == "permit")
		self.assertEqual((permit.required_when, permit.ignored_unless), (("login_policy", "groups_users"),) * 2)

	def test_the_dry_run_wording_is_the_shared_one(self) -> None:
		for slug in ("ad-join", "ad-leave"):
			with self.subTest(slug=slug):
				dry = ScriptManifest(slug).parameter("dry_run_only")
				self.assertEqual((dry["label"], dry["description"]), (DRY_RUN_LABEL, DRY_RUN_DESCRIPTION))


class PermitListTests(unittest.TestCase):
	def test_entries_split_into_groups_and_users_without_duplicates(self) -> None:
		self.assertEqual(JOIN.PermitList.parse("group:linux-admins, user:carol,group:Linux-Admins,group:dba"), (("linux-admins", "dba"), ("carol",)))
		self.assertEqual(JOIN.PermitList.parse(None), ((), ()))
		self.assertEqual(JOIN.PermitList.parse("  "), ((), ()))

	def test_a_bad_entry_is_refused_with_the_parameter_named(self) -> None:
		for text, cause in (
			("carol", "is not `group:<name>` or `user:<name>`"),
			("group:", "has no name after"),
			("group:a,,user:b", "an empty entry"),
			("user:a@corp", "without spaces and without @domain"),
		):
			with self.subTest(text=text), self.assertRaises(JOIN.ValidationError) as caught:
				JOIN.PermitList.parse(text)
			self.assertIn(cause, str(caught.exception))
			self.assertIn("parameter `permit`", str(caught.exception))


class ParserTests(unittest.TestCase):
	def test_the_realm_list_fixture_reads_as_joined(self) -> None:
		host = SimulatedAdHost("sles15")
		realms = JOIN.RealmList.parse(host.fixtures["realm-list-joined"].output)
		self.assertTrue(realms.joined_to("CORP.example.com"))
		self.assertEqual(realms.find(DOMAIN).login_policy, "allow-realm-logins")
		self.assertIsNone(realms.other_joined(DOMAIN))

	def test_the_discover_fixture_reads_as_active_directory_not_joined(self) -> None:
		for distro in ("rhel9", "ubuntu2404", "sles15"):
			with self.subTest(distro=distro):
				found = JOIN.RealmList.parse(SimulatedAdHost(distro).fixtures["realm-discover"].output)
				self.assertEqual([entry.server_software for entry in found.entries], ["active-directory"])
				self.assertFalse(found.joined_to(DOMAIN))

	def test_authselect_output_reads_profile_and_features(self) -> None:
		state = JOIN.AuthselectState.parse(SimulatedAdHost("rhel9").fixtures["authselect-current"].output)
		self.assertEqual((state.profile, state.features, state.mkhomedir), ("sssd", ("with-silent-lastlog",), False))
		self.assertFalse(JOIN.AuthselectState.parse("No existing configuration detected.\n").managed)


class ResultTests(JoinCase):
	def test_a_join_reports_the_domain_the_verification_and_the_backup(self) -> None:
		run, code = self.full_run(SimulatedAdHost("rhel9"), "computer_name=WEB01", "probe_user=alice")
		self.assertEqual(code, ExitCode.OK, run.text)
		rows = run.rows()
		self.assertEqual([label for label in rows if label not in ("Host", "Changes applied")], ["Domain", "Computer account", "Verified", "Backup"])
		self.assertEqual(
			(rows["Domain"], rows["Computer account"], rows["Verified"], rows["Backup"]),
			(DOMAIN, "WEB01", "yes", f"/root/transitus-backup-{STAMP}"),
		)
		self.assertEqual([section.title for section in run.result.sections if section.title == "Verification"], [], "every check passed")
		self.assertIn(f"Verify: getent passwd alice@{DOMAIN}: ok", run.text)
		self.assertNotIn("Verify:", "\n".join(run.result.texts()))
		self.assertEqual(ResultReview.repeats(run.result), [])
		self.assertSafe(run)

	def test_the_default_account_and_policy_have_no_rows_and_a_restricted_login_has_one(self) -> None:
		plain, code = self.full_run(SimulatedAdHost("rhel9"))
		self.assertEqual(code, ExitCode.OK, plain.text)
		self.assertNotIn("Computer account", plain.rows())
		self.assertNotIn("Login policy", plain.rows())
		run, code = self.full_run(SimulatedAdHost("rhel9"), "login_policy=groups_users", "permit=group:linux-admins")
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.rows()["Login policy"], "only the listed groups and users")

	def test_a_failed_check_is_reported_as_not_verified(self) -> None:
		def no_keytab(invocation: Invocation) -> Answer | None:
			return Answer(CommandResult(1, "klist: no keytab\n"), mutates=False) if invocation.words[:2] == ("klist", "-k") else None

		host = SimulatedAdHost("rhel9")
		run = AdRun(host, overrides=[no_keytab])
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("secret", JOIN_SECRET, matching=JOIN_DIALOG).answer("confirm", True, True)
		self.assertEqual(run.run(JOIN.AdJoinTask(), BASE), ExitCode.OK, run.text)
		self.assertEqual(run.rows()["Verified"], "no")
		verification = run.section("Verification")
		self.assertTrue(verification.monospace)
		self.assertEqual(
			verification.text,
			"\n".join(
				[
					f"realm list shows {DOMAIN} as kerberos-member: ok",
					"klist -k lists the host keytab: FAILED",
					"sssd is active: ok",
				]
			),
		)

	def test_a_declined_plan_reports_information_and_no_verification(self) -> None:
		run = AdRun(SimulatedAdHost("rhel9"))
		run.ui.answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("confirm", False)
		run.run(JOIN.AdJoinTask(), BASE)
		self.assertEqual(run.result.status, ResultStatus.INFO)
		self.assertNotIn("Verified", run.rows())
		self.assertEqual([section.title for section in run.result.sections if section.title == "Verification"], [])

	def test_the_preflight_and_the_verifier_report_progress_in_order(self) -> None:
		run, _ = self.full_run(SimulatedAdHost("rhel9"))
		wanted = [
			"Checking the host name",
			f"Discovering the domain controllers of {DOMAIN}",
			"Checking the time and the domain controller ports",
			"Reading the join state, packages and PAM",
			"Verifying the join",
		]
		self.assertEqual([message for _, message in run.progress if message in wanted], wanted)


class FakeSdkTests(unittest.TestCase):
	def test_one_join_through_the_real_binding_and_the_fake_sdk(self) -> None:
		host = SimulatedAdHost("rhel9")
		table = CommandTable().with_sudo_password().add_handler(host)
		ui = FakeUi().answer("secret", SUDO_SECRET, matching=SUDO_DIALOG).answer("secret", JOIN_SECRET, matching=JOIN_DIALOG).answer("confirm", True, True)
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("rhel9"))
		lines: list[str] = []
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=[BASE], out=lines.append).run(JOIN.AdJoinTask())
		self.assertEqual(code, ExitCode.OK, "\n".join(lines))
		client.log.assert_pure_before_confirm()
		inputs = self.__secret_inputs(client.calls)
		self.assertEqual([prompt for _, prompt, _ in inputs], [SUDO_PROMPT_REGEX, JOIN.REALM_PASSWORD_PROMPT_REGEX])
		self.assertTrue(inputs[1][2].startswith("command sudo -n env ") and " realm join --verbose -U Administrator corp.example.com" in inputs[1][2])
		self.assertNotEqual(str.__str__(inputs[0][0]), str.__str__(inputs[1][0]))
		self.assertTrue(str.__str__(inputs[1][0]).startswith("sec_"))
		client.vault.assert_absent("\n".join(lines) + repr(client.calls), "the run log or the SDK calls")
		self.assertTrue(host.joined)
		self.assertTrue(client.closed)

	@staticmethod
	def __secret_inputs(calls: list[tuple[str, dict[str, Any]]]) -> list[tuple[Any, str, str]]:
		return [
			(params["secret_input"]["handle"], params["secret_input"]["prompt"], params["command"])
			for method, params in calls
			if method == "tabs.run_command" and params.get("secret_input")
		]


# endregion
