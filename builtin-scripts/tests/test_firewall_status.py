"""Tests of `linux/35-firewall-status.py`: a read-only firewall and listening-port status over the authored fixtures of each distribution
(`tests/fixtures/<distro>/firewall-status`). Tool detection order, rule summaries, the port table, root handling and the fake SDK run."""

# region Imports

# Python native packages
import unittest
from collections.abc import Mapping, Sequence
from types import ModuleType
from typing import Any, cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import Command, CommandResult, ExitCode, HostProbe, ResultStatus, SysadminRunner, TaskContext
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.sections import RootText, SectionReport
from transitus_sysadmin.testing import SSH_TAB, CommandTable, FakeTransitusClient, FakeUi, FixtureSet, Harness, ProbeOutput, ResultReview, ScriptLoader

# endregion

# region Globals

SLUG = "firewall-status"
DISTROS = ("rhel9", "debian12", "ubuntu2404", "sles15")
SYSTEMCTL = "systemctl is-active firewalld"
SS_PLAIN = "ss -tulnH"
SS_PROCESS = "ss -tulpnH"
USE_SUDO = "Use sudo"
SS_SESSION_LABEL = "this session"

RULESET = """table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        tcp dport 22 accept
    }
    chain output {
        type filter hook output priority filter; policy accept;
    }
}
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth0" masquerade
    }
}"""


def command_v(tool: str) -> str:
	return f"sh -c 'command -v \"$1\"' transitus-sh {tool}"


# endregion


# region Classes


class FirewallCase(unittest.TestCase):
	"""A harness over the fixtures of one distribution; `overrides` answer first (exact commands), `rules` (pattern, result) after them."""

	script: ModuleType

	@classmethod
	def setUpClass(cls) -> None:
		cls.script = ScriptLoader.load(SLUG)

	def task(self, **keywords: Any) -> Any:
		return self.script.FirewallStatusTask(**keywords)

	def prepare(
		self,
		distro: str = "rhel9",
		*,
		uid: int = 1000,
		sudo: str = "cached",
		overrides: Mapping[str, CommandResult] | None = None,
		rules: Sequence[tuple[str, CommandResult]] = (),
	) -> Harness:
		harness = Harness(distro=distro, uid=uid)
		for display, result in (overrides or {}).items():
			harness.table.add_exact(display, result, mutates=False)
		for pattern, result in rules:
			harness.table.add(pattern, result, mutates=False)
		FixtureSet.load(distro, SLUG).install(harness.table)
		if sudo == "cached":
			harness.table.with_sudo_cached()
		elif sudo == "password":
			harness.table.with_sudo_password()
		return harness

	def status(self, harness: Harness, *arguments: str, task: Any = None) -> tuple[ExitCode, Any]:
		task = task or self.task()
		return harness.run(task, arguments), task

	def displays(self, harness: Harness) -> list[str]:
		return [call.display for call in harness.remote.calls]

	def reads(self, harness: Harness) -> list[str]:
		"""Every command after the host probe (the probe is an `sh -c` batch too)."""
		return [display for display in self.displays(harness) if display != HostProbe.command().display()]

	def text(self, harness: Harness) -> str:
		return "\n".join(harness.output)


class ReadOnlyTests(FirewallCase):
	def test_every_distro_reports_without_a_mutating_command(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				harness = self.prepare(distro)
				harness.ui.answer("confirm", True, matching=USE_SUDO)
				code, _ = self.status(harness)
				self.assertEqual(code, ExitCode.OK, harness.output)
				self.assertGreater(len(harness.remote.calls), 4)
				self.assertEqual([call.display for call in harness.remote.calls if call.mutates is not False], [])
				self.assertEqual([event.text for event in harness.log.runs() if event.mutates is not False], [])
				self.assertIn("== Listening ports ==", self.text(harness))
				harness.ui.assert_all_used()
				harness.assert_no_secret_leaks()

	def test_the_script_declares_no_mutating_command(self) -> None:
		source = ScriptLoader.path_of(SLUG).read_text(encoding="utf-8")
		self.assertNotIn("mutates=True", source)
		self.assertNotIn("write_file", source)
		self.assertGreater(source.count("mutates=False"), 10)
		self.assertIn("mutating = False", source)
		self.assertNotIn("tabs:write", source.split('"""', 1)[0])
		self.assertFalse(source.startswith("#!"))

	def test_a_section_that_issues_a_mutating_command_is_stopped_before_it_runs(self) -> None:
		script = self.script

		class Touching(script.Section):  # type: ignore[name-defined,misc]
			key = "touching"
			title = "Touching"

			def collect(self, ctx: TaskContext, survey: Any) -> Any:
				ctx.run(Command.argv("touch", "/tmp/firewall-status-marker", mutates=True))
				return self.start()

		harness = self.prepare()
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, _ = self.status(harness, task=self.task(sections=[Touching()]))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertNotIn("touch /tmp/firewall-status-marker", self.displays(harness))
		self.assertIn("changes the host, but the plan is not confirmed", self.text(harness))

	def test_the_run_ends_with_a_summary_and_exit_zero(self) -> None:
		harness = self.prepare()
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, _ = self.status(harness)
		self.assertEqual(code, ExitCode.OK)
		self.assertIn("== Summary: Firewall status ==", harness.output[-1])
		self.assertIn("Outcome: nothing to do", harness.output[-1])

	def test_the_headline_is_the_first_line_before_the_sections(self) -> None:
		harness = self.prepare()
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		self.status(harness)
		index = harness.output.index(SectionReport.ALL_CLEAR)
		self.assertTrue(harness.output[index + 1].startswith("== "), harness.output[index + 1])
		self.assertFalse(any(line.startswith("== Listening ports") for line in harness.output[:index]))

	def test_the_headline_counts_the_missing_firewall_finding(self) -> None:
		overrides = {
			SYSTEMCTL: CommandResult(3, "inactive"),
			command_v("ufw"): CommandResult(1, ""),
			command_v("nft"): CommandResult(1, ""),
			command_v("iptables"): CommandResult(1, ""),
		}
		harness = self.prepare("rhel9", overrides=overrides)
		self.status(harness)
		self.assertIn("1 warning", harness.output)

	def test_the_root_question_is_the_shared_wording(self) -> None:
		harness = self.prepare("ubuntu2404")
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		self.status(harness, "with_process=true")
		self.assertEqual(harness.ui.texts("confirm")[0], RootText.question("firewall status", ["ufw", "the process names"]))

	def test_the_with_process_description_carries_the_declined_wording(self) -> None:
		source = ScriptLoader.path_of(SLUG).read_text(encoding="utf-8")
		description = next(line for line in source.splitlines() if line.startswith("# description = ") and "Needs sudo" in line)
		self.assertIn(RootText.DECLINED, description)


class DetectionTests(FirewallCase):
	def active_of(self, distro: str, overrides: Mapping[str, CommandResult] | None = None, rules: Sequence[tuple[str, CommandResult]] = ()) -> tuple[Harness, Any]:
		harness = self.prepare(distro, overrides=overrides, rules=rules)
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, task = self.status(harness)
		self.assertEqual(code, ExitCode.OK, harness.output)
		return harness, task

	def test_each_distro_names_its_active_firewall(self) -> None:
		expected = {"rhel9": ["firewalld", "nftables", "iptables"], "debian12": ["iptables"], "ubuntu2404": ["ufw"], "sles15": ["nftables"]}
		for distro, names in expected.items():
			with self.subTest(distro=distro):
				_, task = self.active_of(distro)
				self.assertEqual(task.active, names)

	def test_firewalld_with_nftables_and_iptables_reports_all_with_firewalld_primary(self) -> None:
		harness, _ = self.active_of("rhel9")
		self.assertIn("Active firewall: firewalld (primary), nftables, iptables", harness.output[-1])
		self.assertIn("firewalld: state running", harness.output[-1])
		self.assertIn("nftables: 2 tables, 5 rules", harness.output[-1])
		self.assertIn("iptables: 4 rules", harness.output[-1])
		self.assertIn("firewall-cmd --list-all", self.displays(harness))

	def test_no_active_firewall_is_a_warning(self) -> None:
		overrides = {
			SYSTEMCTL: CommandResult(3, "inactive"),
			command_v("ufw"): CommandResult(1, ""),
			command_v("nft"): CommandResult(1, ""),
			command_v("iptables"): CommandResult(1, ""),
		}
		harness, task = self.active_of("rhel9", overrides=overrides)
		self.assertEqual(task.active, [])
		self.assertIn("Active firewall: none found", harness.output[-1])
		self.assertIn("WARN [firewall] no active firewall was found on this host", harness.output[-1])
		self.assertFalse([display for display in self.reads(harness) if display.startswith(("firewall-cmd", "nft ", "iptables", "ufw"))])

	def test_an_installed_but_inactive_ufw_is_not_active_and_its_rules_are_not_read(self) -> None:
		harness, task = self.active_of("ubuntu2404", overrides={"ufw status": CommandResult(0, "Status: inactive")})
		self.assertEqual(task.active, [])
		self.assertIn("ufw: installed, inactive", harness.output[-1])
		self.assertNotIn("ufw status verbose", self.displays(harness))

	def test_ufw_rules_are_counted_after_the_separator(self) -> None:
		harness, task = self.active_of("ubuntu2404")
		self.assertEqual(task.active, ["ufw"])
		self.assertIn("ufw: active, 3 rules", harness.output[-1])
		self.assertEqual(self.script.UfwSection.rule_count("Status: active\n\nTo Action From\n--  ------ ----\n22/tcp ALLOW Anywhere\n\n"), 1)
		self.assertEqual(self.script.UfwSection.rule_count("Status: active\n"), 0)

	def test_nftables_tables_chains_and_rules_are_summarised(self) -> None:
		ruleset = self.script.Ruleset.parse(RULESET)
		self.assertEqual(ruleset.tables, 2)
		self.assertEqual(
			[(chain.table, chain.name, chain.policy, chain.rules) for chain in ruleset.chains],
			[("inet filter", "input", "drop", 2), ("inet filter", "output", "accept", 0), ("ip nat", "postrouting", "accept", 1)],
		)
		self.assertEqual(ruleset.rules, 3)
		harness, _ = self.active_of("sles15")
		self.assertIn("nftables: 1 table, 2 rules", harness.output[-1])

	def test_an_nftables_with_no_tables_is_installed_but_not_active(self) -> None:
		harness, task = self.active_of("sles15", rules=[(r"^nft list ruleset", CommandResult(0, ""))])
		self.assertEqual(task.active, [])
		self.assertIn("nftables: installed, no tables loaded", harness.output[-1])

	def test_iptables_with_only_accept_policies_is_not_active(self) -> None:
		accept_only = CommandResult(0, "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT")
		harness, task = self.active_of("debian12", rules=[(r"^iptables -S$", accept_only), (r"^ip6tables -S$", accept_only)])
		self.assertEqual(task.active, [])
		self.assertIn("iptables: no rules, all policies ACCEPT", harness.output[-1])

	def test_a_missing_ip6tables_is_a_note(self) -> None:
		harness, _ = self.active_of("rhel9", overrides={"ip6tables -S": CommandResult(127, "ip6tables: command not found")})
		self.assertIn("ip6tables is not installed, so IPv6 is not shown", self.text(harness))

	def test_iptables_rules_and_policies_are_parsed_per_chain(self) -> None:
		rules = self.script.IptablesRules.parse("-P INPUT ACCEPT\n-P FORWARD DROP\n-N DOCKER\n-A INPUT -i lo -j ACCEPT\n-A INPUT -p tcp -j ACCEPT\n-A FORWARD -j DOCKER\n")
		self.assertEqual(rules.policies, {"INPUT": "ACCEPT", "FORWARD": "DROP"})
		self.assertEqual(rules.counts, {"INPUT": 2, "FORWARD": 1})
		self.assertEqual(rules.chain_names(), ["FORWARD", "INPUT"])
		self.assertTrue(rules.changed)

	def test_the_firewalls_are_reported_in_the_documented_order(self) -> None:
		harness, _ = self.active_of("rhel9")
		text = self.text(harness)
		positions = [text.index(f"== {title} ==") for title in ("firewalld", "nftables", "iptables", "Listening ports")]
		self.assertEqual(positions, sorted(positions))


class PortTests(FirewallCase):
	def test_listening_ports_are_grouped_and_flagged(self) -> None:
		harness = self.prepare("rhel9")
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		self.status(harness)
		text = self.text(harness)
		self.assertRegex(text, r"tcp\s+22\s+0\.0\.0\.0, \[::\]\s+exposed\s+this session")
		self.assertRegex(text, r"tcp\s+631\s+127\.0\.0\.1\s+one address")
		self.assertRegex(text, r"udp\s+68\s+0\.0\.0\.0\s+exposed")
		self.assertIn("Listening ports: 5 listening ports, 3 exposed", harness.output[-1])

	def test_the_session_port_is_labelled_once(self) -> None:
		harness = self.prepare("rhel9")
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		self.status(harness)
		self.assertEqual(self.text(harness).count(SS_SESSION_LABEL), 1)

	def test_the_session_port_is_the_fourth_field_of_ssh_connection(self) -> None:
		ports = self.script.PortsSection
		self.assertEqual(ports.session_port(CommandResult(0, "203.0.113.7 51234 192.0.2.10 2222\n")), 2222)
		for result in (
			CommandResult(0, "a b c d"),
			CommandResult(0, "1 2 3"),
			CommandResult(0, "1 2 3 70000"),
			CommandResult(0, "1 2 3 0"),
			CommandResult(0, ""),
			CommandResult(1, "1 2 3 22"),
		):
			with self.subTest(output=result.output):
				self.assertIsNone(ports.session_port(result))

	def test_the_socket_lines_are_parsed_with_and_without_processes(self) -> None:
		ports = self.script.PortsSection
		listeners = ports.parse("tcp LISTEN 0 128 [::]:22 [::]:*\nudp UNCONN 0 0 *:68 *:*\nraw RAW 0 0 0.0.0.0:1 0.0.0.0:*\n")
		self.assertEqual([(item.proto, item.port, item.address, item.exposed) for item in listeners], [("tcp", 22, "[::]", True), ("udp", 68, "*", True)])
		with_process = ports.parse('tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:* users:(("cupsd",pid=812,fd=7))')
		self.assertEqual(with_process[0].processes, ("cupsd",))
		self.assertFalse(with_process[0].exposed)

	def test_process_names_come_from_root_and_are_shown(self) -> None:
		harness = self.prepare("ubuntu2404")
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, _ = self.status(harness, "with_process=true")
		self.assertEqual(code, ExitCode.OK, harness.output)
		lines = [call.line for call in harness.remote.calls if call.display == SS_PROCESS]
		self.assertEqual(len(lines), 1)
		self.assertTrue(lines[0].startswith("command sudo -n env "), lines)
		self.assertIn("sshd", self.text(harness))
		self.assertNotIn(SS_PLAIN, self.displays(harness))

	def test_without_root_the_process_names_are_a_note(self) -> None:
		harness = self.prepare("ubuntu2404")
		harness.ui.answer("confirm", False, matching=USE_SUDO)
		code, _ = self.status(harness, "with_process=true")
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertIn(SS_PLAIN, self.displays(harness))
		self.assertNotIn(SS_PROCESS, self.displays(harness))
		self.assertIn("the process names need root, which this run did not use", self.text(harness))

	def test_show_ports_false_runs_no_socket_command(self) -> None:
		harness = self.prepare("debian12")
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, task = self.status(harness, "show_ports=false")
		self.assertEqual(code, ExitCode.OK)
		self.assertNotIn("== Listening ports ==", self.text(harness))
		self.assertFalse([display for display in self.displays(harness) if display.startswith("ss ")])
		self.assertEqual(task.active, ["iptables"])

	def test_a_missing_ss_is_a_note(self) -> None:
		harness = self.prepare("sles15", overrides={SS_PLAIN: CommandResult(127, "env: 'ss': No such file or directory")})
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, _ = self.status(harness)
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertIn("the listening sockets is not available on this host (ss is not installed)", self.text(harness))

	def test_a_suse_legacy_firewall_is_not_supported_and_said_so(self) -> None:
		harness = self.prepare("sles15", overrides={command_v("SuSEfirewall2"): CommandResult(0, "/sbin/SuSEfirewall2")})
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		self.status(harness)
		self.assertIn("SuSEfirewall2 is installed: not supported, legacy (SUSE 12)", self.text(harness))


class RootTests(FirewallCase):
	def test_declining_root_runs_the_commands_as_the_login_user(self) -> None:
		overrides = {"ufw status": CommandResult(1, "ERROR: You need to be root to run this script")}
		harness = self.prepare("ubuntu2404", overrides=overrides)
		harness.ui.answer("confirm", False, matching=USE_SUDO)
		code, task = self.status(harness)
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual([call.line for call in harness.remote.calls if call.line.startswith("command sudo")], [])
		self.assertIn("ufw: state unknown", harness.output[-1])
		self.assertIn(RootText.DECLINED, harness.output[-1])
		self.assertEqual(task.active, [])

	def test_a_firewall_that_could_not_be_read_without_root_is_unknown_not_absent(self) -> None:
		overrides = {
			SYSTEMCTL: CommandResult(3, "inactive"),
			command_v("ufw"): CommandResult(1, ""),
			"nft list ruleset": CommandResult(1, "Operation not permitted"),
			"iptables -S": CommandResult(1, "Permission denied (you must be root)"),
		}
		harness = self.prepare("rhel9", overrides=overrides)
		harness.ui.answer("confirm", False, matching=USE_SUDO)
		code, task = self.status(harness)
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual(task.active, [])
		summary = harness.output[-1]
		self.assertIn("Active firewall: unknown without root (nftables, iptables not read)", summary)
		self.assertIn("WARN [firewall] the active firewall is unknown: nftables, iptables could not be read without root", summary)
		self.assertNotIn("no active firewall was found", summary)
		assert harness.result is not None
		self.assertIn(("Active firewall", "unknown without root (nftables, iptables not read)"), [(row.label, row.value) for row in harness.result.rows])

	def test_with_root_and_nothing_active_the_firewall_is_absent_not_unknown(self) -> None:
		overrides = {
			SYSTEMCTL: CommandResult(3, "inactive"),
			command_v("ufw"): CommandResult(1, ""),
			"nft list ruleset": CommandResult(0, ""),
			"iptables -S": CommandResult(0, "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"),
			"ip6tables -S": CommandResult(0, "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"),
		}
		harness = self.prepare("rhel9", uid=0, sudo="none", overrides=overrides)
		code, task = self.status(harness)
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual(task.active, [])
		self.assertIn("WARN [firewall] no active firewall was found on this host", harness.output[-1])
		self.assertNotIn("unknown without root", harness.output[-1])

	def test_a_root_login_needs_no_dialog_and_no_sudo(self) -> None:
		harness = self.prepare("ubuntu2404", uid=0, sudo="none")
		code, task = self.status(harness, "with_process=true")
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual(harness.ui.texts(), [])
		self.assertEqual(task.active, ["ufw"])
		process = next(call for call in harness.remote.calls if call.display == SS_PROCESS)
		self.assertFalse(process.line.startswith("command sudo"), process.line)

	def test_a_sudo_password_is_asked_once_typed_by_the_host_and_never_logged(self) -> None:
		harness = self.prepare("ubuntu2404", sudo="password")
		harness.ui.answer("confirm", True, matching=USE_SUDO).answer("secret", True)
		code, _ = self.status(harness, "with_process=true")
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual(harness.remote.secret_feeds, 1)
		self.assertEqual(len(harness.ui.texts("secret")), 1)
		harness.assert_no_secret_leaks()
		self.assertEqual([call.display for call in harness.remote.calls if call.mutates is not False], [])


class DegradeTests(FirewallCase):
	def test_a_missing_systemctl_is_not_a_firewalld(self) -> None:
		harness = self.prepare("debian12", overrides={SYSTEMCTL: CommandResult(127, "env: 'systemctl': No such file or directory")})
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, task = self.status(harness)
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual(task.active, ["iptables"])

	def test_a_timed_out_command_stops_the_run_with_a_limit_message(self) -> None:
		harness = self.prepare("rhel9", overrides={"firewall-cmd --state": CommandResult(None, "", timed_out=True)})
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, _ = self.status(harness)
		self.assertEqual(code, ExitCode.FAILED)
		self.assertEqual(harness.remote.interrupts, 1)
		self.assertIn("did not finish", harness.output[-1])

	def test_a_bad_boolean_is_refused_before_any_command(self) -> None:
		harness = self.prepare("rhel9")
		code, _ = self.status(harness, "show_ports=yes")
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertEqual([display for display in self.displays(harness) if display != HostProbe.command().display()], [])


class ResultTests(FirewallCase):
	def run_status(self, distro: str, *arguments: str, overrides: Mapping[str, CommandResult] | None = None) -> Harness:
		harness = self.prepare(distro, overrides=overrides)
		harness.ui.answer("confirm", True, matching=USE_SUDO)
		code, _ = self.status(harness, *arguments)
		self.assertEqual(code, ExitCode.OK, harness.output)
		return harness

	@staticmethod
	def rows(harness: Harness) -> dict[str, str]:
		assert harness.result is not None
		return {row.label: row.value for row in harness.result.rows}

	def test_an_active_firewall_is_a_success_with_one_section_per_report_in_order(self) -> None:
		harness = self.run_status("rhel9")
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.SUCCESS)
		rows = self.rows(harness)
		self.assertEqual([label for label in rows if label != "Host"], ["Active firewall"])
		self.assertEqual(rows["Active firewall"], "firewalld, nftables, iptables")
		self.assertTrue((harness.result.summary or "").endswith("\n" + SectionReport.ALL_CLEAR), harness.result.summary)
		sections = {section.title: section for section in harness.result.sections}
		titles = [section.title for section in harness.result.sections if section.title in ("Findings", "firewalld", "nftables", "iptables", "Listening ports")]
		self.assertEqual(titles, ["Findings", "firewalld", "nftables", "iptables", "Listening ports"])
		self.assertEqual(sections["Findings"].text, "none")
		self.assertTrue((sections["nftables"].text or "").startswith("2 tables, 5 rules"))
		self.assertTrue(sections["nftables"].monospace)
		self.assertRegex(sections["Listening ports"].text or "", r"tcp\s+22\s+0\.0\.0\.0, \[::\]\s+exposed\s+this session")
		self.assertEqual(ResultReview.repeats(harness.result), [])

	def test_no_active_firewall_is_a_warning_verdict_with_a_findings_section(self) -> None:
		overrides = {
			SYSTEMCTL: CommandResult(3, "inactive"),
			command_v("ufw"): CommandResult(1, ""),
			command_v("nft"): CommandResult(1, ""),
			command_v("iptables"): CommandResult(1, ""),
		}
		harness = self.run_status("rhel9", overrides=overrides)
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.WARNING)
		rows = self.rows(harness)
		self.assertEqual(rows["Active firewall"], "none found")
		self.assertTrue((harness.result.summary or "").endswith("\n1 warning"), harness.result.summary)
		findings = harness.result.sections[0]
		self.assertEqual(findings.title, "Findings")
		self.assertEqual(findings.text, "WARN [firewall] no active firewall was found on this host")

	def test_every_checked_part_reports_progress_ending_at_one(self) -> None:
		harness = self.run_status("rhel9")
		steps = [(fraction, message) for fraction, message in harness.progress if message is not None and message.startswith("Checking ") and message.endswith(")")]
		self.assertEqual(
			steps,
			[
				(1 / 5, "Checking firewalld (1 of 5)"),
				(2 / 5, "Checking ufw (2 of 5)"),
				(3 / 5, "Checking nftables (3 of 5)"),
				(4 / 5, "Checking iptables (4 of 5)"),
				(1.0, "Checking Listening ports (5 of 5)"),
			],
		)

	def test_without_the_ports_the_progress_counts_only_the_firewalls(self) -> None:
		harness = self.run_status("debian12", "show_ports=false")
		messages = [message for _, message in harness.progress if message is not None and message.startswith("Checking ") and message.endswith(")")]
		self.assertEqual(messages[-1], "Checking iptables (4 of 4)")


class SdkRunTests(FirewallCase):
	def test_a_full_run_through_the_fake_sdk_client(self) -> None:
		table = FixtureSet.load("ubuntu2404", SLUG).install(CommandTable()).with_sudo_cached()
		ui = FakeUi().answer("confirm", True)
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("ubuntu2404", 1000))
		lines: list[str] = []
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=[], out=lines.append).run(self.task())
		self.assertEqual(code, ExitCode.OK, lines)
		self.assertGreater(len(client.terminal.calls), 4)
		self.assertEqual([call.display for call in client.terminal.calls if call.mutates is not False], [])
		self.assertEqual(
			[
				method
				for method, _ in client.calls
				if method not in ("tabs.run_command", "tabs.list", "sessions.get", "run.info", "run.set_progress", "run.set_result", "ui.confirm")
			],
			[],
		)
		self.assertIn("Active firewall: ufw", "\n".join(lines))
		self.assertTrue(client.closed)
		client.vault.assert_absent("\n".join(lines) + repr(client.calls), "the run log or the SDK calls")
		ui.assert_all_used()


# endregion
