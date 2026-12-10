"""Tests of `linux/34-cert-expiry.py`: a read-only certificate audit with a fixed clock, over the authored fixtures of each distribution
(`tests/fixtures/<distro>/cert-expiry`). Classification, month parsing, validation and the run through the fake SDK client."""

# region Imports

# Python native packages
import ast
import shlex
import unittest
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from types import ModuleType
from typing import Any, cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import BatchRead, Command, CommandResult, ExitCode, HostProbe, ResultStatus, SysadminRunner, TaskContext
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.sections import SectionReport
from transitus_sysadmin.testing import SSH_TAB, CommandTable, FakeTransitusClient, FakeUi, FixtureSet, Harness, ProbeOutput, ResultReview, ScriptLoader

# endregion

# region Globals

SLUG = "cert-expiry"
NOW = datetime(2026, 5, 20, 12, 0, tzinfo=UTC)
# The distributions that have fixtures for this script.
DISTROS = ("rhel9", "debian12", "ubuntu2404", "sles15")
LIVE_FIND = "find /etc/letsencrypt/live -mindepth 2 -maxdepth 2 -name fullchain.pem"
PKI_FIND = "find /etc/pki/tls/certs -maxdepth 2 -type f '(' -name '*.pem' -o -name '*.crt' -o -name '*.cer' ')' '!' -name '*key*'"
EXAMPLE = "/etc/letsencrypt/live/example.com/fullchain.pem"
ENDPOINT_DISPLAY = (
	'sh -c \'timeout 10 openssl s_client -connect "$1" -servername "$2" </dev/null 2>/dev/null | openssl x509 -noout -enddate -subject\' transitus-sh example.com:443 example.com'
)
ENDPOINT_ARGUMENT = "endpoints=example.com:443"
SUMMARY_LINE = "Certificates checked: 8 (expired 1, critical 1, warning 1, ok 5); not certificates: 1"

# endregion


# region Classes


class CertCase(unittest.TestCase):
	"""A harness over the fixtures of one distribution; `overrides` answer first (exact commands), `rules` (pattern, result) after them."""

	script: ModuleType

	@classmethod
	def setUpClass(cls) -> None:
		cls.script = ScriptLoader.load(SLUG)

	def task(self, **keywords: Any) -> Any:
		return self.script.CertExpiryTask(now=lambda: NOW, **keywords)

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

	def audit(self, harness: Harness, *arguments: str, task: Any = None) -> tuple[ExitCode, Any]:
		task = task or self.task()
		return harness.run(task, arguments), task

	@staticmethod
	def displays_of(call: Any) -> list[str]:
		parts = BatchRead.split(tuple(shlex.split(call.display)))
		return [shlex.join(words) for _, words in parts] if parts is not None else [call.display]

	def displays(self, harness: Harness) -> list[str]:
		"""The commands that ran, each part of a batched read as its own line."""
		shown: list[str] = []
		for call in harness.remote.calls:
			parts = BatchRead.split(tuple(shlex.split(call.display)))
			shown += [shlex.join(words) for _, words in parts] if parts is not None else [call.display]
		return shown

	def reads(self, harness: Harness) -> list[str]:
		"""The displays of the discovery and certificate commands (the host probe is an `sh -c` batch too, and is left out)."""
		return [display for display in self.displays(harness) if display != HostProbe.command().display() and display.startswith(("find", "openssl", "sh -c"))]

	def summary(self, harness: Harness) -> str:
		"""The summary block of the run, wherever it appears in the output (the runner adds a timing line after it)."""
		blocks = [block for block in harness.output if block.startswith("== Summary:")]
		self.assertEqual(len(blocks), 1, harness.output)
		return blocks[0]

	def text(self, harness: Harness) -> str:
		return "\n".join(harness.output)

	def statuses(self, task: Any) -> list[tuple[str, str]]:
		return [(certificate.source, str(certificate.status)) for certificate in task.certificates]


class ReadOnlyTests(CertCase):
	def test_every_distro_audits_without_a_mutating_command(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				harness = self.prepare(distro)
				code, _ = self.audit(harness)
				self.assertEqual(code, ExitCode.OK, harness.output)
				self.assertGreater(len(harness.remote.calls), 4)
				self.assertEqual([call.display for call in harness.remote.calls if call.mutates is not False], [])
				self.assertEqual([event.text for event in harness.log.runs() if event.mutates is not False], [])
				self.assertIn("== Certificate files ==", self.text(harness))
				self.assertIn("== TLS endpoints ==", self.text(harness))
				harness.ui.assert_all_used()
				harness.assert_no_secret_leaks()

	def test_the_script_declares_no_mutating_command(self) -> None:
		source = ScriptLoader.path_of(SLUG).read_text(encoding="utf-8")
		self.assertNotIn("mutates=True", source)
		self.assertNotIn("write_file", source)
		commands = [
			node
			for node in ast.walk(ast.parse(source))
			if isinstance(node, ast.Call)
			and (
				(isinstance(node.func, ast.Name) and node.func.id == "Command")
				or (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "Command")
			)
		]
		self.assertGreaterEqual(len(commands), 4)
		for node in commands:
			with self.subTest(line=node.lineno):
				flags = [keyword.value for keyword in node.keywords if keyword.arg == "mutates"]
				self.assertEqual(len(flags), 1, f"line {node.lineno}: the command must say mutates=False")
				self.assertIsInstance(flags[0], ast.Constant)
				self.assertIs(cast(ast.Constant, flags[0]).value, False)
		self.assertIn("mutating = False", source)
		self.assertNotIn("tabs:write", source.split('"""', 1)[0])
		self.assertFalse(source.startswith("#!"))

	def test_a_section_that_issues_a_mutating_command_is_stopped_before_it_runs(self) -> None:
		script = self.script

		class Touching(script.FilesSection):  # type: ignore[name-defined,misc]
			def collect(self, ctx: TaskContext, settings: Any) -> Any:
				ctx.run(Command.argv("touch", "/tmp/cert-expiry-marker", mutates=True))
				return self.start()

		harness = self.prepare()
		code, _ = self.audit(harness, task=self.task(sections=[Touching()]))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertNotIn("touch /tmp/cert-expiry-marker", self.displays(harness))
		self.assertIn("changes the host, but the plan is not confirmed", self.text(harness))

	def test_the_run_ends_with_a_summary_and_exit_zero(self) -> None:
		harness = self.prepare()
		code, _ = self.audit(harness)
		self.assertEqual(code, ExitCode.OK)
		summary = self.summary(harness)
		self.assertIn("== Summary: Certificate expiry audit ==", summary)
		self.assertIn("Outcome: nothing to do", summary)
		self.assertIn("WARN [files] ", summary)

	def test_a_clean_audit_says_there_are_no_findings(self) -> None:
		rules = [
			(r"^find /etc/pki/tls/certs ", CommandResult(0, "/etc/pki/tls/certs/ok.pem\n")),
			(r"^openssl x509 -noout -enddate", CommandResult(0, "notAfter=Jan 10 00:00:00 2031 GMT\nsubject=CN = fine")),
			(r"^openssl x509 -noout -checkend", CommandResult(0, "Certificate will not expire")),
		]
		harness = self.prepare("rhel9", rules=rules)
		code, _ = self.audit(harness, "dirs=/etc/pki/tls/certs")
		self.assertEqual(code, ExitCode.OK)
		summary = self.summary(harness)
		self.assertIn("Certificates checked: 1 (expired 0, critical 0, warning 0, ok 1)", summary)
		self.assertIn("Findings: none", summary)

	def test_the_headline_is_the_first_line_before_the_sections(self) -> None:
		harness = self.prepare()
		_, task = self.audit(harness)
		headline = SectionReport.headline(task.findings)
		self.assertNotEqual(headline, SectionReport.ALL_CLEAR)
		index = harness.output.index(headline)
		self.assertTrue(harness.output[index + 1].startswith("== Certificate files =="), harness.output[index + 1])
		self.assertFalse(any(line.startswith("== Certificate files") for line in harness.output[:index]))
		self.assertIn(headline, self.summary(harness).splitlines())

	def test_a_clean_audit_leads_with_the_all_clear_headline(self) -> None:
		rules = [
			(r"^find /etc/pki/tls/certs ", CommandResult(0, "/etc/pki/tls/certs/ok.pem\n")),
			(r"^openssl x509 -noout -enddate", CommandResult(0, "notAfter=Jan 10 00:00:00 2031 GMT\nsubject=CN = fine")),
			(r"^openssl x509 -noout -checkend", CommandResult(0, "Certificate will not expire")),
		]
		harness = self.prepare("rhel9", rules=rules)
		self.audit(harness, "dirs=/etc/pki/tls/certs")
		index = harness.output.index(SectionReport.ALL_CLEAR)
		self.assertTrue(harness.output[index + 1].startswith("== Certificate files =="), harness.output[index + 1])

	def test_no_endpoint_is_probed_unless_one_is_given(self) -> None:
		harness = self.prepare("rhel9")
		code, _ = self.audit(harness)
		self.assertEqual(code, ExitCode.OK)
		self.assertIn("no endpoint was given", self.text(harness))
		self.assertEqual([display for display in self.displays(harness) if "s_client" in display], [])


class ClassificationTests(CertCase):
	def test_every_certificate_is_listed_sorted_by_expiry_with_its_class(self) -> None:
		_, task = self.audit(self.prepare("rhel9"), ENDPOINT_ARGUMENT)
		self.assertEqual(
			self.statuses(task),
			[
				("/etc/letsencrypt/live/old.example.org/fullchain.pem", "expired"),
				("/etc/letsencrypt/live/api.example.net/fullchain.pem", "critical"),
				(EXAMPLE, "warning"),
				("example.com:443", "ok"),
				("/etc/letsencrypt/live/sep.example.dev/fullchain.pem", "ok"),
				("/etc/pki/tls/certs/internal.cer", "ok"),
				("/etc/letsencrypt/live/www.example.io/fullchain.pem", "ok"),
				("/etc/pki/tls/certs/ca-bundle.crt", "ok"),
			],
		)
		days = {certificate.source: certificate.days for certificate in task.certificates}
		self.assertEqual(days["/etc/letsencrypt/live/old.example.org/fullchain.pem"], -72)
		self.assertEqual(days["/etc/letsencrypt/live/api.example.net/fullchain.pem"], 4)
		self.assertEqual(days[EXAMPLE], 12)

	def test_the_findings_list_the_failures_and_warnings(self) -> None:
		_, task = self.audit(self.prepare("rhel9"))
		self.assertEqual(
			[finding.line() for finding in task.findings],
			[
				"FAIL [files] /etc/letsencrypt/live/old.example.org/fullchain.pem expires 2026-03-10 (-72 days left)",
				"FAIL [files] /etc/letsencrypt/live/api.example.net/fullchain.pem expires 2026-05-24 (4 days left)",
				f"WARN [files] {EXAMPLE} expires 2026-06-01 (12 days left)",
			],
		)

	def test_the_summary_counts_each_class_and_the_files_that_are_not_certificates(self) -> None:
		harness = self.prepare("rhel9")
		self.audit(harness, ENDPOINT_ARGUMENT)
		summary = self.summary(harness)
		self.assertIn(SUMMARY_LINE, summary)
		self.assertIn("FAIL [files] /etc/letsencrypt/live/old.example.org/fullchain.pem", summary)
		self.assertIn("Not a certificate: /etc/pki/tls/certs/corrupt.pem", self.text(harness))

	def test_a_file_that_is_not_a_certificate_is_listed_apart_and_is_not_an_error(self) -> None:
		_, task = self.audit(self.prepare("rhel9"))
		self.assertEqual(task.not_certificates, ["/etc/pki/tls/certs/corrupt.pem"])
		self.assertEqual(task.unreadable, [])
		self.assertNotIn("/etc/pki/tls/certs/corrupt.pem", [certificate.source for certificate in task.certificates])

	def test_the_host_clock_check_makes_an_ok_certificate_a_warning(self) -> None:
		overrides = {"openssl x509 -noout -checkend 2592000 -in /etc/letsencrypt/live/sep.example.dev/fullchain.pem": CommandResult(1, "Certificate will expire")}
		harness = self.prepare("rhel9", overrides=overrides)
		_, task = self.audit(harness)
		self.assertIn(("/etc/letsencrypt/live/sep.example.dev/fullchain.pem", "warning"), self.statuses(task))

	def test_the_thresholds_come_from_the_parameters(self) -> None:
		# Every host-clock check answers "not expiring" here, so only the dates decide.
		harness = self.prepare("rhel9", rules=[(r"^openssl x509 -noout -checkend", CommandResult(0, "Certificate will not expire"))])
		_, task = self.audit(harness, "warn_days=10", "critical_days=3")
		classes = dict(self.statuses(task))
		self.assertEqual(classes[EXAMPLE], "ok")
		self.assertEqual(classes["/etc/letsencrypt/live/api.example.net/fullchain.pem"], "warning")
		self.assertEqual(classes["/etc/letsencrypt/live/old.example.org/fullchain.pem"], "expired")

	def test_the_day_boundaries_are_exact(self) -> None:
		settings = self.script.Settings(folders=(), endpoints=(), now=NOW, warn_days=30, critical_days=7)
		cases = {
			timedelta(days=31): "ok",
			timedelta(days=30): "warning",
			timedelta(days=8): "warning",
			timedelta(days=7): "critical",
			timedelta(days=7, seconds=1): "critical",
			timedelta(hours=6): "critical",
			timedelta(0): "critical",
			timedelta(seconds=-1): "expired",
			timedelta(days=-1): "expired",
		}
		for offset, expected in cases.items():
			with self.subTest(offset=str(offset)):
				self.assertEqual(str(settings.status_of(NOW + offset)), expected)
		self.assertEqual(self.script.Expiry.days_left(NOW + timedelta(days=7, seconds=1), NOW), 7)
		self.assertEqual(self.script.Expiry.days_left(NOW - timedelta(seconds=1), NOW), -1)

	def test_months_are_read_from_a_fixed_table_not_the_locale(self) -> None:
		cert = self.script.CertText
		self.assertEqual(cert.not_after("notAfter=Sep 15 00:00:00 2026 GMT\n"), datetime(2026, 9, 15, tzinfo=UTC))
		self.assertEqual(cert.not_after("notAfter=Dec 31 23:59:59 2026 GMT"), datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC))
		self.assertEqual(cert.not_after("notAfter=Jun  1 12:00:00 2026 GMT"), datetime(2026, 6, 1, 12, tzinfo=UTC))
		self.assertEqual(cert.not_after("notAfter=JUN  1 12:00:00 2026 GMT"), datetime(2026, 6, 1, 12, tzinfo=UTC))
		self.assertIsNone(cert.not_after("notAfter=Foo  1 12:00:00 2026 GMT"))
		self.assertIsNone(cert.not_after("notAfter=Feb 30 12:00:00 2026 GMT"))
		self.assertIsNone(cert.not_after("subject=CN = example.com"))
		self.assertEqual(cert.subject("subject=CN = example.com\n"), "CN = example.com")
		self.assertEqual(cert.subject("notAfter=Jun  1 12:00:00 2026 GMT"), "unknown")

	def test_the_locale_of_the_run_does_not_change_the_months(self) -> None:
		_, task = self.audit(self.prepare("rhel9"))
		dates = {certificate.source: certificate.not_after.strftime("%Y-%m-%d") for certificate in task.certificates}
		self.assertEqual(dates["/etc/letsencrypt/live/sep.example.dev/fullchain.pem"], "2026-09-15")
		self.assertEqual(dates["/etc/letsencrypt/live/www.example.io/fullchain.pem"], "2026-12-31")
		self.assertEqual(dates[EXAMPLE], "2026-06-01")


class DiscoveryTests(CertCase):
	def test_the_live_folder_is_searched_for_links_and_other_folders_for_regular_files(self) -> None:
		live = self.script.Discovery.command("/etc/letsencrypt/live")
		self.assertEqual(live.display(), "find /etc/letsencrypt/live -mindepth 2 -maxdepth 2 -name fullchain.pem")
		self.assertNotIn("-type", live.words)
		pki = self.script.Discovery.command("/etc/pki/tls/certs")
		self.assertEqual(pki.display(), PKI_FIND)
		self.assertIn("'*key*'", pki.display())
		self.assertIn("-type", pki.words)

	def test_the_discovery_commands_run_as_root_and_only_read(self) -> None:
		harness = self.prepare("rhel9")
		self.audit(harness)
		root_calls = [call for call in harness.remote.calls if any(display.startswith(("find ", "openssl ")) for display in self.displays_of(call))]
		self.assertTrue(root_calls)
		self.assertTrue(all(call.line.startswith("command sudo -n env ") for call in root_calls), [call.line for call in root_calls][:2])
		self.assertTrue(all(call.mutates is False for call in root_calls))

	def test_a_folder_that_is_missing_is_a_note_for_that_folder(self) -> None:
		harness = self.prepare("debian12")
		code, task = self.audit(harness)
		self.assertEqual(code, ExitCode.OK)
		self.assertIn("/etc/pki/tls/certs could not be listed (exit 1)", self.text(harness))
		self.assertEqual(len(task.certificates), 2)

	def test_at_most_200_files_are_checked_and_the_rest_are_counted(self) -> None:
		lines = "\n".join(f"/etc/pki/tls/certs/c{number:03d}.pem" for number in range(205))
		rules = [
			(r"^find /etc/pki/tls/certs ", CommandResult(0, lines)),
			(r"^openssl x509 -noout -enddate", CommandResult(0, "notAfter=Jan 10 00:00:00 2031 GMT\nsubject=CN = many")),
			(r"^openssl x509 -noout -checkend", CommandResult(0, "Certificate will not expire")),
		]
		harness = self.prepare("rhel9", rules=rules)
		code, task = self.audit(harness, "dirs=/etc/pki/tls/certs")
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual(len(task.certificates), 200)
		self.assertIn("5 more certificate files are not checked (the limit is 200)", self.text(harness))

	def test_a_private_key_folder_is_refused_before_any_discovery_command(self) -> None:
		for value in ("/etc/ssl/private", "/etc/ssl/private/keys", "/etc/letsencrypt/live,/etc/ssl/private"):
			with self.subTest(dirs=value):
				harness = self.prepare("rhel9")
				code, _ = self.audit(harness, f"dirs={value}")
				self.assertEqual(code, ExitCode.REFUSED)
				self.assertEqual(self.reads(harness), [])
				self.assertIn("private keys are never read", harness.output[-1])

	def test_a_name_with_a_control_character_is_skipped_not_run(self) -> None:
		rules = [(r"^find /etc/pki/tls/certs ", CommandResult(0, "/etc/pki/tls/certs/bad\x07name.pem\n"))]
		harness = self.prepare("rhel9", rules=rules)
		code, task = self.audit(harness, "dirs=/etc/pki/tls/certs")
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual(task.certificates, [])
		self.assertEqual(len(task.unreadable), 1)
		self.assertTrue(all("bad" not in display for display in self.displays(harness) if display.startswith("openssl")))


class ValidationTests(CertCase):
	def test_hostile_or_relative_folders_are_refused_before_any_discovery(self) -> None:
		for value in ("etc/letsencrypt", "/etc/../etc", "/a b", "/x;id", "$(id)", "/etc/pki/tls/certs,,/etc/x", "-rf", "/x\ny"):
			with self.subTest(dirs=value):
				harness = self.prepare("rhel9")
				code, _ = self.audit(harness, f"dirs={value}")
				self.assertEqual(code, ExitCode.REFUSED)
				self.assertEqual(self.reads(harness), [])

	def test_a_warn_threshold_below_the_critical_threshold_is_refused_before_any_command(self) -> None:
		harness = self.prepare("rhel9")
		code, _ = self.audit(harness, "warn_days=5", "critical_days=10")
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertEqual(self.reads(harness), [])
		self.assertIn("warn_days (5) must not be below critical_days (10)", harness.output[-1])

	def test_equal_thresholds_are_accepted(self) -> None:
		harness = self.prepare("rhel9", rules=[(r"^openssl x509 -noout -checkend", CommandResult(0, "Certificate will not expire"))])
		self.assertEqual(self.audit(harness, "warn_days=7", "critical_days=7")[0], ExitCode.OK)

	def test_the_list_parameters_show_an_example_in_the_manifest(self) -> None:
		source = ScriptLoader.path_of(SLUG).read_text(encoding="utf-8")
		self.assertIn("/etc/ssl/certs, /opt/app/tls", source)
		self.assertIn("example.com:443, db.local:5432", source)

	def test_hostile_or_out_of_range_endpoints_are_refused_before_any_endpoint_command(self) -> None:
		for value in ("example.com:0", "example.com:70000", "example.com", "example.com:443;id", "$(id):443", "exa mple.com:443", "-x:443", "a.b:443,"):
			with self.subTest(endpoints=value):
				harness = self.prepare("rhel9")
				code, _ = self.audit(harness, f"endpoints={value}")
				self.assertEqual(code, ExitCode.REFUSED)
				self.assertEqual(self.reads(harness), [])

	def test_the_endpoint_command_passes_host_and_port_only_as_positional_arguments(self) -> None:
		harness = self.prepare("rhel9")
		code, _ = self.audit(harness, ENDPOINT_ARGUMENT)
		self.assertEqual(code, ExitCode.OK)
		self.assertIn(ENDPOINT_DISPLAY, self.displays(harness))
		script_part = ENDPOINT_DISPLAY.split(" transitus-sh ", 1)[0]
		self.assertNotIn("example.com", script_part)
		self.assertIn('-connect "$1" -servername "$2"', script_part)
		source = ScriptLoader.path_of(SLUG).read_text(encoding="utf-8")
		self.assertIn('\'timeout 10 openssl s_client -connect "$1" -servername "$2" </dev/null', source)

	def test_an_endpoint_without_a_readable_certificate_is_a_warning(self) -> None:
		rules = [(r"transitus-sh example\.com:443 example\.com$", CommandResult(1, "unable to load certificate"))]
		harness = self.prepare("rhel9", rules=rules)
		code, task = self.audit(harness, ENDPOINT_ARGUMENT)
		self.assertEqual(code, ExitCode.OK)
		self.assertIn("WARN [endpoints] example.com:443 presented no readable certificate", [finding.line() for finding in task.findings])
		self.assertIn("no certificate could be read from example.com:443", self.text(harness))

	def test_the_endpoint_list_is_checked_in_order_and_duplicates_are_dropped(self) -> None:
		self.assertEqual(self.script.Targets.endpoints("a.example:443,b.example:8443,a.example:443"), ("a.example:443", "b.example:8443"))
		self.assertEqual(self.script.Targets.endpoints(""), ())
		self.assertEqual(self.script.Targets.endpoints(None), ())
		self.assertEqual(self.script.Targets.endpoints("[::1]:443"), ("[::1]:443",))
		self.assertEqual(self.script.Targets.host_of("[::1]:443"), "::1")


class ResultTests(CertCase):
	CLEAN = (
		(r"^find /etc/pki/tls/certs ", CommandResult(0, "/etc/pki/tls/certs/ok.pem\n")),
		(r"^openssl x509 -noout -enddate", CommandResult(0, "notAfter=Jan 10 00:00:00 2031 GMT\nsubject=CN = fine")),
		(r"^openssl x509 -noout -checkend", CommandResult(0, "Certificate will not expire")),
	)

	@staticmethod
	def rows(harness: Harness) -> dict[str, str]:
		assert harness.result is not None
		return {row.label: row.value for row in harness.result.rows}

	@staticmethod
	def section(harness: Harness, title: str) -> Any:
		assert harness.result is not None
		return next((section for section in harness.result.sections if section.title == title), None)

	def test_the_counts_and_the_error_verdict_follow_the_fixture(self) -> None:
		harness = self.prepare("rhel9")
		self.audit(harness, ENDPOINT_ARGUMENT)
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.ERROR)
		self.assertTrue((harness.result.summary or "").endswith("\n8 certificates, 1 expired, 2 expiring"), harness.result.summary)
		rows = self.rows(harness)
		self.assertEqual({label: value for label, value in rows.items() if label != "Host"}, {"Expired": "1", "Critical": "1", "Warning": "1", "OK": "5", "Not certificates": "1"})
		self.assertEqual([section.title for section in harness.result.sections], ["Expiring soon", "All certificates", "Files that are not certificates"])
		self.assertEqual(ResultReview.repeats(harness.result), [])

	def test_the_expiring_section_holds_only_the_certificates_that_need_attention(self) -> None:
		harness = self.prepare("rhel9")
		self.audit(harness, ENDPOINT_ARGUMENT)
		expiring = self.section(harness, "Expiring soon")
		self.assertTrue(expiring.monospace)
		for source in ("old.example.org", "api.example.net", "example.com/fullchain.pem"):
			self.assertIn(source, expiring.text)
		self.assertNotIn("sep.example.dev", expiring.text)
		self.assertRegex(expiring.text.splitlines()[0], r"Certificate\s+Subject\s+Expires \(UTC\)\s+Days left\s+Status")
		everything = self.section(harness, "All certificates")
		self.assertTrue(everything.monospace)
		self.assertIn("sep.example.dev", everything.text)
		assert harness.result is not None
		titles = [section.title for section in harness.result.sections]
		self.assertLess(titles.index("Expiring soon"), titles.index("All certificates"))

	def test_a_clean_audit_is_a_success_without_an_expiring_section(self) -> None:
		harness = self.prepare("rhel9", rules=[(pattern, result) for pattern, result in self.CLEAN])
		self.audit(harness, "dirs=/etc/pki/tls/certs")
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.SUCCESS)
		self.assertEqual({label: value for label, value in self.rows(harness).items() if label != "Host"}, {"OK": "1"}, "no rows for zero counts")
		self.assertIsNone(self.section(harness, "Expiring soon"))
		self.assertIsNotNone(self.section(harness, "All certificates"))

	def test_an_unreadable_endpoint_alone_is_a_warning_verdict(self) -> None:
		rules = [*self.CLEAN, (r"transitus-sh example\.com:443 example\.com$", CommandResult(1, "unable to load certificate"))]
		harness = self.prepare("rhel9", rules=rules)
		self.audit(harness, "dirs=/etc/pki/tls/certs", ENDPOINT_ARGUMENT)
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.WARNING)
		self.assertEqual(self.rows(harness)["Unreadable"], "1")
		self.assertEqual(self.section(harness, "Could not be read").text, "example.com:443")

	def test_every_file_and_endpoint_reports_progress_ending_at_one(self) -> None:
		harness = self.prepare("rhel9")
		self.audit(harness, ENDPOINT_ARGUMENT)
		batches = [(fraction, message) for fraction, message in harness.progress if message is not None and message.startswith("Reading (batch")]
		self.assertTrue(batches)
		self.assertTrue(all(message.startswith("Reading (batch ") for _, message in batches))
		self.assertEqual(batches[-1][0], 1.0)


class CommandCountTests(CertCase):
	"""The folder listing and the certificate reads run in a few batches, the checkend only for the certificates that look fine by their date."""

	def test_a_full_audit_types_a_handful_of_commands_not_one_per_file(self) -> None:
		harness = self.prepare("rhel9")
		code, _ = self.audit(harness, ENDPOINT_ARGUMENT)
		self.assertEqual(code, ExitCode.OK, harness.output)
		shown = [call.display for call in harness.remote.calls]
		self.assertLessEqual(len(shown), 9, "\n".join(shown))
		self.assertGreater(len(self.displays(harness)), 12)

	def test_checkend_is_not_asked_about_a_certificate_that_is_already_a_finding(self) -> None:
		harness = self.prepare("rhel9")
		self.audit(harness)
		checked = [display for display in self.displays(harness) if "-checkend" in display]
		self.assertTrue(checked)
		self.assertFalse([display for display in checked if "old.example.org" in display or "corrupt" in display], checked)


class SdkRunTests(CertCase):
	def test_a_full_run_through_the_fake_sdk_client(self) -> None:
		table = FixtureSet.load("rhel9", SLUG).install(CommandTable()).with_sudo_cached()
		ui = FakeUi()
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("rhel9", 1000))
		lines: list[str] = []
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=[ENDPOINT_ARGUMENT], out=lines.append).run(self.task())
		self.assertEqual(code, ExitCode.OK, lines)
		self.assertLess(len(client.terminal.calls), 12)
		self.assertEqual([call.display for call in client.terminal.calls if call.mutates is not False], [])
		self.assertEqual(
			[
				method
				for method, _ in client.calls
				if method not in ("tabs.run_command", "tabs.list", "sessions.get", "run.info", "run.set_progress", "run.set_result", "ui.confirm")
			],
			[],
		)
		self.assertIn("== TLS endpoints ==", "\n".join(lines))
		self.assertIn(SUMMARY_LINE, "\n".join(lines))
		self.assertTrue(client.closed)
		client.vault.assert_absent("\n".join(lines) + repr(client.calls), "the run log or the SDK calls")
		ui.assert_all_used()


# endregion
