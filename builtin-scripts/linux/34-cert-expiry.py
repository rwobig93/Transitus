# Certificate expiry audit: the certificates in the folders you name and the TLS endpoints you list, sorted by expiry, with warnings for
# the ones that expire soon. Read-only: nothing on the host is changed, private keys are excluded by name and /etc/ssl/private is refused.
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt"]
# transitus:parameters
# description = "Read-only audit of certificate files and TLS endpoints, listed by expiry with warning and critical thresholds"
# ask = "missing"
# result_window = "auto"
#
# [[parameter]]
# name = "dirs"
# type = "string"
# label = "Folders to scan (comma separated absolute paths)"
# description = "/etc/letsencrypt/live is read as Let's Encrypt folders; any other folder is searched two levels deep for certificate files"
# default = "/etc/letsencrypt/live,/etc/pki/tls/certs"
#
# [[parameter]]
# name = "endpoints"
# type = "string"
# label = "TLS endpoints to check (comma separated host:port, empty: none)"
# description = "The connection is made from the host behind the tab, not from this machine"
#
# [[parameter]]
# name = "warn_days"
# type = "integer"
# label = "Warn when a certificate expires within (days)"
# default = 30
# min = 0
# max = 3650
#
# [[parameter]]
# name = "critical_days"
# type = "integer"
# label = "Critical when a certificate expires within (days)"
# default = 7
# min = 0
# max = 3650
"""Certificate expiry audit of the Linux host behind the open SSH tab: certificate files in the folders you name (Let's Encrypt live
folders and other certificate folders) and the certificates served by the TLS endpoints you list. Every certificate is listed with its
expiry date and days left, sorted by expiry; certificates that expire within `warn_days` are warnings, within `critical_days` critical,
and expired ones fail. Nothing on the host is changed: every command only reads, and private keys are never opened."""

# region Imports

# Python native packages
import re
import sys
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import ClassVar

# Local packages
from transitus_sysadmin import (
	Command,
	ParamSpec,
	ParamType,
	Plan,
	ResultStatus,
	RunReport,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	ValidationError,
	Validators,
	require_api,
)
from transitus_sysadmin.validators import TerminalText

# endregion

# region Globals

DEFAULT_DIRS = "/etc/letsencrypt/live,/etc/pki/tls/certs"
LETSENCRYPT_LIVE = "/etc/letsencrypt/live"
# Private keys are never read: this folder is refused, and files with `key` in their name are left out of the scan.
PRIVATE_DIR = "/etc/ssl/private"
# Certificate files checked per run; the rest are counted in a note.
MAX_FILES = 200
MAX_DAYS = 3650
SECONDS_PER_DAY = 86400
# The shell's "command not found" status; a missing tool degrades to a note.
NOT_FOUND = 127
# `openssl x509` says this when the file holds no certificate (a key, a text file, an empty file).
NOT_A_CERTIFICATE = "unable to load"
# `openssl x509 -checkend` ends with 1 when the certificate expires within the given number of seconds.
CHECKEND_WITHIN = 1
MAX_SUBJECT_CHARS = 200
MAX_NOTE_CHARS = 400
UNKNOWN = "unknown"

# endregion


# region Enums


class Status(Enum):
	"""The class of one certificate, from the least to the most urgent."""

	OK = "ok"
	WARNING = "warning"
	CRITICAL = "critical"
	EXPIRED = "expired"

	@property
	def severity(self) -> str | None:
		"""`FAIL` for expired and critical, `WARN` for warning, None when there is nothing to report."""
		match self:
			case Status.EXPIRED | Status.CRITICAL:
				return "FAIL"
			case Status.WARNING:
				return "WARN"
			case _:
				return None

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


@dataclass(frozen=True)
class Finding:
	"""One warning or failure of the summary; `due` is the expiry date the summary sorts by."""

	severity: str
	section: str
	text: str
	due: datetime | None = None

	def line(self) -> str:
		return f"{self.severity} [{self.section}] {self.text}"


@dataclass(frozen=True)
class Certificate:
	"""One certificate: `source` is the file or `host:port`, `days` the whole days left (negative once expired)."""

	source: str
	subject: str
	not_after: datetime
	days: int
	status: Status

	def finding(self, section: str) -> Finding | None:
		if self.status.severity is None:
			return None
		text = f"{self.source} expires {self.not_after:%Y-%m-%d} ({self.days} days left)"
		return Finding(self.status.severity, section, text, self.not_after)


@dataclass(frozen=True)
class Settings:
	"""The run's settings every section reads; `now` is the clock the days left are counted from."""

	folders: tuple[str, ...]
	endpoints: tuple[str, ...]
	now: datetime
	warn_days: int
	critical_days: int

	def status_of(self, not_after: datetime) -> Status:
		"""The class by whole days left: below 0 expired, up to `critical_days` critical, up to `warn_days` warning, else ok."""
		days = Expiry.days_left(not_after, self.now)
		if days < 0:
			return Status.EXPIRED
		if days <= self.critical_days:
			return Status.CRITICAL
		if days <= self.warn_days:
			return Status.WARNING
		return Status.OK


class Expiry:
	"""Days left of a certificate. The count rounds down, so a certificate that ends in 12 hours has 0 days left (critical)."""

	@staticmethod
	def days_left(not_after: datetime, now: datetime) -> int:
		return (not_after - now) // timedelta(days=1)


class CertText:
	"""Reads what `openssl x509 -noout -enddate -subject` prints. Months come from a fixed table, never from the locale."""

	MONTHS: ClassVar[dict[str, int]] = {name: number for number, name in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
	NOT_AFTER: ClassVar[re.Pattern[str]] = re.compile(r"notAfter=([A-Za-z]{3}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4}) GMT")

	@classmethod
	def not_after(cls, output: str) -> datetime | None:
		"""The expiry date (UTC) of `notAfter=Jun  1 12:00:00 2026 GMT`, None when the line is missing or not valid."""
		match = cls.NOT_AFTER.search(output)
		if match is None:
			return None
		month = cls.MONTHS.get(match.group(1).title())
		if month is None:
			return None
		try:
			return datetime(int(match.group(6)), month, int(match.group(2)), int(match.group(3)), int(match.group(4)), int(match.group(5)), tzinfo=UTC)
		except ValueError:
			return None

	@staticmethod
	def subject(output: str) -> str:
		for line in output.splitlines():
			if line.startswith("subject="):
				return TerminalText.clean(line[len("subject=") :].strip(), MAX_SUBJECT_CHARS) or UNKNOWN
		return UNKNOWN


class Probe:
	"""Output helpers for the sections."""

	@staticmethod
	def tail(output: str) -> str:
		lines = [line.strip() for line in output.splitlines() if line.strip()][-2:]
		return TerminalText.clean(" | ".join(lines), 200) or "no output"


class Targets:
	"""The folders and endpoints the user typed: every entry is checked with `Validators` before any command is built."""

	@staticmethod
	def folders(text: str) -> tuple[str, ...]:
		folders: list[str] = []
		for part in text.split(","):
			folder = Validators.abs_path(part)
			if folder == PRIVATE_DIR or folder.startswith(PRIVATE_DIR + "/"):
				raise ValidationError(f"`{TerminalText.preview(folder)}` is not scanned: private keys are never read")
			if folder not in folders:
				folders.append(folder)
		return tuple(folders)

	@staticmethod
	def endpoints(text: str | None) -> tuple[str, ...]:
		if not text:
			return ()
		endpoints: list[str] = []
		for part in text.split(","):
			endpoint = Validators.endpoint(part)
			if endpoint not in endpoints:
				endpoints.append(endpoint)
		return tuple(endpoints)

	@staticmethod
	def host_of(endpoint: str) -> str:
		"""The host of a checked `host:port`, brackets removed from an IPv6 address."""
		return endpoint.rsplit(":", 1)[0].strip("[]")


class Discovery:
	"""The certificate files of a folder, found without reading them. Let's Encrypt keeps `live/<name>/fullchain.pem` as symbolic
	links, so that folder is searched for links too; other folders are searched for regular files only, which skips symbolic links
	such as shared CA bundles. Names with `key` in them are left out everywhere."""

	@staticmethod
	def command(folder: str) -> Command:
		if folder == LETSENCRYPT_LIVE:
			return Command.argv("find", folder, "-mindepth", "2", "-maxdepth", "2", "-name", "fullchain.pem", mutates=False, needs_root=True)
		return Command.argv(
			"find",
			folder,
			"-maxdepth",
			"2",
			"-type",
			"f",
			"(",
			"-name",
			"*.pem",
			"-o",
			"-name",
			"*.crt",
			"-o",
			"-name",
			"*.cer",
			")",
			"!",
			"-name",
			"*key*",
			mutates=False,
			needs_root=True,
		)

	@staticmethod
	def paths(output: str) -> list[str]:
		"""The absolute paths of the `find` output, one per line; error lines such as `find: ...` are not paths."""
		return [line.strip() for line in output.splitlines() if line.strip().startswith("/")]


class CertificateTable:
	"""The table of certificates the log and the result both show."""

	@staticmethod
	def render(certificates: Sequence[Certificate]) -> str:
		table = Table(["Certificate", "Subject", "Expires (UTC)", "Days left", "Status"])
		for certificate in certificates:
			table.add(certificate.source, certificate.subject, f"{certificate.not_after:%Y-%m-%d %H:%M}", certificate.days, certificate.status)
		return table.render()


class SectionReport:
	"""What one section found: text blocks for the run log, its certificates, the files that are not certificates and its findings."""

	def __init__(self, key: str, title: str) -> None:
		self.key = key
		self.title = title
		self.blocks: list[str] = []
		self.findings: list[Finding] = []
		self.certificates: list[Certificate] = []
		self.not_certificates: list[str] = []
		self.unreadable: list[str] = []

	def table(self, certificates: Sequence[Certificate]) -> None:
		self.blocks.append(CertificateTable.render(certificates))

	def note(self, text: str) -> None:
		self.blocks.append(f"Note: {TerminalText.clean(text, MAX_NOTE_CHARS)}")

	def add(self, certificate: Certificate) -> None:
		self.certificates.append(certificate)
		finding = certificate.finding(self.key)
		if finding is not None:
			self.findings.append(finding)

	def render(self) -> str:
		return "\n".join([f"== {self.title} ==", *self.blocks])


class Section(ABC):
	"""One part of the audit. `collect` runs its read-only commands and returns what they showed."""

	key: str = ""
	title: str = ""

	@abstractmethod
	def collect(self, ctx: TaskContext, settings: Settings) -> SectionReport: ...

	def start(self) -> SectionReport:
		return SectionReport(self.key, self.title)


class FilesSection(Section):
	"""Certificate files of the folders. Each file is read with `openssl x509`, then checked against the warning window with `-checkend`."""

	key = "files"
	title = "Certificate files"

	def collect(self, ctx: TaskContext, settings: Settings) -> SectionReport:
		report = self.start()
		paths = self.discover(ctx, report, settings)
		if paths is None:
			return report
		for index, path in enumerate(paths, start=1):
			ctx.progress(index / len(paths), f"Reading {TerminalText.clean(path, MAX_NOTE_CHARS)} ({index} of {len(paths)})")
			if not self.read(ctx, report, settings, path):
				return report
		if report.certificates:
			report.table(sorted(report.certificates, key=lambda item: item.not_after))
		if not report.certificates and not report.not_certificates and not report.unreadable:
			report.note("no certificate file was found in the folders that were scanned")
		return report

	def discover(self, ctx: TaskContext, report: SectionReport, settings: Settings) -> list[str] | None:
		"""The certificate files of every folder, without duplicates and at most `MAX_FILES`; None when `find` is missing."""
		found: list[str] = []
		for folder in settings.folders:
			result = ctx.run(Discovery.command(folder))
			if result.exit_code == NOT_FOUND:
				report.note("the certificate folders cannot be listed on this host (find is not installed)")
				return None
			paths = Discovery.paths(result.output)
			if not result.ok:
				what = "some entries could not be read" if paths else "could not be listed"
				report.note(f"{folder} {what} (exit {result.exit_code}): {Probe.tail(result.output)}")
			for path in paths:
				if path not in found:
					found.append(path)
		if len(found) > MAX_FILES:
			report.note(f"{len(found) - MAX_FILES} more certificate files are not checked (the limit is {MAX_FILES})")
		return found[:MAX_FILES]

	def read(self, ctx: TaskContext, report: SectionReport, settings: Settings, path: str) -> bool:
		"""Reads one file; False when openssl is missing, which would fail the same way for every other file."""
		shown = TerminalText.clean(path, MAX_NOTE_CHARS)
		if TerminalText.unsafe_char(path) is not None:
			report.unreadable.append(path)
			report.note(f"{shown} is skipped: its name holds a control or invisible character")
			return True
		result = ctx.run(Command.argv("openssl", "x509", "-noout", "-enddate", "-subject", "-in", path, mutates=False, needs_root=True))
		if result.exit_code == NOT_FOUND:
			report.note("the certificates cannot be read on this host (openssl is not installed)")
			return False
		if NOT_A_CERTIFICATE in result.output:
			report.not_certificates.append(path)
			report.blocks.append(f"Not a certificate: {shown}")
			return True
		not_after = CertText.not_after(result.output) if result.ok else None
		if not_after is None:
			report.unreadable.append(path)
			report.note(f"{shown} is not readable (exit {result.exit_code}): {Probe.tail(result.output)}")
			return True
		status = settings.status_of(not_after)
		within = ctx.run(Command.argv("openssl", "x509", "-noout", "-checkend", str(settings.warn_days * SECONDS_PER_DAY), "-in", path, mutates=False, needs_root=True))
		# The host's own clock is asked too: a certificate it reports as expiring inside the window is at least a warning.
		if within.exit_code == CHECKEND_WITHIN and status is Status.OK:
			status = Status.WARNING
		report.add(Certificate(path, CertText.subject(result.output), not_after, Expiry.days_left(not_after, settings.now), status))
		return True


class EndpointsSection(Section):
	"""Certificates served by the endpoints the user listed; the connection and the check run on the host behind the tab."""

	key = "endpoints"
	title = "TLS endpoints"

	def collect(self, ctx: TaskContext, settings: Settings) -> SectionReport:
		report = self.start()
		if not settings.endpoints:
			report.note("no endpoint was given")
			return report
		for index, endpoint in enumerate(settings.endpoints, start=1):
			ctx.progress(index / len(settings.endpoints), f"Connecting to {endpoint} ({index} of {len(settings.endpoints)})")
			# Only the checked endpoint and host name reach the shell, and only as positional arguments.
			result = ctx.run(
				Command.sh(
					'timeout 10 openssl s_client -connect "$1" -servername "$2" </dev/null 2>/dev/null | openssl x509 -noout -enddate -subject',
					endpoint,
					Targets.host_of(endpoint),
					mutates=False,
				)
			)
			not_after = CertText.not_after(result.output) if result.ok else None
			if not_after is None:
				report.unreadable.append(endpoint)
				report.note(f"no certificate could be read from {TerminalText.clean(endpoint, 300)} (exit {result.exit_code}): {Probe.tail(result.output)}")
				report.findings.append(Finding("WARN", self.key, f"{endpoint} presented no readable certificate"))
				continue
			report.add(Certificate(endpoint, CertText.subject(result.output), not_after, Expiry.days_left(not_after, settings.now), settings.status_of(not_after)))
		if report.certificates:
			report.table(sorted(report.certificates, key=lambda item: item.not_after))
		return report


class CertExpiryTask(SysadminTask):
	"""Reads the folders and endpoints, prints each section as it completes, and lists the warnings and failures in the summary."""

	slug = "cert-expiry"
	title = "Certificate expiry audit"
	mutating = False
	probe_needs_root = True

	def __init__(self, now: Callable[[], datetime] = lambda: datetime.now(UTC), sections: Sequence[Section] | None = None) -> None:
		self.__now = now
		self.__sections: list[Section] = list(sections) if sections is not None else [FilesSection(), EndpointsSection()]
		self.__reports: list[SectionReport] = []

	@property
	def findings(self) -> list[Finding]:
		"""Failures first, then warnings; each group by its expiry date."""
		collected = [finding for report in self.__reports for finding in report.findings]
		return sorted(collected, key=lambda finding: (finding.severity != "FAIL", finding.due or datetime.max.replace(tzinfo=UTC)))

	@property
	def certificates(self) -> list[Certificate]:
		return sorted((item for report in self.__reports for item in report.certificates), key=lambda item: item.not_after)

	@property
	def not_certificates(self) -> list[str]:
		return [path for report in self.__reports for path in report.not_certificates]

	@property
	def unreadable(self) -> list[str]:
		return [item for report in self.__reports for item in report.unreadable]

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("dirs", ParamType.STRING, default=DEFAULT_DIRS),
			ParamSpec("endpoints", ParamType.STRING),
			ParamSpec("warn_days", ParamType.INTEGER, default="30", minimum=0, maximum=MAX_DAYS),
			ParamSpec("critical_days", ParamType.INTEGER, default="7", minimum=0, maximum=MAX_DAYS),
		]

	def probe(self, ctx: TaskContext) -> None:
		settings = Settings(
			folders=Targets.folders(ctx.params.require_text("dirs")),
			endpoints=Targets.endpoints(ctx.params.text("endpoints")),
			now=self.__now(),
			warn_days=self.__days(ctx, "warn_days", 30),
			critical_days=self.__days(ctx, "critical_days", 7),
		)
		for section in self.__sections:
			report = section.collect(ctx, settings)
			self.__reports.append(report)
			ctx.out(report.render())

	def build_plan(self, ctx: TaskContext) -> Plan:
		# Nothing to change: the audit is the result and is reported in the summary.
		return Plan([])

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		certificates = self.certificates
		counts = {status: sum(1 for item in certificates if item.status is status) for status in Status}
		line = (
			f"Certificates checked: {len(certificates)} (expired {counts[Status.EXPIRED]}, critical {counts[Status.CRITICAL]}, "
			f"warning {counts[Status.WARNING]}, ok {counts[Status.OK]})"
		)
		if self.not_certificates:
			line += f"; not certificates: {len(self.not_certificates)}"
		if self.unreadable:
			line += f"; unreadable: {len(self.unreadable)}"
		report.notes.append(line)
		findings = self.findings
		report.notes += [finding.line() for finding in findings] if findings else ["Findings: none, no warnings or failures"]
		expiring = counts[Status.CRITICAL] + counts[Status.WARNING]
		report.add_summary(f"{len(certificates)} certificate{'' if len(certificates) == 1 else 's'}, {counts[Status.EXPIRED]} expired, {expiring} expiring")
		for status, label in ((Status.EXPIRED, "Expired"), (Status.CRITICAL, "Critical"), (Status.WARNING, "Warning"), (Status.OK, "OK")):
			if counts[status]:
				report.add_row(label, counts[status])
		if self.not_certificates:
			report.add_row("Not certificates", len(self.not_certificates))
		if self.unreadable:
			report.add_row("Unreadable", len(self.unreadable))
		report.status_override = ResultStatus.ERROR if any(finding.severity == "FAIL" for finding in findings) else ResultStatus.WARNING if findings else ResultStatus.SUCCESS
		attention = [item for item in certificates if item.status is not Status.OK]
		if attention:
			report.add_section("Expiring soon", CertificateTable.render(attention), monospace=True)
		if certificates:
			report.add_section("All certificates", CertificateTable.render(certificates), monospace=True)
		if self.not_certificates:
			report.add_section("Files that are not certificates", "\n".join(TerminalText.preview(path) for path in self.not_certificates))
		if self.unreadable:
			report.add_section("Could not be read", "\n".join(TerminalText.preview(item) for item in self.unreadable))

	@staticmethod
	def __days(ctx: TaskContext, name: str, default: int) -> int:
		value = ctx.params.integer(name)
		return default if value is None else value


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(CertExpiryTask()))


# endregion

if __name__ == "__main__":
	main()
