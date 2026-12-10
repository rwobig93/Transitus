# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt"]
# transitus:parameters
# description = "Read-only one-page report of load, memory, disks, failed services, logins, reboot need and time sync of the host"
# ask = "missing"
# result_window = "auto"
#
# [[parameter]]
# name = "sections"
# type = "multichoice"
# label = "Sections"
# description = "What the report covers; load, memory and disks are always worth keeping"
# choices = ["load", "memory", "disks", "services", "network", "logs", "logins", "reboot", "time", "top_usage"]
# default = ["load", "memory", "disks", "services", "network", "logs", "logins", "reboot", "time", "top_usage"]
#
# [[parameter]]
# name = "top_n"
# type = "integer"
# label = "Rows in the top lists"
# description = "How many folders and files each top list shows"
# default = 15
# min = 1
# max = 50
#
# [[parameter]]
# name = "scan_root"
# type = "string"
# label = "Folder the disk usage scan starts at"
# description = "Absolute path on the host; the scan stays on one filesystem"
# default = "/"
#
# [[parameter]]
# name = "big_file_mb"
# type = "integer"
# label = "Big file threshold (MiB)"
# description = "Files larger than this are listed as big files"
# default = 500
# min = 1
# max = 1048576
#
# [[parameter]]
# name = "save_dir"
# type = "string"
# label = "Save the report in this folder on your machine (empty: do not save)"
# description = "Absolute path of an existing folder on the machine Transitus runs on"
"""One-page read-only report of the Linux host behind the open SSH tab: load, memory, disks and inodes, failed units, sockets,
recent errors, logins, reboot-needed, time sync and the biggest disk consumers. Nothing on the host is changed: every command
is read-only, and nothing is written locally unless a folder is given in `save_dir`."""

# region Imports

# Python native packages
import os
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

# Local packages
from transitus_sysadmin import (
	BatchOutput,
	BatchRead,
	Command,
	CommandResult,
	ParamSpec,
	ParamType,
	Plan,
	RefusedError,
	ResultStatus,
	RunReport,
	SizeFormatter,
	SizeParser,
	StepFailedError,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	ValidationError,
	ValidatorKind,
	Validators,
	require_api,
	tail,
)
from transitus_sysadmin.command import LONG_TIMEOUT_S, NOT_FOUND
from transitus_sysadmin.reboot import RebootProbe, RebootState
from transitus_sysadmin.sections import Finding, RootQuestion, RootText, Section, SectionReport, Severity
from transitus_sysadmin.validators import TerminalText

# endregion

# region Globals

SLUG = "health-report"
SECTION_KEYS = ("load", "memory", "disks", "services", "network", "logs", "logins", "reboot", "time", "top_usage")
# `df` rows over these percentages are reported (over, not at).
WARN_PERCENT = 85
FAIL_PERCENT = 95
# Read-only images (snap, ISO, firmware) are always full and say nothing about the host's health.
IMAGE_FILESYSTEMS = frozenset({"squashfs", "iso9660", "erofs", "udf"})
MAX_LISTENING_ROWS = 40
MAX_LOG_LINE_CHARS = 200
SCAN_OUTPUT_BYTES = 1024 * 1024
UNKNOWN_HOST = "host"

# endregion


# region Classes


class Reads:
	"""What the batched reads of the report printed, by part name: the report's quick read-only commands run in one round trip without root
	and one with it, and each section judges its parts the way it would a command of its own."""

	def __init__(self) -> None:
		self.__commands: dict[str, Command] = {}
		self.__outputs: list[BatchOutput] = []

	def load(self, ctx: TaskContext, parts: Sequence[tuple[str, Command]]) -> None:
		"""Runs the parts, the ones that need root in a batch of their own."""
		for needs_root in (False, True):
			chosen = [(name, command) for name, command in parts if command.needs_root == needs_root]
			if not chosen:
				continue
			batch = BatchRead(needs_root=needs_root)
			for name, command in chosen:
				batch.add(name, command)
				self.__commands[name] = command
			self.__outputs.append(batch.run(ctx))

	def result(self, name: str) -> CommandResult | None:
		return next((result for output in self.__outputs if (result := output.get(name)) is not None), None)

	def required(self, name: str) -> str:
		"""The output of a part that must succeed; `StepFailedError` otherwise."""
		result = self.result(name)
		head = self.__commands[name].head
		if result is None:
			raise StepFailedError(f"`{head}` did not run: the batched read stopped before it")
		if not result.ok:
			raise StepFailedError(f"`{head}` failed (exit {result.exit_code})")
		return result.output

	def optional(self, report: SectionReport, name: str, what: str) -> CommandResult | None:
		"""The result of a part that worked; a note and None when the tool is missing or failed."""
		command = self.__commands[name]
		result = self.result(name)
		if result is None:
			report.note(f"{what} did not run: the batched read stopped before it")
			return None
		if result.exit_code == NOT_FOUND:
			report.note(f"{what} is not available on this host ({command.head} is not installed)")
			return None
		if not result.ok:
			report.note(f"{what} failed (exit {result.exit_code}): {tail(result.output, 2, 200, strip=True)}")
			return None
		if result.truncated:
			report.note(f"{what}: the output was cut at {command.max_output_bytes} bytes")
		return result


@dataclass(frozen=True)
class Scan:
	"""The run's settings every section reads; `use_root` is True once root was granted for the sections that profit from it."""

	top_n: int
	scan_root: str
	big_file_mb: int
	use_root: bool
	reads: Reads


class ReportSection(Section[Scan, SectionReport]):
	"""A section that names the quick read-only commands it needs, so the report runs them all in one batched read."""

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		return []


class LoadSection(ReportSection):
	key = "load"
	title = "Load and uptime"
	UPTIME = Command.argv("uptime", mutates=False)
	NPROC = Command.argv("nproc", mutates=False)
	LOADAVG = Command.argv("cat", "/proc/loadavg", mutates=False)

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		return [("uptime", self.UPTIME), ("nproc", self.NPROC), ("loadavg", self.LOADAVG)]

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		loadavg = scan.reads.required("loadavg").split()
		table = Table(["Item", "Value"])
		uptime = scan.reads.optional(report, "uptime", "uptime")
		if uptime is not None:
			table.add("Uptime", uptime.output.strip())
		cpus = self.parse_cpus(scan.reads.optional(report, "nproc", "the CPU count"))
		if cpus is not None:
			table.add("CPUs", cpus)
		if len(loadavg) >= 3:
			table.add("Load average (1, 5, 15 min)", " ".join(loadavg[:3]))
			if cpus:
				table.add("Load per CPU (1 min)", f"{float(loadavg[0]) / cpus:.2f}" if self.is_number(loadavg[0]) else "")
		report.table(table)
		return report

	@staticmethod
	def is_number(text: str) -> bool:
		return re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", text) is not None

	@staticmethod
	def parse_cpus(result: CommandResult | None) -> int | None:
		text = result.output.strip() if result is not None else ""
		return int(text) if text.isdigit() and int(text) > 0 else None


class MemorySection(ReportSection):
	key = "memory"
	title = "Memory"
	FREE = Command.argv("free", "-b", mutates=False)
	PRESSURE = Command.argv("cat", "/proc/pressure/memory", mutates=False)

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		return [("free", self.FREE), ("pressure", self.PRESSURE)]

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		rows = self.parse_free(scan.reads.required("free"))
		table = Table(["Kind", "Total", "Used", "Available", "Use"])
		for kind, values in rows.items():
			total, used = values[0], values[1]
			free = values[5] if kind == "Mem" and len(values) > 5 else values[2]
			table.add(kind, SizeFormatter.format(total), SizeFormatter.format(used), SizeFormatter.format(free), f"{(total - free) * 100 // total}%" if total else "-")
		report.table(table)
		# Pressure stall information needs kernel 4.20; without it the line is left out.
		pressure = scan.reads.result("pressure")
		if pressure is not None and pressure.ok:
			for line in pressure.output.splitlines():
				if line.startswith(("some ", "full ")):
					report.text(f"Memory pressure {line.split(' total=')[0]}")
		return report

	@staticmethod
	def parse_free(text: str) -> dict[str, list[int]]:
		"""`Mem` and `Swap` rows of `free -b` as integers (total, used, free ...)."""
		rows: dict[str, list[int]] = {}
		for line in text.splitlines():
			parts = line.split()
			if len(parts) >= 4 and parts[0] in ("Mem:", "Swap:") and all(part.isdigit() for part in parts[1:]):
				rows[parts[0].rstrip(":")] = [int(part) for part in parts[1:]]
		return rows


@dataclass(frozen=True)
class UsageRow:
	"""One `df` row; `kind` is the filesystem type (empty for the inode table), `percent` None where `df` prints `-`."""

	filesystem: str
	kind: str
	total: str
	used: str
	free: str
	percent: int | None
	mount: str

	@property
	def status(self) -> str:
		if self.percent is None:
			return "-"
		if self.percent > FAIL_PERCENT:
			return str(Severity.FAIL)
		return str(Severity.WARN) if self.percent > WARN_PERCENT else "ok"


class DisksSection(ReportSection):
	key = "disks"
	title = "Disks and inodes"
	DF = Command.argv("df", "-hT", "-x", "tmpfs", "-x", "devtmpfs", mutates=False)
	DF_INODES = Command.argv("df", "-i", "-x", "tmpfs", "-x", "devtmpfs", mutates=False)

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		return [("df", self.DF), ("df-inodes", self.DF_INODES)]

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		space = [row for row in self.parse_df(scan.reads.required("df"), typed=True) if row.kind not in IMAGE_FILESYSTEMS]
		table = Table(["Filesystem", "Type", "Size", "Used", "Avail", "Use", "Mounted on", "Status"])
		for row in space:
			table.add(row.filesystem, row.kind, row.total, row.used, row.free, "-" if row.percent is None else f"{row.percent}%", row.mount, row.status)
			self.__judge(report, row, f"{row.mount} is {row.percent}% full ({row.used} of {row.total})")
		report.table(table)
		inodes = scan.reads.optional(report, "df-inodes", "the inode table")
		if inodes is not None:
			mounts = {row.mount for row in space}
			used = Table(["Filesystem", "Inodes", "IUsed", "IFree", "IUse", "Mounted on", "Status"])
			for row in self.parse_df(inodes.output, typed=False):
				if row.mount in mounts and row.percent is not None:
					used.add(row.filesystem, row.total, row.used, row.free, f"{row.percent}%", row.mount, row.status)
					self.__judge(report, row, f"{row.mount} has {row.percent}% of its inodes used")
			report.table(used)
		return report

	@staticmethod
	def __judge(report: SectionReport, row: UsageRow, text: str) -> None:
		if row.percent is not None and row.percent > FAIL_PERCENT:
			report.fail(text)
		elif row.percent is not None and row.percent > WARN_PERCENT:
			report.warn(text)

	@staticmethod
	def parse_df(text: str, *, typed: bool) -> list[UsageRow]:
		"""The rows of `df -hT` (`typed`) or `df -i`; a long file system name that wrapped onto its own line is joined to the next."""
		columns = 7 if typed else 6
		rows: list[UsageRow] = []
		pending = ""
		for raw in text.splitlines():
			line = raw.strip()
			if not line or line.startswith("Filesystem"):
				continue
			if pending:
				line, pending = f"{pending} {line}", ""
			parts = line.split(None, columns - 1)
			if len(parts) == 1:
				pending = line
				continue
			if len(parts) < columns:
				continue
			kind = parts[1] if typed else ""
			rest = parts[2:] if typed else parts[1:]
			percent = rest[3].rstrip("%")
			rows.append(UsageRow(parts[0], kind, rest[0], rest[1], rest[2], int(percent) if percent.isdigit() else None, rest[4]))
		return rows


class ServicesSection(ReportSection):
	key = "services"
	title = "Failed units"
	FAILED = Command.argv("systemctl", "--failed", "--no-pager", "--plain", "--no-legend", mutates=False)

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		return [("failed", self.FAILED)]

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		result = scan.reads.optional(report, "failed", "the failed units list")
		if result is None:
			return report
		units = self.parse_failed(result.output)
		if not units:
			report.text("No failed units")
			return report
		table = Table(["Unit", "State", "Description"])
		for unit, state, description in units:
			table.add(unit, state, description)
			report.warn(f"failed unit {unit}")
		report.table(table)
		return report

	@staticmethod
	def parse_failed(text: str) -> list[tuple[str, str, str]]:
		"""(unit, sub state, description) of every line of `systemctl --failed --plain --no-legend`."""
		units: list[tuple[str, str, str]] = []
		for raw in text.splitlines():
			parts = raw.strip().lstrip("●* ").split(None, 4)
			if len(parts) >= 4 and "." in parts[0]:
				units.append((parts[0], parts[3], parts[4] if len(parts) > 4 else ""))
		return units


class NetworkSection(ReportSection):
	key = "network"
	title = "Network sockets"
	needs_root = True
	SUMMARY = Command.argv("ss", "-s", mutates=False)

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		listening = Command.argv("ss", "-tulnHp" if use_root else "-tulnH", mutates=False, needs_root=use_root)
		return [("ss-summary", self.SUMMARY), ("ss-listening", listening)]

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		summary = scan.reads.optional(report, "ss-summary", "the socket summary")
		if summary is not None:
			for line in summary.output.splitlines():
				if line.startswith(("Total", "TCP:")):
					report.text(" ".join(line.split()))
		result = scan.reads.optional(report, "ss-listening", "the listening sockets")
		if result is None:
			return report
		rows = self.parse_listening(result.output)
		table = Table(["Proto", "Listening on", "Process"])
		for proto, local, process in rows[:MAX_LISTENING_ROWS]:
			table.add(proto, local, process)
		report.table(table)
		if len(rows) > MAX_LISTENING_ROWS:
			report.note(f"{len(rows) - MAX_LISTENING_ROWS} more listening sockets are not shown")
		if not scan.use_root:
			report.note("process names are only shown when the report runs with root")
		return report

	@staticmethod
	def parse_listening(text: str) -> list[tuple[str, str, str]]:
		"""(protocol, local address:port, process) of every line of `ss -tulnH[p]`."""
		rows: list[tuple[str, str, str]] = []
		for line in text.splitlines():
			parts = line.split(None, 6)
			if len(parts) >= 5 and parts[0] in ("tcp", "udp", "tcp6", "udp6", "raw", "sctp"):
				rows.append((parts[0], parts[4], parts[6] if len(parts) > 6 else ""))
		return rows


class LogsSection(ReportSection):
	key = "logs"
	title = "Recent errors in the journal"
	needs_root = True
	DENIED = "insufficient permissions"

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		return [("journal", Command.argv("journalctl", "-p", "err", "-b", "-n", "50", "--no-pager", mutates=False, needs_root=use_root))]

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		result = scan.reads.result("journal")
		if result is None:
			report.note("the journal did not run: the batched read stopped before it")
			return report
		if result.exit_code == NOT_FOUND:
			report.note("the journal is not available on this host (journalctl is not installed)")
			return report
		entries = self.entries(result.output)
		if self.DENIED in result.output or any(line.startswith("Hint:") for line in result.output.splitlines()) or (not result.ok and not entries):
			report.note("the journal is not readable by this user (it needs the systemd-journal group or root)")
			return report
		if not entries:
			report.text("No errors logged since boot")
			return report
		report.text(f"{len(entries)} error entries since boot (newest last)")
		report.blocks.extend(entries)
		return report

	@staticmethod
	def entries(output: str) -> list[str]:
		"""The journal lines that are entries, not headers (`-- Journal begins ...`), hints or the `-- No entries --` marker."""
		lines = [line.strip() for line in output.splitlines()]
		return [TerminalText.clean(line, MAX_LOG_LINE_CHARS) for line in lines if line and not line.startswith(("-- ", "Hint:"))]


class LoginsSection(ReportSection):
	key = "logins"
	title = "Logins"
	LAST = Command.argv("last", "-n", "5", mutates=False)
	WHO = Command.argv("who", mutates=False)

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		return [("last", self.LAST), ("who", self.WHO)]

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		last = scan.reads.optional(report, "last", "the login history")
		if last is not None:
			lines = [line.rstrip() for line in last.output.splitlines() if line.strip() and not line.startswith(("wtmp begins", "btmp begins"))]
			report.text("Last logins")
			report.blocks.extend(TerminalText.clean(line, MAX_LOG_LINE_CHARS) for line in lines)
		who = scan.reads.optional(report, "who", "the list of logged-in users")
		if who is not None:
			current = [line.rstrip() for line in who.output.splitlines() if line.strip()]
			report.text("Logged in now" if current else "Nobody is logged in now")
			report.blocks.extend(TerminalText.clean(line, MAX_LOG_LINE_CHARS) for line in current)
		return report


class RebootSection(ReportSection):
	"""Reboot-needed per distribution family; a check that cannot tell says `unknown` instead of guessing."""

	key = "reboot"
	title = "Reboot needed"

	def __init__(self) -> None:
		self.state = RebootState.UNKNOWN

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		check = RebootProbe(ctx, as_root=scan.use_root).check()
		self.state = check.state
		table = Table(["Reboot needed", "Detail"])
		table.add(check.state, check.detail)
		report.table(table)
		if check.state is RebootState.REQUIRED:
			report.warn("a reboot is required" + (f" ({check.detail})" if check.detail else ""))
		return report


class TimeSection(ReportSection):
	key = "time"
	title = "Time and synchronisation"
	TIMEDATECTL = Command.argv("timedatectl", "show", "-p", "NTPSynchronized", "-p", "Timezone", mutates=False)
	CHRONY = Command.argv("chronyc", "tracking", mutates=False)
	CHRONY_FIELDS = ("Reference ID", "Stratum", "System time", "Leap status")

	def reads(self, use_root: bool) -> list[tuple[str, Command]]:
		return [("timedatectl", self.TIMEDATECTL), ("chrony", self.CHRONY)]

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		result = scan.reads.optional(report, "timedatectl", "timedatectl")
		if result is not None:
			values = dict(line.split("=", 1) for line in result.output.splitlines() if "=" in line)
			table = Table(["Item", "Value"])
			table.add("Time zone", values.get("Timezone", "unknown"))
			table.add("Clock synchronised", values.get("NTPSynchronized", "unknown"))
			report.table(table)
			if values.get("NTPSynchronized") == "no":
				report.warn("the clock is not synchronised")
		# chrony is optional: a host without it just has no `chronyc`.
		chrony = scan.reads.result("chrony")
		if chrony is not None and chrony.ok:
			for line in chrony.output.splitlines():
				field = line.split(":", 1)[0].strip()
				if field in self.CHRONY_FIELDS:
					report.text(" ".join(line.split()))
		return report


class TopUsageSection(ReportSection):
	key = "top_usage"
	title = "Biggest disk consumers"
	needs_root = True
	SIZED_LINE = re.compile(r"([0-9]+(?:\.[0-9]+)?[BKMGTP]?)\s+(\S.*)")
	FILE_LINE = re.compile(r"([0-9]+) (/.*)")

	def collect(self, ctx: TaskContext, scan: Scan) -> SectionReport:
		report = self.start()
		folders = Command.argv("du", "-xh", "--max-depth=1", scan.scan_root, mutates=False, needs_root=scan.use_root, timeout_s=LONG_TIMEOUT_S, max_output_bytes=SCAN_OUTPUT_BYTES)
		result = ctx.run(folders)
		if result.exit_code == NOT_FOUND:
			report.note("the folder scan is not available on this host (du is not installed)")
		else:
			self.__folders(report, result, scan)
		files = Command.argv(
			"find",
			scan.scan_root,
			"-xdev",
			"-type",
			"f",
			"-size",
			f"+{scan.big_file_mb}M",
			"-printf",
			"%s %p\\n",
			mutates=False,
			needs_root=scan.use_root,
			timeout_s=LONG_TIMEOUT_S,
			max_output_bytes=SCAN_OUTPUT_BYTES,
		)
		found = ctx.run(files)
		if found.exit_code == NOT_FOUND:
			report.note("the big file scan is not available on this host (find is not installed)")
		else:
			self.__files(report, found, scan)
		return report

	def __folders(self, report: SectionReport, result: CommandResult, scan: Scan) -> None:
		rows, unreadable = self.parse_du(result.output)
		total = next((size for size, path in rows if path == scan.scan_root), None)
		ranked = sorted(((size, path) for size, path in rows if path != scan.scan_root), key=lambda row: SizeParser.parse(row[0]), reverse=True)[: scan.top_n]
		table = Table(["Size", "Folder"])
		for size, path in ranked:
			table.add(size, path)
		report.text(f"Biggest folders directly under {scan.scan_root}" + (f" (together {total})" if total else ""))
		report.table(table)
		self.__incomplete(report, result, unreadable, scan)

	def __files(self, report: SectionReport, result: CommandResult, scan: Scan) -> None:
		rows, unreadable = self.parse_find(result.output)
		ranked = sorted(rows, key=lambda row: row[0], reverse=True)[: scan.top_n]
		table = Table(["Size", "File"])
		for size, path in ranked:
			table.add(SizeFormatter.format(size), path)
		report.text(
			f"Files over {scan.big_file_mb} MiB on the filesystem of {scan.scan_root}: {len(rows)} found" + (f", the {len(ranked)} biggest" if len(rows) > len(ranked) else "")
		)
		report.table(table)
		self.__incomplete(report, result, unreadable, scan)

	@staticmethod
	def __incomplete(report: SectionReport, result: CommandResult, unreadable: int, scan: Scan) -> None:
		if unreadable:
			report.note(f"{unreadable} entries could not be read" + ("" if scan.use_root else " (root can read more)"))
		if result.truncated:
			report.note("the output was cut, so the biggest entries may be missing")

	@classmethod
	def parse_du(cls, text: str) -> tuple[list[tuple[str, str]], int]:
		"""((size text, path) rows, number of other lines) of `du -h`; the other lines are errors such as `Permission denied`."""
		rows: list[tuple[str, str]] = []
		other = 0
		for line in text.splitlines():
			if not line.strip():
				continue
			match = cls.SIZED_LINE.fullmatch(line.strip())
			if match is None:
				other += 1
			else:
				rows.append((match.group(1), match.group(2)))
		return rows, other

	@classmethod
	def parse_find(cls, text: str) -> tuple[list[tuple[int, str]], int]:
		"""((size in bytes, path) rows, number of other lines) of `find -printf '%s %p\\n'`."""
		rows: list[tuple[int, str]] = []
		other = 0
		for line in text.splitlines():
			if not line.strip():
				continue
			match = cls.FILE_LINE.fullmatch(line.rstrip())
			if match is None:
				other += 1
			else:
				rows.append((int(match.group(1)), match.group(2)))
		return rows, other


class SaveTarget:
	"""The local folder the report may be saved in: absolute, existing, no `..`, not a symbolic link."""

	@staticmethod
	def check(value: str | None) -> Path | None:
		"""The folder for `save_dir`, None when nothing is to be saved; `ValidationError` for a value that is not safe to write to."""
		if not value:
			return None
		shown = TerminalText.preview(value)
		if TerminalText.unsafe_char(value) is not None:
			raise ValidationError(f"save_dir `{shown}` holds a control or invisible character")
		folder = Path(value)
		if not folder.is_absolute():
			raise ValidationError(f"save_dir `{shown}` is not an absolute path")
		if ".." in folder.parts:
			raise ValidationError(f"save_dir `{shown}` contains `..`")
		if os.path.islink(folder):
			raise ValidationError(f"save_dir `{shown}` is a symbolic link")
		if not folder.exists():
			raise ValidationError(f"save_dir `{shown}` does not exist")
		if not folder.is_dir():
			raise ValidationError(f"save_dir `{shown}` is not a folder")
		return folder

	@staticmethod
	def file_name(hostname: str, stamp: datetime) -> str:
		"""`health-<hostname>-<yyyymmddThhmmss>.txt`; a name that is no valid host name becomes `host`."""
		name = hostname if Validators.is_valid(ValidatorKind.HOSTNAME, hostname) else UNKNOWN_HOST
		return f"health-{name}-{stamp:%Y%m%dT%H%M%S}.txt"

	@classmethod
	def write(cls, folder: Path, hostname: str, stamp: datetime, text: str) -> Path:
		"""Writes the report as a new file (never over an existing one, readable by the owner only) and returns its path."""
		target = folder / cls.file_name(hostname, stamp)
		with open(target, "x", encoding="utf-8", opener=cls.__private) as handle:
			handle.write(text)
		return target

	@staticmethod
	def __private(path: str, flags: int) -> int:
		return os.open(path, flags, 0o600)


class HealthReportTask(SysadminTask):
	"""Collects the selected sections in order, prints each as it completes, and lists warnings and failures in the summary."""

	slug = SLUG
	title = "Host health report"
	mutating = False
	probe_needs_root = False
	HOSTNAME = Command.argv("uname", "-n", mutates=False)

	def __init__(self, now: Callable[[], datetime] = datetime.now, sections: Sequence[ReportSection] | None = None) -> None:
		self.__now = now
		self.__sections: list[ReportSection] = (
			list(sections)
			if sections is not None
			else [
				LoadSection(),
				MemorySection(),
				DisksSection(),
				ServicesSection(),
				NetworkSection(),
				LogsSection(),
				LoginsSection(),
				RebootSection(),
				TimeSection(),
				TopUsageSection(),
			]
		)
		self.__reports: list[SectionReport] = []
		self.__notes: list[str] = []
		self.__hostname = UNKNOWN_HOST
		self.__use_root = False
		self.__folder: Path | None = None
		self.__saved: Path | None = None

	@property
	def findings(self) -> list[Finding]:
		return [finding for report in self.__reports for finding in report.findings]

	@property
	def saved_path(self) -> Path | None:
		return self.__saved

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("sections", ParamType.MULTICHOICE, default=",".join(SECTION_KEYS), choices=SECTION_KEYS),
			ParamSpec("top_n", ParamType.INTEGER, default="15", minimum=1, maximum=50),
			ParamSpec("scan_root", ParamType.STRING, default="/", kind=ValidatorKind.ABS_PATH),
			ParamSpec("big_file_mb", ParamType.INTEGER, default="500", minimum=1, maximum=1048576),
			ParamSpec("save_dir", ParamType.STRING),
		]

	def probe(self, ctx: TaskContext) -> None:
		chosen = ctx.params.items("sections")
		if not chosen:
			raise RefusedError("no section was selected for the report")
		self.__folder = SaveTarget.check(ctx.params.text("save_dir"))
		wanted = [section for section in self.__sections if section.key in chosen]
		self.__use_root = self.__decide_root(ctx, wanted)
		reads = Reads()
		scan = Scan(ctx.params.integer("top_n") or 15, ctx.params.text("scan_root") or "/", ctx.params.integer("big_file_mb") or 500, self.__use_root, reads)
		if "top_usage" in chosen and not self.__confirm_scan(ctx, scan):
			wanted = [section for section in wanted if section.key != "top_usage"]
		reads.load(ctx, [("hostname", self.HOSTNAME), *(part for section in wanted for part in section.reads(self.__use_root))])
		name = reads.result("hostname")
		self.__hostname = name.output.strip().splitlines()[0].strip() if name is not None and name.ok and name.output.strip() else UNKNOWN_HOST
		for index, section in enumerate(wanted, start=1):
			ctx.progress(index / len(wanted), f"Section {index} of {len(wanted)}: {section.title}")
			report = section.collect(ctx, scan)
			self.__reports.append(report)
		ctx.out(SectionReport.headline(self.findings))
		ctx.out(self.__header(ctx))
		for report in self.__reports:
			ctx.out(report.render())

	def build_plan(self, ctx: TaskContext) -> Plan:
		# Nothing to change: the report is the result. It is written locally here, after every section ran.
		if self.__folder is not None:
			try:
				self.__saved = SaveTarget.write(self.__folder, self.__hostname, self.__now(), self.__document(ctx))
			except OSError as error:
				self.__notes.append(f"the report was not saved: {TerminalText.clean(str(error), 300)}")
		return Plan([])

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		for note in self.__notes:
			report.result_note(note)
		findings = self.findings
		report.notes += [finding.line() for finding in findings] if findings else ["Findings: none, no warnings or failures"]
		if any(finding.section == RebootSection.key for finding in findings):
			report.reboot_needed = True
		if self.__saved is not None:
			report.notes.append(f"Report saved to {self.__saved}")
			report.add_row("Saved to", str(self.__saved))
		warnings = sum(1 for finding in findings if finding.severity is Severity.WARN)
		failures = len(findings) - warnings
		report.add_summary(SectionReport.headline(findings))
		report.status_override = ResultStatus.ERROR if failures else ResultStatus.WARNING if warnings else ResultStatus.SUCCESS
		report.add_section("Findings", "\n".join(finding.line() for finding in findings) if findings else "none")
		for section in self.__reports:
			report.add_section(section.title, "\n".join(section.blocks) or None, monospace=True)

	def __decide_root(self, ctx: TaskContext, wanted: list[ReportSection]) -> bool:
		"""Asks once before sudo is used for the sections that show more with root; declining or no sudo runs them without root."""
		names = [section.title for section in wanted if section.needs_root]
		if not names:
			return False
		question = RootQuestion(self.title, RootText.question("report", names))
		choice = question.ask(ctx)
		if choice.note is not None:
			self.__notes.append(choice.note)
		return choice.use_root

	def __confirm_scan(self, ctx: TaskContext, scan: Scan) -> bool:
		if ctx.ui.confirm(f"Scan {scan.scan_root} for the biggest folders and files? This can take several minutes on a large disk.", title=self.title):
			return True
		self.__notes.append("the disk usage scan was skipped")
		return False

	def __header(self, ctx: TaskContext) -> str:
		facts = ctx.facts
		system = facts.pretty_name or facts.distro_id or "unknown system"
		return f"Host {self.__hostname}: {system}, kernel {facts.kernel}, {facts.arch}\nRun as {facts.user or 'unknown'}, root {'used' if self.__use_root else 'not used'}"

	def __document(self, ctx: TaskContext) -> str:
		stamp = self.__now().strftime("%Y-%m-%d %H:%M:%S")
		lines = [SectionReport.headline(self.findings), f"Health report generated {stamp}", self.__header(ctx), ""]
		for report in self.__reports:
			lines += [report.render(), ""]
		findings = self.findings
		lines += ["== Findings ==", *([finding.line() for finding in findings] or ["none"])]
		return "\n".join(lines) + "\n"


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(HealthReportTask()))


# endregion

if __name__ == "__main__":
	main()
