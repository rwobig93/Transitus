# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Lists pending package updates with security ones flagged, and optionally installs them after confirmation"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "mode"
# type = "choice"
# label = "What to do"
# description = "report lists the pending updates and changes nothing; apply installs them after you confirm the plan"
# choices = ["report", "apply"]
# default = "report"
# [[parameter]]
# name = "scope"
# type = "choice"
# label = "Which updates"
# description = "all, or only the security updates"
# choices = ["all", "security"]
# default = "all"
# [[parameter]]
# name = "refresh"
# type = "boolean"
# label = "Refresh the package metadata first"
# description = "Updates the package manager's catalogue of available updates (not the installed software); turn off to use what the host already has"
# default = true
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# default = false

"""Lists the pending updates (security ones flagged) of the host of the bound SSH tab, optionally installs them after a
confirmation, and says whether a reboot is needed.

Report mode (the default) only refreshes the package metadata (`dnf check-update`, `apt-get update`, `zypper -n refresh`; skipped with
`refresh=false`) and lists; it installs nothing. Apply mode asks for a confirmation that shows the counts and the command, then runs
`dnf upgrade -y`, `apt-get -y upgrade` or `zypper -n patch` (never `dist-upgrade`; with `scope=security` only the security updates),
checks that nothing in scope is left and looks at the host's reboot marker. The script never reboots and never restarts services:
a needed reboot is only reported. A package manager that is locked by another process is reported with the holder text, not retried."""

# region Imports

# Python native packages
import dataclasses
import re
import sys
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum

# Local packages
from transitus_sysadmin import (
	Command,
	HostFacts,
	PackageManager,
	ParamSpec,
	ParamType,
	Plan,
	RefusedError,
	RunReport,
	Step,
	StepFailedError,
	StepStatus,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	Validators,
	require_api,
)
from transitus_sysadmin.command import PACKAGE_TIMEOUT_S
from transitus_sysadmin.protocols import CommandResult
from transitus_sysadmin.validators import TerminalText

# endregion

# region Globals

TABLE_LIMIT = 200
BATCH_BYTES = 1500
QUERY_OUTPUT_BYTES = 1024 * 1024
UPDATE_NOTE_LINES = 3
CRITICAL = re.compile(r"^(kernel|linux-image|openssh|glibc|libc6)")
DNF_UPDATES_AVAILABLE = 100
ZYPPER_REBOOT_NEEDED = 102
ZYPPER_RESTART_NEEDED = 103
ZYPPER_REPOS_SKIPPED = 106
NEEDS_RESTARTING_REBOOT = 1
NOT_FOUND = 127
REBOOT_REQUIRED_FILE = "/var/run/reboot-required"
ARCHES = frozenset({"x86_64", "noarch", "i686", "i386", "aarch64", "ppc64le", "s390x", "armv7hl", "src"})
# One line of `dnf check-update` (`name.arch version repo`) and the table form of dnf5 (`name arch version repo ...`).
DNF_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_.+-]+)\.(?P<arch>[A-Za-z0-9_]+)\s+(?P<new>\S+)\s+(?P<repo>\S+)\s*$")
DNF5_LINE = re.compile(r"^(?P<name>[A-Za-z0-9_.+-]+)\s+(?P<arch>[A-Za-z0-9_]+)\s+(?P<new>\S+)\s+(?P<repo>\S+)(?:\s+.*)?$")
DNF_NAME_ONLY = re.compile(r"^(?P<name>[A-Za-z0-9_.+-]+)\.(?P<arch>[A-Za-z0-9_]+)\s*$")
DNF_CONTINUATION = re.compile(r"^\s+(?P<new>\S+)\s+(?P<repo>\S+)\s*$")
NEVRA = re.compile(r"^(?P<name>[A-Za-z0-9_+][A-Za-z0-9_.+-]*)-(?:[0-9]+:)?[^-\s]+-[^-\s]+\.(?P<arch>[A-Za-z0-9_]+)$")
APT_LINE = re.compile(r"^(?P<name>[^/\s]+)/(?P<origins>\S+)\s+(?P<new>\S+)\s+(?P<arch>\S+)\s+\[upgradable from: (?P<old>[^\]]+)\]")
APT_INST = re.compile(r"^Inst (?P<name>\S+)")
LOCK_TEXT = re.compile(
	r"Could not get lock|Unable to acquire the dpkg|Unable to lock|System management is locked|holding the yum lock|Failed to obtain the transaction lock|Waiting for process with pid",
	re.IGNORECASE,
)
CONFFILE_EOF = re.compile(r"end of file on stdin at conffile prompt", re.IGNORECASE)

# endregion


# region Enums


class Scope(Enum):
	"""Which updates the run is about."""

	ALL = "all"
	SECURITY = "security"

	@classmethod
	def _missing_(cls, value: object) -> "Scope":
		return cls.ALL

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


@dataclass(frozen=True)
class Update:
	"""One pending update. `security` is None when the host could not say; `held` marks an apt update that `apt-get upgrade` would
	not install (it needs new packages or removals, which only `dist-upgrade` does, and this script never runs that)."""

	name: str
	old: str
	new: str
	arch: str = ""
	origin: str = ""
	security: bool | None = False
	held: bool = False

	@property
	def critical(self) -> bool:
		return CRITICAL.match(self.name) is not None


@dataclass(frozen=True)
class Patch:
	"""One needed SUSE patch."""

	name: str
	category: str
	summary: str

	@property
	def security(self) -> bool:
		return self.category == "security"


@dataclass(frozen=True)
class UpdateList:
	"""What the host reports as pending. On SUSE the unit that `zypper patch` applies is the patch, so `patches` is set there."""

	updates: tuple[Update, ...] = ()
	patches: tuple[Patch, ...] | None = None

	@property
	def security_known(self) -> bool:
		return all(update.security is not None for update in self.updates)

	@property
	def security_count(self) -> int:
		if self.patches is not None:
			return sum(1 for patch in self.patches if patch.security)
		return sum(1 for update in self.updates if update.security)

	@property
	def held_back(self) -> tuple[Update, ...]:
		return tuple(update for update in self.updates if update.held)

	@property
	def unit(self) -> str:
		return "patch" if self.patches is not None else "package"

	def selected(self, scope: Scope) -> tuple[Update, ...]:
		"""The updates the run would install for `scope`."""
		return tuple(update for update in self.updates if not update.held and (scope is Scope.ALL or update.security))

	def names(self, scope: Scope) -> list[str]:
		"""The names of the units the apply command works on for `scope`."""
		if self.patches is not None:
			return [patch.name for patch in self.patches if scope is Scope.ALL or patch.security]
		return [update.name for update in self.selected(scope)]

	def count(self, scope: Scope) -> int:
		"""How many units the apply command works on for `scope`."""
		if self.patches is not None:
			return sum(1 for patch in self.patches if scope is Scope.ALL or patch.security)
		return len(self.selected(scope))

	def critical(self, scope: Scope) -> list[str]:
		return sorted({update.name for update in self.selected(scope) if update.critical})

	def header(self) -> str:
		parts = [f"{len(self.updates)} pending package updates ({self.security_count} security)" if self.patches is None else f"{len(self.updates)} pending package updates"]
		if self.patches is not None:
			parts.append(f"{len(self.patches)} needed patches ({self.security_count} security)")
		if self.held_back:
			parts.append(f"{len(self.held_back)} held back (need `apt-get dist-upgrade`, which this script never runs)")
		return ", ".join(parts)

	def table(self) -> str:
		table = Table(["Package", "Installed", "Available", "Security", "Source"])
		for update in self.updates[:TABLE_LIMIT]:
			flag = "?" if update.security is None else ("yes" if update.security else "-")
			table.add(update.name + (" (held back)" if update.held else ""), update.old or "-", update.new, flag, update.origin)
		text = table.render()
		if len(self.updates) > TABLE_LIMIT:
			text += f"\n... and {len(self.updates) - TABLE_LIMIT} more not shown"
		return text


@dataclass(frozen=True)
class RebootState:
	"""Whether the host asks for a reboot; `needed` is None when the host cannot say."""

	needed: bool | None
	detail: str = ""


class PackageOutput:
	"""Readers of package manager output."""

	@staticmethod
	def tail(output: str, lines: int = 3) -> str:
		kept = [line for line in output.splitlines() if line.strip()][-lines:]
		return TerminalText.clean(" | ".join(kept), 400) or "no output"

	@staticmethod
	def lock_line(output: str) -> str | None:
		"""The lines that name the process holding the package manager's lock (at most three), or None."""
		lines = [line.strip() for line in output.splitlines() if LOCK_TEXT.search(line)]
		return TerminalText.clean(" | ".join(lines[:3]), 400) if lines else None

	@classmethod
	def failure(cls, what: str, result: CommandResult) -> StepFailedError:
		"""The error for a package manager command that failed; a lock is named as such with the holder text."""
		holder = cls.lock_line(result.output)
		if holder is not None:
			return StepFailedError(f"`{what}` could not run because the package manager is locked by another process (not retried): {holder}")
		return StepFailedError(f"`{what}` failed (exit {result.exit_code}): {cls.tail(result.output)}")


class Batches:
	"""Splits package names over several command lines, so each stays below the helper's line limit."""

	@staticmethod
	def of(names: Sequence[str]) -> list[list[str]]:
		batches: list[list[str]] = []
		size = 0
		for name in names:
			if not batches or size + len(name) + 3 > BATCH_BYTES:
				batches.append([])
				size = 0
			batches[-1].append(name)
			size += len(name) + 3
		return batches


class PackageSource(ABC):
	"""The commands and output formats of one package manager family."""

	label = ""
	apply_ok: frozenset[int] = frozenset({0})

	@classmethod
	def for_host(cls, facts: HostFacts) -> "PackageSource":
		manager = facts.package_manager
		if manager in (PackageManager.DNF, PackageManager.DNF5):
			return DnfSource(dnf5=manager is PackageManager.DNF5)
		if manager is PackageManager.APT:
			return AptSource()
		if manager is PackageManager.ZYPPER:
			return ZypperSource()
		raise RefusedError(f"no supported package manager (dnf, apt-get, zypper) was found on {TerminalText.preview(facts.pretty_name or 'this host')}")

	@abstractmethod
	def collect(self, ctx: TaskContext, *, refresh: bool) -> UpdateList:
		"""Lists the pending updates; with `refresh`, first brings the package metadata up to date (no installed software changes)."""

	@abstractmethod
	def apply_commands(self, updates: UpdateList, scope: Scope) -> list[Command]:
		"""The mutating commands that install the updates in `scope`."""

	@abstractmethod
	def reboot_state(self, ctx: TaskContext) -> RebootState: ...

	def explain_apply_failure(self, result: CommandResult) -> StepFailedError | None:
		"""A more specific error for an apply result that is not a success, or None for the generic one."""
		return None


class DnfSource(PackageSource):
	"""dnf 4 and dnf 5 (the program is `dnf` for both; they differ in the security flag and the reboot check)."""

	label = "dnf"

	def __init__(self, *, dnf5: bool) -> None:
		self.dnf5 = dnf5

	def collect(self, ctx: TaskContext, *, refresh: bool) -> UpdateList:
		words = ["dnf", "check-update"] if refresh else ["dnf", "-C", "check-update"]
		result = ctx.run(Command.argv(*words, mutates=False, needs_root=True, refresh=refresh, timeout_s=PACKAGE_TIMEOUT_S))
		# 100 means updates are available, 0 none, anything else an error.
		if result.exit_code == 0:
			return UpdateList()
		if result.exit_code != DNF_UPDATES_AVAILABLE:
			raise PackageOutput.failure(" ".join(words), result)
		rows = self.rows(result.output)
		if not rows:
			return UpdateList()
		security = self.__security(ctx, refresh)
		installed = self.__installed(ctx, [name for name, _, _, _ in rows])
		updates = [Update(name, installed.get(f"{name}.{arch}", ""), new, arch, repo, None if security is None else f"{name}.{arch}" in security) for name, arch, new, repo in rows]
		return UpdateList(tuple(updates))

	@classmethod
	def rows(cls, output: str) -> list[tuple[str, str, str, str]]:
		"""`(name, arch, new version, repository)` of every updated package; the `Obsoleting Packages` part is ignored."""
		rows: list[tuple[str, str, str, str]] = []
		waiting: re.Match[str] | None = None
		for raw in output.splitlines():
			line = raw.rstrip()
			if line.startswith(("Obsoleting Packages", "Security:")):
				break
			if waiting is not None:
				follow = DNF_CONTINUATION.match(line)
				if follow is not None:
					rows.append((waiting.group("name"), waiting.group("arch"), follow.group("new"), follow.group("repo")))
					waiting = None
					continue
				waiting = None
			plain = DNF_LINE.match(line)
			table = DNF5_LINE.match(line)
			if plain is not None and plain.group("arch") in ARCHES:
				rows.append((plain.group("name"), plain.group("arch"), plain.group("new"), plain.group("repo")))
			elif table is not None and table.group("arch") in ARCHES:
				rows.append((table.group("name"), table.group("arch"), table.group("new"), table.group("repo")))
			else:
				waiting = DNF_NAME_ONLY.match(line)
				if waiting is not None and waiting.group("arch") not in ARCHES:
					waiting = None
		return rows

	@staticmethod
	def parse_security(output: str) -> set[str]:
		"""The `name.arch` of every package an advisory line of `dnf updateinfo list` names."""
		flagged: set[str] = set()
		for line in output.splitlines():
			for token in line.split():
				match = NEVRA.match(token)
				if match is not None and match.group("arch") in ARCHES:
					flagged.add(f"{match.group('name')}.{match.group('arch')}")
		return flagged

	def __security(self, ctx: TaskContext, refresh: bool) -> set[str] | None:
		words = ["dnf"] if refresh else ["dnf", "-C"]
		words += ["updateinfo", "list", "--security" if self.dnf5 else "security"]
		result = ctx.run(Command.argv(*words, mutates=False, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S))
		if not result.ok:
			holder = PackageOutput.lock_line(result.output)
			if holder is not None:
				raise PackageOutput.failure(" ".join(words), result)
			ctx.out(f"Note: `{' '.join(words)}` failed (exit {result.exit_code}), so security updates cannot be told apart: {PackageOutput.tail(result.output)}")
			return None
		return self.parse_security(result.output)

	@staticmethod
	def __installed(ctx: TaskContext, names: list[str]) -> dict[str, str]:
		"""The installed versions of the updated packages (several for a kernel, which is installed next to the old one)."""
		valid = sorted({name for name in names if Validators.is_valid("package", name)})
		versions: dict[str, list[str]] = {}
		batches = Batches.of(valid)
		for number, batch in enumerate(batches, start=1):
			ctx.progress(number / len(batches), f"Reading installed versions (batch {number} of {len(batches)})")
			result = ctx.run(Command.argv("rpm", "-q", "--qf", "%{NAME}.%{ARCH} %{VERSION}-%{RELEASE}\\n", *batch, mutates=False, max_output_bytes=QUERY_OUTPUT_BYTES))
			for line in result.output.splitlines():
				key, _, version = line.strip().partition(" ")
				if version and " " not in version and not key.startswith("package"):
					versions.setdefault(key, []).append(version)
		return {key: ", ".join(found) for key, found in versions.items()}

	def apply_commands(self, updates: UpdateList, scope: Scope) -> list[Command]:
		words = ["dnf", "upgrade", "-y"] + (["--security"] if scope is Scope.SECURITY else [])
		return [Command.argv(*words, mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)]

	def reboot_state(self, ctx: TaskContext) -> RebootState:
		words = ["dnf", "needs-restarting", "-r"] if self.dnf5 else ["needs-restarting", "-r"]
		result = ctx.run(Command.argv(*words, mutates=False, needs_root=True))
		if result.exit_code == NEEDS_RESTARTING_REBOOT:
			return RebootState(True, PackageOutput.tail(result.output, 2))
		if result.exit_code == 0:
			return RebootState(False)
		hint = "install dnf-utils for `needs-restarting`" if result.exit_code == NOT_FOUND else f"`{' '.join(words)}` exited {result.exit_code}"
		return RebootState(None, hint)


class AptSource(PackageSource):
	"""apt on Debian and Ubuntu; security updates come from a `-security` suite or pocket."""

	label = "apt"

	def collect(self, ctx: TaskContext, *, refresh: bool) -> UpdateList:
		if refresh:
			update = ctx.run(Command.argv("apt-get", "update", mutates=False, needs_root=True, refresh=True, timeout_s=PACKAGE_TIMEOUT_S))
			if not update.ok:
				if PackageOutput.lock_line(update.output) is not None:
					raise PackageOutput.failure("apt-get update", update)
				ctx.out(f"Note: `apt-get update` failed (exit {update.exit_code}), so the list may be out of date: {PackageOutput.tail(update.output)}")
		listed = ctx.run(Command.argv("apt", "list", "--upgradable", mutates=False))
		if not listed.ok:
			raise PackageOutput.failure("apt list --upgradable", listed)
		parsed = self.parse_upgradable(listed.output)
		if not parsed:
			return UpdateList()
		simulation = ctx.run(Command.argv("apt-get", "-s", "upgrade", mutates=False))
		if not simulation.ok:
			if PackageOutput.lock_line(simulation.output) is not None:
				raise PackageOutput.failure("apt-get -s upgrade", simulation)
			ctx.out(f"Note: `apt-get -s upgrade` failed (exit {simulation.exit_code}), so held back packages are not told apart: {PackageOutput.tail(simulation.output)}")
			return UpdateList(tuple(parsed))
		installable = self.parse_simulation(simulation.output)
		return UpdateList(tuple(update if update.name in installable else dataclasses.replace(update, held=True) for update in parsed))

	@staticmethod
	def parse_upgradable(output: str) -> list[Update]:
		updates: list[Update] = []
		for line in output.splitlines():
			match = APT_LINE.match(line.strip())
			if match is not None:
				origins = match.group("origins")
				updates.append(Update(match.group("name"), match.group("old"), match.group("new"), match.group("arch"), origins, "-security" in origins))
		return updates

	@staticmethod
	def parse_simulation(output: str) -> set[str]:
		"""The names `apt-get -s upgrade` would install (`Inst name [old] (new origin)` lines)."""
		return {match.group("name") for line in output.splitlines() if (match := APT_INST.match(line)) is not None}

	def apply_commands(self, updates: UpdateList, scope: Scope) -> list[Command]:
		# Standard input is closed so a package asking about a changed configuration file fails instead of waiting in the tab.
		if scope is Scope.ALL:
			return [Command.sh("exec apt-get -y upgrade </dev/null", mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)]
		names = [Validators.package(update.name) for update in updates.selected(scope)]
		return [
			Command.sh('exec apt-get -y install --only-upgrade "$@" </dev/null', *batch, mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S) for batch in Batches.of(names)
		]

	def reboot_state(self, ctx: TaskContext) -> RebootState:
		result = ctx.run(Command.argv("test", "-f", REBOOT_REQUIRED_FILE, mutates=False))
		if result.exit_code == 0:
			return RebootState(True, f"{REBOOT_REQUIRED_FILE} exists")
		if result.exit_code == 1:
			return RebootState(False)
		return RebootState(None, f"`test -f {REBOOT_REQUIRED_FILE}` exited {result.exit_code}")

	def explain_apply_failure(self, result: CommandResult) -> StepFailedError | None:
		if CONFFILE_EOF.search(result.output):
			return StepFailedError(
				"a modified configuration file needs your decision (dpkg asked about it and no answer can be given here); run `dpkg --configure -a` in the tab and answer it"
			)
		return None


class ZypperSource(PackageSource):
	"""zypper on SLES and openSUSE: package updates from `list-updates`, security from the needed security patches."""

	label = "zypper"
	apply_ok = frozenset({0, ZYPPER_REBOOT_NEEDED})

	def collect(self, ctx: TaskContext, *, refresh: bool) -> UpdateList:
		if refresh:
			result = ctx.run(Command.argv("zypper", "-n", "refresh", mutates=False, needs_root=True, refresh=True, timeout_s=PACKAGE_TIMEOUT_S))
			if result.exit_code not in (0, ZYPPER_REPOS_SKIPPED):
				raise PackageOutput.failure("zypper -n refresh", result)
			if result.exit_code == ZYPPER_REPOS_SKIPPED:
				ctx.out("Note: zypper skipped some repositories while refreshing; the list may be incomplete")
		base = ["zypper", "-n"] if refresh else ["zypper", "-n", "--no-refresh"]
		listed = ctx.run(Command.argv(*base, "list-updates", mutates=False, needs_root=True))
		if not listed.ok:
			raise PackageOutput.failure(" ".join([*base, "list-updates"]), listed)
		patched = ctx.run(Command.argv(*base, "list-patches", mutates=False, needs_root=True))
		if not patched.ok:
			raise PackageOutput.failure(" ".join([*base, "list-patches"]), patched)
		patches = self.parse_patches(patched.output)
		words = {word.lower() for patch in patches if patch.security for word in re.findall(r"[A-Za-z0-9_.+-]+", patch.summary)}
		security_text = " ".join(patch.summary.lower() for patch in patches if patch.security)
		updates = [
			Update(
				update.name,
				update.old,
				update.new,
				update.arch,
				update.origin,
				update.name.lower() in words or (update.name.startswith("kernel-") and "linux kernel" in security_text),
			)
			for update in self.parse_updates(listed.output)
		]
		return UpdateList(tuple(updates), tuple(patches))

	@staticmethod
	def parse_updates(output: str) -> list[Update]:
		"""Rows of `zypper list-updates`: `S | Repository | Name | Current Version | Available Version | Arch`."""
		updates: list[Update] = []
		for line in output.splitlines():
			cells = [cell.strip() for cell in line.split("|")]
			if len(cells) == 6 and 0 < len(cells[0]) <= 2 and cells[0] != "S" and cells[2]:
				updates.append(Update(cells[2], cells[3], cells[4], cells[5], cells[1], False))
		return updates

	@staticmethod
	def parse_patches(output: str) -> list[Patch]:
		"""Rows of `zypper list-patches`: `Repository | Name | Category | Severity | Interactive | Status | Since | Summary`."""
		patches: list[Patch] = []
		for line in output.splitlines():
			cells = [cell.strip() for cell in line.split("|")]
			if len(cells) == 8 and cells[1] and cells[2] and cells[2] != "Category" and cells[5].lower() in ("needed", "") and not set(cells[1]) <= set("-+"):
				patches.append(Patch(cells[1], cells[2].lower(), cells[7]))
		return patches

	def apply_commands(self, updates: UpdateList, scope: Scope) -> list[Command]:
		words = ["zypper", "-n", "patch"] + (["--category", "security"] if scope is Scope.SECURITY else [])
		return [Command.argv(*words, mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)]

	def reboot_state(self, ctx: TaskContext) -> RebootState:
		result = ctx.run(Command.argv("zypper", "-n", "needs-rebooting", mutates=False, needs_root=True))
		if result.exit_code == 0 and not re.search(r"unknown command|invalid command", result.output, re.IGNORECASE):
			return RebootState(False)
		if result.exit_code == ZYPPER_REBOOT_NEEDED:
			return RebootState(True, "zypper needs-rebooting")
		processes = ctx.run(Command.argv("zypper", "-n", "ps", "-s", mutates=False, needs_root=True))
		detail = "`zypper needs-rebooting` is not available" + (f"; `zypper ps -s`: {PackageOutput.tail(processes.output, 2)}" if processes.ok else "")
		return RebootState(None, detail)

	def explain_apply_failure(self, result: CommandResult) -> StepFailedError | None:
		if result.exit_code == ZYPPER_RESTART_NEEDED:
			return StepFailedError("zypper updated itself and stopped; run this script again to apply the rest")
		return None


@dataclass
class UpdatesState:
	"""What the run learned: the pending list, the list after the apply and what the apply step got done."""

	source: PackageSource
	scope: Scope
	mode: str
	before: UpdateList
	after: UpdateList | None = None
	completed: list[str] = field(default_factory=list)
	reboot_from_apply: bool = False


class ApplyUpdatesStep(Step):
	"""Installs the updates in scope with the package manager's own upgrade command; the plan's confirmation covers it."""

	undo_hint = "not reversible (downgrade packages by hand)"

	def __init__(self, state: UpdatesState) -> None:
		self.state = state
		count = state.before.count(state.scope)
		self.title = f"Install {count} {state.before.unit} update{'' if count == 1 else 's'}" + (" (security only)" if state.scope is Scope.SECURITY else "")

	def check(self, ctx: TaskContext) -> bool:
		return self.state.before.count(self.state.scope) == 0

	def apply(self, ctx: TaskContext) -> list[Command]:
		state = self.state
		commands = state.source.apply_commands(state.before, state.scope)
		for number, command in enumerate(commands):
			ctx.progress(number / len(commands), f"Installing batch {number + 1} of {len(commands)}")
			result = ctx.run(command)
			if result.exit_code == ZYPPER_REBOOT_NEEDED and ZYPPER_REBOOT_NEEDED in state.source.apply_ok:
				state.reboot_from_apply = True
			if result.exit_code not in state.source.apply_ok:
				raise state.source.explain_apply_failure(result) or PackageOutput.failure(command.head, result)
			if command.words[:2] == ("sh", "-c"):
				state.completed += command.words[4:]
		return []

	def verify(self, ctx: TaskContext) -> bool:
		self.state.after = self.state.source.collect(ctx, refresh=False)
		return self.state.after.count(self.state.scope) == 0

	def expected(self, ctx: TaskContext) -> str:
		count = self.state.before.count(self.state.scope)
		return f"{count} {self.state.before.unit}{'' if count == 1 else 's'} installed, none left in scope"


class UpdatesTask(SysadminTask):
	"""Reports pending updates and, in apply mode, installs them after the confirmation."""

	slug = "updates"
	title = "Pending and security updates"
	mutating = True
	probe_needs_root = True

	def __init__(self) -> None:
		self.__state: UpdatesState | None = None

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("mode", ParamType.CHOICE, default="report", choices=("report", "apply")),
			ParamSpec("scope", ParamType.CHOICE, default="all", choices=("all", "security")),
			ParamSpec("refresh", ParamType.BOOLEAN, default="true"),
			ParamSpec("dry_run_only", ParamType.BOOLEAN, default="false"),
		]

	def probe(self, ctx: TaskContext) -> None:
		source = PackageSource.for_host(ctx.facts)
		refresh = ctx.params.flag("refresh")
		ctx.progress(None, f"Listing the pending updates ({source.label})")
		updates = source.collect(ctx, refresh=refresh)
		self.__state = UpdatesState(source, Scope(ctx.params.require_text("scope")), ctx.params.require_text("mode"), updates)
		ctx.out(f"Updates ({source.label}): {updates.header()}")
		if updates.updates:
			ctx.out(updates.table())
		if not refresh:
			ctx.out("Note: the package metadata was not refreshed, so the list is as current as the host's last refresh")

	def build_plan(self, ctx: TaskContext) -> Plan:
		state = self.__require()
		if state.mode != "apply":
			return Plan([])
		if state.scope is Scope.SECURITY and not state.before.security_known:
			raise RefusedError("this host cannot tell which updates are security updates, so scope=security would not know what to install; use scope=all or report mode")
		step = ApplyUpdatesStep(state)
		notes: list[str] = []
		if state.before.count(state.scope) > 0:
			commands = state.source.apply_commands(state.before, state.scope)
			shown = [command.display() for command in commands[:UPDATE_NOTE_LINES]]
			notes.append("Command: " + "; ".join(shown) + (f"; and {len(commands) - UPDATE_NOTE_LINES} more" if len(commands) > UPDATE_NOTE_LINES else ""))
			notes.append(f"{state.before.header()}; the full list is in the run log")
			critical = state.before.critical(state.scope)
			if critical:
				notes.append(f"this includes {', '.join(critical[:8])}: sshd may restart (the tab session normally survives); a kernel or libc update usually needs a reboot")
			if state.before.held_back:
				notes.append("held back packages are not touched")
			notes.append("this script never reboots the host or restarts services; the package manager has 30 minutes")
		return Plan([step], notes=notes)

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		state = self.__state
		if state is None:
			return
		before = state.before
		report.notes.append(f"Pending before this run: {before.header()}")
		installed = any(result.status is StepStatus.APPLIED for result in report.results)
		after = state.after if installed else None
		report.add_row("Mode", state.mode)
		report.add_change_row("Pending", before.count(state.scope), None if after is None else after.count(state.scope))
		security = before.security_count if before.security_known else "unknown"
		report.add_change_row("Security", security, None if after is None else after.security_count if after.security_known else "unknown")
		if installed:
			report.add_section("Installed", ", ".join(before.names(state.scope)))
		elif before.updates:
			report.add_section("Pending updates", before.table(), monospace=True)
		if state.mode != "apply" and before.updates and report.outcome == "nothing to do":
			report.outcome = "report only, nothing was changed"
		if report.limit is not None:
			applied = ", ".join(state.completed) if state.completed else "unknown"
			report.result_note(f"Limit reached; installed before it: {applied} (the package manager's own output is not available after a time limit)")
			report.next_actions.append("check the package manager in the tab (such as `dpkg --audit` or `dnf history`), then run this script again in report mode")
		if ctx.remote.tainted:
			report.result_note("Reboot needed: unknown (nothing more is typed into the tab after a time limit)")
			return
		if state.after is not None:
			report.notes.append(f"Left in scope after the install: {state.after.count(state.scope)} {state.after.unit}(s); security remaining: {state.after.security_count}")
		reboot = state.source.reboot_state(ctx)
		if reboot.needed is True or state.reboot_from_apply:
			report.reboot_needed = True
			report.next_actions.append("reboot the host when it suits you; this script never reboots")
		elif reboot.needed is False:
			report.notes.append("Reboot needed: no")
		else:
			report.result_note(f"Reboot needed: unknown ({reboot.detail})")

	def __require(self) -> UpdatesState:
		if self.__state is None:
			raise StepFailedError("the plan was built before the probe")
		return self.__state


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(UpdatesTask()))


# endregion

if __name__ == "__main__":
	main()
