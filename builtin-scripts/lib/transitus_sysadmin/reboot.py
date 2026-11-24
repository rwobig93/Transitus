"""The one answer to "does this host need a reboot" for every family: dnf and yum (`needs-restarting -r`), the Debian marker file with its
package list, and `zypper needs-rebooting`. An answer that cannot be given is `unknown`, never a guess."""

# region Imports

# Python native packages
import re
from dataclasses import dataclass
from enum import Enum

# Local packages
from .command import NOT_FOUND, Command
from .facts import DistroFamily, PackageManager
from .output import tail
from .task import TaskContext

# endregion

# region Globals

# `zypper needs-rebooting` and `zypper patch` end with this status when a reboot is needed.
ZYPPER_REBOOT_NEEDED = 102
# `needs-restarting -r` ends with this status when a reboot is needed.
NEEDS_RESTARTING_REBOOT = 1
REBOOT_REQUIRED_FILE = "/var/run/reboot-required"
UNKNOWN_ZYPPER_COMMAND = re.compile(r"unknown command|invalid command", re.IGNORECASE)

# endregion

__all__ = [
	"NEEDS_RESTARTING_REBOOT",
	"REBOOT_REQUIRED_FILE",
	"ZYPPER_REBOOT_NEEDED",
	"RebootCheck",
	"RebootProbe",
	"RebootState",
]


# region Enums


class RebootState(Enum):
	"""Whether the host needs a reboot; UNKNOWN is reported instead of a guess."""

	REQUIRED = "required"
	NOT_NEEDED = "not needed"
	UNKNOWN = "unknown"

	@classmethod
	def _missing_(cls, value: object) -> "RebootState":
		return cls.UNKNOWN

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


@dataclass(frozen=True)
class RebootCheck:
	"""The state with a line saying why (the output of the check, the packages, or what was missing)."""

	state: RebootState
	detail: str = ""


class RebootProbe:
	"""Runs the reboot check of the host's family. `as_root` runs the checks that can profit from it with root (the dnf and zypper ones)."""

	def __init__(self, ctx: TaskContext, *, as_root: bool) -> None:
		self.__ctx = ctx
		self.__as_root = as_root

	def check(self) -> RebootCheck:
		match self.__ctx.facts.family:
			case DistroFamily.RHEL:
				return self.__rhel()
			case DistroFamily.DEBIAN:
				return self.__debian()
			case DistroFamily.SUSE:
				return self.__suse()
			case _:
				return RebootCheck(RebootState.UNKNOWN, "this distribution family has no known reboot-needed check")

	def __rhel(self) -> RebootCheck:
		# dnf5 reimplemented `needs-restarting -r` as `dnf needs-restarting -r`.
		words = ["dnf", "needs-restarting", "-r"] if self.__ctx.facts.package_manager is PackageManager.DNF5 else ["needs-restarting", "-r"]
		command = Command.argv(*words, mutates=False, needs_root=self.__as_root)
		result = self.__ctx.run(command)
		if result.exit_code == NOT_FOUND:
			return RebootCheck(RebootState.UNKNOWN, f"{command.head} is not installed (package dnf-utils or yum-utils)")
		if result.exit_code == NEEDS_RESTARTING_REBOOT:
			return RebootCheck(RebootState.REQUIRED, tail(result.output, 2, 200, strip=True))
		if result.exit_code == 0:
			return RebootCheck(RebootState.NOT_NEEDED)
		return RebootCheck(RebootState.UNKNOWN, f"`{command.display()}` ended with exit {result.exit_code}")

	def __debian(self) -> RebootCheck:
		flag = self.__ctx.run(Command.argv("test", "-f", REBOOT_REQUIRED_FILE, mutates=False))
		if flag.exit_code == 1:
			return RebootCheck(RebootState.NOT_NEEDED)
		if flag.exit_code != 0:
			return RebootCheck(RebootState.UNKNOWN, f"the check of {REBOOT_REQUIRED_FILE} ended with exit {flag.exit_code}")
		packages = self.__ctx.run(Command.argv("cat", f"{REBOOT_REQUIRED_FILE}.pkgs", mutates=False))
		names = sorted({line.strip() for line in packages.output.splitlines() if line.strip()}) if packages.ok else []
		return RebootCheck(RebootState.REQUIRED, "packages: " + ", ".join(names) if names else f"{REBOOT_REQUIRED_FILE} exists")

	def __suse(self) -> RebootCheck:
		# The exit codes of `zypper needs-rebooting` are not confirmed for every release: an exit 0 that says "unknown command" is no answer, and
		# anything but 0 and 102 falls back to the list of services that use deleted files, which cannot say more than `unknown`.
		result = self.__ctx.run(Command.argv("zypper", "-n", "needs-rebooting", mutates=False, needs_root=self.__as_root))
		if result.exit_code == ZYPPER_REBOOT_NEEDED:
			return RebootCheck(RebootState.REQUIRED, tail(result.output, 2, 200, strip=True))
		if result.exit_code == 0 and not UNKNOWN_ZYPPER_COMMAND.search(result.output):
			return RebootCheck(RebootState.NOT_NEEDED)
		deleted = self.__ctx.run(Command.argv("zypper", "-n", "ps", "-s", mutates=False, needs_root=self.__as_root))
		if deleted.ok:
			rows = [line for line in deleted.output.splitlines() if "|" in line and not line.lstrip().startswith(("PID", "--"))]
			return RebootCheck(RebootState.UNKNOWN, f"zypper needs-rebooting is not available; {len(rows)} processes use deleted files (zypper ps -s)")
		if "lsof" in deleted.output:
			return RebootCheck(RebootState.UNKNOWN, "zypper needs-rebooting is not available and zypper ps needs the package lsof")
		return RebootCheck(RebootState.UNKNOWN, "neither zypper needs-rebooting nor zypper ps is available")


# endregion
