"""What the run knows about its tab and the host behind it, from one read-only probe."""

# region Imports

# Python native packages
import shlex
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

# Local packages
from .command import Command
from .errors import RefusedError, TimeLimitError
from .validators import TerminalText

if TYPE_CHECKING:
	from .protocols import Remote

# endregion

# region Globals

PROBE_TIMEOUT_S = 30
# Shells that read the marker line the host appends (`; printf ... "$?"`) and the single-quoted words of `Command`.
POSIX_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ksh93", "mksh", "lksh", "pdksh", "ash", "busybox", "yash", "posh"})
SSH_PROTOCOL = "Ssh"
_RHEL_IDS = frozenset({"rhel", "centos", "rocky", "almalinux", "ol", "fedora", "amzn"})
_DEBIAN_IDS = frozenset({"debian", "ubuntu", "linuxmint"})
_SUSE_IDS = frozenset({"sles", "sled", "suse", "opensuse"})

# endregion


# region Enums


class DistroFamily(Enum):
	"""The distribution family, from `ID` and then `ID_LIKE` of /etc/os-release; anything else is UNKNOWN."""

	RHEL = "rhel"
	DEBIAN = "debian"
	SUSE = "suse"
	UNKNOWN = "unknown"

	@classmethod
	def _missing_(cls, value: object) -> "DistroFamily":
		name = str(value).strip().lower()
		if name in _RHEL_IDS:
			return cls.RHEL
		if name in _DEBIAN_IDS:
			return cls.DEBIAN
		if name in _SUSE_IDS or name.startswith("opensuse-"):
			return cls.SUSE
		return cls.UNKNOWN

	@classmethod
	def from_os_release(cls, distro_id: str, id_like: "tuple[str, ...]") -> "DistroFamily":
		"""The family of `ID`, else of the first `ID_LIKE` entry that names one."""
		for name in (distro_id, *id_like):
			family = cls(name)
			if family is not cls.UNKNOWN:
				return family
		return cls.UNKNOWN

	def __str__(self) -> str:
		return self.value


class PackageManager(Enum):
	"""The package manager the host uses; dnf5 is told apart from dnf 4 by its version text."""

	DNF5 = "dnf5"
	DNF = "dnf"
	YUM = "yum"
	APT = "apt-get"
	ZYPPER = "zypper"

	@classmethod
	def _missing_(cls, value: object) -> "PackageManager | None":
		name = str(value).strip().lower()
		return cls.APT if name == "apt" else None

	@classmethod
	def detect(cls, tools: frozenset[str], dnf_version: str) -> "PackageManager | None":
		"""The first manager found, in the order dnf5, dnf, yum, apt-get, zypper."""
		if "dnf5" in tools or ("dnf" in tools and "dnf5" in dnf_version.lower()):
			return cls.DNF5
		for manager in (cls.DNF, cls.YUM, cls.APT, cls.ZYPPER):
			if manager.value in tools:
				return manager
		return None

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


@dataclass(frozen=True)
class TabFacts:
	"""The bound tab as the API lists it. `protocol` is the saved session's protocol tag (`Ssh`, `Telnet` ...), None when the
	tab was opened without a saved session or the session is gone."""

	tab: int
	exists: bool
	kind: str = ""
	state: str = ""
	session: str | None = None
	protocol: str | None = None

	def problem(self, *, mutating: bool) -> str | None:
		"""Why the run must not use this tab, or None. Only a friendly early check: the app enforces the binding."""
		if not self.exists:
			return f"tab {self.tab} is closed"
		if self.kind != "terminal":
			return f"tab {self.tab} is not a terminal tab"
		if self.state != "connected":
			return f"tab {self.tab} is not connected ({self.state or 'unknown state'})"
		if self.protocol is None:
			if mutating:
				return f"tab {self.tab} was not opened from a saved SSH session, so it cannot be checked to be SSH; open the host from a saved SSH session"
			return None
		if self.protocol != SSH_PROTOCOL:
			return f"tab {self.tab} is a {TerminalText.preview(self.protocol)} session, not SSH"
		return None

	def same_target(self, other: "TabFacts") -> bool:
		"""Whether `other` is still the same tab showing the same saved session."""
		return (self.tab, self.session, self.protocol) == (other.tab, other.session, other.protocol)


@dataclass(frozen=True)
class HostFacts:
	"""What the probe found on the host."""

	family: DistroFamily
	distro_id: str
	id_like: tuple[str, ...]
	version_id: str
	pretty_name: str
	uid: int | None
	user: str
	tools: frozenset[str] = field(default_factory=frozenset)
	package_manager: PackageManager | None = None
	kernel: str = ""
	arch: str = ""
	shell: str = ""

	@property
	def is_root(self) -> bool:
		return self.uid == 0

	def has(self, tool: str) -> bool:
		"""Whether `command -v` found `tool` (one of sudo, dnf5, dnf, yum, apt-get, zypper, systemctl, docker, podman)."""
		return tool in self.tools

	def shell_problem(self, *, mutating: bool) -> str | None:
		"""Why the tab's shell cannot run the commands, or None. An unknown name only stops a mutating task."""
		if self.shell in POSIX_SHELLS:
			return None
		if not self.shell:
			return "cannot tell which shell the tab runs; built-in scripts need a POSIX shell such as sh, bash or zsh" if mutating else None
		return f"the tab runs `{TerminalText.preview(self.shell)}`, not a POSIX shell; built-in scripts need sh, bash, zsh, ksh or dash at the prompt"

	@classmethod
	def parse(cls, output: str) -> "HostFacts":
		"""Reads the sectioned output of the probe script."""
		sections = cls.__sections(output)
		release = cls.__os_release(sections.get("os-release", []))
		distro_id = release.get("ID", "").lower()
		id_like = tuple(name.lower() for name in release.get("ID_LIKE", "").split())
		tools = frozenset(line.strip() for line in sections.get("tools", []) if line.strip())
		uid_text = cls.__first(sections, "uid")
		shell = cls.__first(sections, "shell").rsplit("/", 1)[-1].lstrip("-")
		return cls(
			family=DistroFamily.from_os_release(distro_id, id_like),
			distro_id=distro_id,
			id_like=id_like,
			version_id=release.get("VERSION_ID", ""),
			pretty_name=release.get("PRETTY_NAME", ""),
			uid=int(uid_text) if uid_text.isdigit() else None,
			user=cls.__first(sections, "user"),
			tools=tools,
			package_manager=PackageManager.detect(tools, cls.__first(sections, "dnf")),
			kernel=cls.__first(sections, "kernel"),
			arch=cls.__first(sections, "arch"),
			shell=shell,
		)

	@staticmethod
	def __sections(output: str) -> dict[str, list[str]]:
		sections: dict[str, list[str]] = {}
		current: list[str] | None = None
		for raw in output.splitlines():
			line = raw.rstrip("\r")
			if line.startswith("@@") and line[2:] and " " not in line:
				current = sections.setdefault(line[2:], [])
			elif current is not None:
				current.append(line)
		return sections

	@staticmethod
	def __os_release(lines: list[str]) -> dict[str, str]:
		release: dict[str, str] = {}
		for line in lines:
			key, sep, value = line.partition("=")
			if not sep or not key.isidentifier():
				continue
			try:
				words = shlex.split(value)
			except ValueError:
				continue
			release[key] = words[0] if words else ""
		return release

	@staticmethod
	def __first(sections: dict[str, list[str]], name: str) -> str:
		for line in sections.get(name, []):
			if line.strip():
				return TerminalText.clean(line.strip(), 200)
		return ""


class HostProbe:
	"""One read-only batch that learns the distribution, the user, the tools, the kernel and the tab's shell."""

	@staticmethod
	def command() -> Command:
		# The shell name is the command name of the parent of `sh`, which is the tab's interactive shell.
		return Command.sh(
			"echo @@os-release; cat /etc/os-release 2>/dev/null; echo; echo @@uid; id -u; echo @@user; id -un; echo @@tools; "
			'for t in sudo dnf5 dnf yum apt-get zypper systemctl docker podman; do command -v "$t" >/dev/null 2>&1 && echo "$t"; done; '
			"echo @@dnf; command -v dnf >/dev/null 2>&1 && dnf --version 2>/dev/null | head -n 1; echo @@kernel; uname -r; echo @@arch; uname -m; "
			'echo @@shell; cat "/proc/$PPID/comm" 2>/dev/null || ps -o comm= -p "$PPID" 2>/dev/null; echo @@end',
			mutates=False,
			timeout_s=PROBE_TIMEOUT_S,
		)

	@classmethod
	def run(cls, remote: "Remote") -> HostFacts:
		"""Runs the probe; a shell that never answers (fish, csh, PowerShell, a network device CLI) is refused."""
		no_reply = f"no reply from the tab's shell within {PROBE_TIMEOUT_S} s; built-in scripts need a POSIX shell (sh, bash, zsh) waiting at its prompt"
		try:
			result = remote.run(cls.command())
		except TimeLimitError as error:
			raise RefusedError(no_reply) from error
		if result.timed_out:
			raise RefusedError(no_reply)
		if "@@end" not in (line.strip() for line in result.output.splitlines()):
			raise RefusedError("the host probe printed no complete answer; built-in scripts need a POSIX shell at the prompt of a Linux host")
		return HostFacts.parse(result.output)


# endregion
