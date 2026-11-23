"""What the Active Directory join and leave scripts share: the files the join writes and the leave recognises, the readers of `realm`
and `authselect` output, and the realm password prompt."""

# region Imports

# Python native packages
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

# Local packages
from .command import Command
from .errors import StepFailedError
from .output import tail
from .validators import ValidatorKind, Validators

if TYPE_CHECKING:
	from .protocols import CommandResult
	from .task import TaskContext

# endregion

# region Globals

MANAGED_HEADER = "# managed by transitus"
DROP_IN = "/etc/sssd/conf.d/50-transitus.conf"
SUDOERS = "/etc/sudoers.d/transitus-ad"
AUTHSELECT_RECORD = "authselect-before-join.txt"
# What `ManagedFiles.read_command` prints for a file that does not exist.
ABSENT = "@@absent"
# realm(8) asks `Password for <user>: ` on its own line; anchored so the echo of the command line never matches.
REALM_PASSWORD_PROMPT_REGEX = r"^Password for [^\s:]+: ?$"

# endregion

__all__ = [
	"ABSENT",
	"AUTHSELECT_RECORD",
	"DROP_IN",
	"MANAGED_HEADER",
	"REALM_PASSWORD_PROMPT_REGEX",
	"SUDOERS",
	"AuthselectState",
	"ManagedFiles",
	"RealmEntry",
	"RealmList",
]


# region Classes


class ManagedFiles:
	"""Reading root-only files and recognising the ones transitus wrote: the first line is `MANAGED_HEADER`."""

	@staticmethod
	def read_command(path: str) -> Command:
		return Command.sh('if [ -e "$1" ]; then cat "$1"; else echo @@absent; fi', path, mutates=False, needs_root=True)

	@staticmethod
	def text(result: "CommandResult", path: str | None = None) -> str | None:
		"""The content `read_command` printed, or None for a missing file."""
		if not result.ok:
			raise StepFailedError(f"reading {path or 'a file'} as root failed (exit {result.exit_code}): {tail(result.output)}")
		text = result.output.rstrip("\n")
		return None if text == ABSENT else text

	@classmethod
	def read(cls, ctx: "TaskContext", path: str) -> str | None:
		return cls.text(ctx.run(cls.read_command(path)), path)

	@staticmethod
	def is_managed(text: str | None) -> bool:
		"""Whether the file exists and transitus wrote it; an absent file is not managed (there is nothing to remove)."""
		return text is not None and text.splitlines()[:1] == [MANAGED_HEADER]

	@classmethod
	def may_write(cls, text: str | None) -> bool:
		"""Whether the join may write the file: it is absent or transitus wrote it."""
		return text is None or cls.is_managed(text)


@dataclass(frozen=True)
class RealmEntry:
	"""One realm of `realm list` or `realm discover`: its name line and the `key: value` lines under it."""

	name: str
	fields: dict[str, str] = field(default_factory=dict)

	@property
	def domain(self) -> str:
		return self.fields.get("domain-name", self.name).lower()

	@property
	def joined(self) -> bool:
		return self.fields.get("configured", "") == "kerberos-member"

	@property
	def server_software(self) -> str:
		return self.fields.get("server-software", "")

	@property
	def login_policy(self) -> str:
		return self.fields.get("login-policy", "")

	def names(self, key: str) -> frozenset[str]:
		"""A comma list such as `permitted-groups`, lower case."""
		return frozenset(name.strip().lower() for name in self.fields.get(key, "").split(",") if name.strip())


class RealmList:
	"""The realms `realm list` or `realm discover` printed."""

	def __init__(self, entries: list[RealmEntry]) -> None:
		self.__entries = list(entries)

	@property
	def entries(self) -> list[RealmEntry]:
		return list(self.__entries)

	@classmethod
	def parse(cls, text: str) -> "RealmList":
		entries: list[RealmEntry] = []
		for raw in text.splitlines():
			line = raw.rstrip()
			if not line.strip():
				continue
			if not line[0].isspace():
				entries.append(RealmEntry(line.strip()))
				continue
			key, separator, value = line.strip().partition(":")
			if not separator or not entries:
				continue
			fields = entries[-1].fields
			value = value.strip()
			fields[key] = f"{fields[key]}, {value}" if key in fields and value else value
		return cls(entries)

	def find(self, domain: str) -> RealmEntry | None:
		return next((entry for entry in self.__entries if entry.domain == domain.lower()), None)

	def joined_to(self, domain: str) -> bool:
		entry = self.find(domain)
		return entry is not None and entry.joined

	def joined_domains(self) -> list[str]:
		return [entry.domain for entry in self.__entries if entry.joined]

	def other_joined(self, domain: str) -> str | None:
		"""Another domain this host is a member of, or None."""
		return next((entry.domain for entry in self.__entries if entry.joined and entry.domain != domain.lower()), None)


@dataclass(frozen=True)
class AuthselectState:
	"""What `authselect current` printed (or a transitus backup recorded): the profile and its features, or no profile when authselect does not manage PAM."""

	profile: str | None
	features: tuple[str, ...] = ()

	@classmethod
	def parse(cls, text: str) -> "AuthselectState":
		profile: str | None = None
		features: list[str] = []
		for raw in text.splitlines():
			line = raw.strip()
			if line.startswith("Profile ID:"):
				profile = line.partition(":")[2].strip() or None
			elif line.startswith("- ") and profile is not None:
				features.append(line[2:].strip())
		return cls(profile, tuple(features))

	@property
	def managed(self) -> bool:
		return self.profile is not None

	@property
	def mkhomedir(self) -> bool:
		return self.profile == "sssd" and "with-mkhomedir" in self.features

	@property
	def restorable(self) -> bool:
		"""Whether every name is plain enough to pass to `authselect select` (custom profiles are left to the admin)."""
		return self.profile is not None and all(Validators.is_valid(ValidatorKind.PACKAGE, name) for name in (self.profile, *self.features))

	def same_as(self, other: "AuthselectState") -> bool:
		return self.profile == other.profile and set(self.features) == set(other.features)

	def describe(self) -> str:
		return " ".join((self.profile or "none", *self.features))


# endregion
