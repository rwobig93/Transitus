"""Allowlist checks for every value that ends up in a remote command. A value that fails never reaches a `Command`."""

# region Imports

# Python native packages
import ipaddress
import re
import unicodedata
from enum import Enum
from typing import ClassVar

# Local packages
from .errors import ValidationError

# endregion

# region Globals

# Unicode categories that must never be typed into a terminal tab: controls (Enter, Ctrl-C, Escape, Tab ...),
# invisible format characters (bidi overrides) and line or paragraph separators.
UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
PREVIEW_CHARS = 60

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_PATH_PART = r"[A-Za-z0-9._@+,:=%~-]+"
_DN_VALUE = r"[A-Za-z0-9_.-]+(?: [A-Za-z0-9_.-]+)*"
_UNIT_TYPES = "service|socket|timer|target|mount|automount|path|slice|scope|swap|device"

# endregion


# region Enums


class ValidatorKind(Enum):
	"""The kinds of value `Validators.check` knows."""

	DOMAIN = "domain"
	HOSTNAME = "hostname"
	DN = "dn"
	USERNAME = "username"
	GROUP = "group"
	UNIT = "unit"
	ABS_PATH = "abs_path"
	DEVICE = "device"
	VG_LV = "vg_lv"
	SIZE = "size"
	PACKAGE = "package"
	ENDPOINT = "endpoint"
	HEX_ID = "hex_id"

	@classmethod
	def _missing_(cls, value: object) -> "ValidatorKind | None":
		if isinstance(value, str):
			for kind in cls:
				if kind.value == value.strip().lower():
					return kind
		return None

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


class TerminalText:
	"""Rules for text that is typed into a terminal tab or shown in a dialog."""

	@staticmethod
	def unsafe_char(text: str) -> str | None:
		"""The first character that must not be typed into a terminal (it would act as a key), or None."""
		for char in text:
			if unicodedata.category(char) in UNSAFE_CATEGORIES:
				return char
		return None

	@staticmethod
	def preview(text: str) -> str:
		"""`text` shortened and with every unsafe character escaped, safe to print in a message."""
		shown = text if len(text) <= PREVIEW_CHARS else text[:PREVIEW_CHARS] + "..."
		return "".join(char if unicodedata.category(char) not in UNSAFE_CATEGORIES else char.encode("unicode_escape").decode("ascii") for char in shown)

	@staticmethod
	def clean(text: str, limit: int = 4000) -> str:
		"""`text` for a dialog or a log line: unsafe characters other than newlines become spaces, cut at `limit` characters."""
		cleaned = "".join(char if char == "\n" or unicodedata.category(char) not in UNSAFE_CATEGORIES else " " for char in text)
		return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


class Validators:
	"""Allowlist regexes per kind of value. `check` raises `ValidationError` and returns the value unchanged when it passes.

	Every kind also refuses an empty value, a leading `-` (it would read as an option), `..` and any character that acts as a
	key in a terminal (newline, tab, escape, control and invisible format characters).
	"""

	__PATTERNS: ClassVar[dict[ValidatorKind, re.Pattern[str]]] = {
		ValidatorKind.DOMAIN: re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})+"),
		ValidatorKind.HOSTNAME: re.compile(rf"(?=.{{1,253}}\Z){_LABEL}(?:\.{_LABEL})*"),
		ValidatorKind.DN: re.compile(rf"(?i:CN|OU|DC|O|L|ST|C)={_DN_VALUE}(?:,(?i:CN|OU|DC|O|L|ST|C)={_DN_VALUE})*"),
		ValidatorKind.USERNAME: re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}"),
		ValidatorKind.GROUP: re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*(?: [A-Za-z0-9_.@-]+)*"),
		ValidatorKind.UNIT: re.compile(rf"[A-Za-z0-9:_.@\\-]+\.(?:{_UNIT_TYPES})"),
		ValidatorKind.ABS_PATH: re.compile(rf"/(?:{_PATH_PART}(?:/{_PATH_PART})*)?"),
		ValidatorKind.DEVICE: re.compile(r"/dev/[A-Za-z0-9][A-Za-z0-9._:+-]*(?:/[A-Za-z0-9][A-Za-z0-9._:+-]*)*"),
		ValidatorKind.VG_LV: re.compile(r"[A-Za-z0-9+_.][A-Za-z0-9+_.-]{0,126}"),
		ValidatorKind.SIZE: re.compile(r"[0-9]+(?:\.[0-9]+)?(?:B|K|M|G|T|P|KiB|MiB|GiB|TiB|PiB|kB|MB|GB|TB|PB)?"),
		ValidatorKind.PACKAGE: re.compile(r"[A-Za-z0-9_][A-Za-z0-9_+.~:-]{0,254}"),
		ValidatorKind.ENDPOINT: re.compile(r"(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):(?P<port>[0-9]{1,5})"),
		ValidatorKind.HEX_ID: re.compile(r"[0-9a-f]{12,64}"),
	}
	__MAX_LENGTH: ClassVar[dict[ValidatorKind, int]] = {
		ValidatorKind.DN: 1024,
		ValidatorKind.GROUP: 64,
		ValidatorKind.ABS_PATH: 4096,
		ValidatorKind.DEVICE: 255,
		ValidatorKind.SIZE: 32,
		ValidatorKind.ENDPOINT: 300,
	}
	__DEFAULT_MAX_LENGTH = 255

	@classmethod
	def check(cls, kind: ValidatorKind | str, value: str) -> str:
		"""`value` when it is a valid `kind`; raises `ValidationError` naming the kind otherwise."""
		kind = ValidatorKind(kind)
		if not isinstance(value, str):
			raise ValidationError(f"{kind}: expected text, got {type(value).__name__}")
		problem = cls.__problem(kind, value)
		if problem is not None:
			raise ValidationError(f"{kind}: `{TerminalText.preview(value)}` is refused ({problem})")
		return value

	@classmethod
	def is_valid(cls, kind: ValidatorKind | str, value: str) -> bool:
		"""Whether `value` passes `check`."""
		try:
			cls.check(kind, value)
		except ValidationError:
			return False
		return True

	@classmethod
	def domain(cls, value: str) -> str:
		"""A DNS domain of at least two labels, such as `corp.example.com`."""
		return cls.check(ValidatorKind.DOMAIN, value)

	@classmethod
	def hostname(cls, value: str) -> str:
		"""A host name of one or more DNS labels."""
		return cls.check(ValidatorKind.HOSTNAME, value)

	@classmethod
	def dn(cls, value: str) -> str:
		"""An LDAP distinguished name such as `OU=Linux Servers,DC=corp,DC=example,DC=com` (no escaped characters)."""
		return cls.check(ValidatorKind.DN, value)

	@classmethod
	def username(cls, value: str) -> str:
		"""A login name."""
		return cls.check(ValidatorKind.USERNAME, value)

	@classmethod
	def group(cls, value: str) -> str:
		"""A group name; single inner spaces and `@domain` are allowed for directory groups."""
		return cls.check(ValidatorKind.GROUP, value)

	@classmethod
	def unit(cls, value: str) -> str:
		"""A systemd unit name with its type suffix, such as `nginx.service`."""
		return cls.check(ValidatorKind.UNIT, value)

	@classmethod
	def abs_path(cls, value: str) -> str:
		"""An absolute path without spaces, `.` or `..` components or empty components."""
		return cls.check(ValidatorKind.ABS_PATH, value)

	@classmethod
	def device(cls, value: str) -> str:
		"""A block device path under `/dev/`."""
		return cls.check(ValidatorKind.DEVICE, value)

	@classmethod
	def vg_lv(cls, value: str) -> str:
		"""An LVM volume group or logical volume name."""
		return cls.check(ValidatorKind.VG_LV, value)

	@classmethod
	def size(cls, value: str) -> str:
		"""A size such as `20G`, `512MiB` or `200MB` (see `SizeParser` for the units)."""
		return cls.check(ValidatorKind.SIZE, value)

	@classmethod
	def package(cls, value: str) -> str:
		"""A package name, optionally with version or architecture (`kernel-core-5.14.0-427.el9.x86_64`, `curl:amd64`)."""
		return cls.check(ValidatorKind.PACKAGE, value)

	@classmethod
	def endpoint(cls, value: str) -> str:
		"""`host:port` with a host name, IPv4 address or bracketed IPv6 address and a port from 1 to 65535."""
		return cls.check(ValidatorKind.ENDPOINT, value)

	@classmethod
	def hex_id(cls, value: str) -> str:
		"""A lower-case hexadecimal id of 12 to 64 digits, such as a container id."""
		return cls.check(ValidatorKind.HEX_ID, value)

	@classmethod
	def __problem(cls, kind: ValidatorKind, value: str) -> str | None:
		if not value:
			return "empty"
		if len(value) > cls.__MAX_LENGTH.get(kind, cls.__DEFAULT_MAX_LENGTH):
			return "too long"
		if TerminalText.unsafe_char(value) is not None:
			return "control or invisible character"
		if value.startswith("-"):
			return "starts with `-`"
		if ".." in value:
			return "contains `..`"
		match = cls.__PATTERNS[kind].fullmatch(value)
		if match is None:
			return "not allowed characters or form"
		if kind in (ValidatorKind.ABS_PATH, ValidatorKind.DEVICE) and any(part == "." for part in value.split("/")):
			return "contains a `.` component"
		if kind is ValidatorKind.VG_LV and value == ".":
			return "reserved name"
		if kind is ValidatorKind.ENDPOINT:
			return cls.__endpoint_problem(match.group("host"), match.group("port"))
		return None

	@classmethod
	def __endpoint_problem(cls, host: str, port: str) -> str | None:
		if not 1 <= int(port) <= 65535:
			return "port out of range"
		if host.startswith("["):
			try:
				ipaddress.IPv6Address(host[1:-1])
			except ValueError:
				return "not an IPv6 address"
			return None
		if cls.__PATTERNS[ValidatorKind.HOSTNAME].fullmatch(host) is None:
			return "not a host name or address"
		return None


# endregion
