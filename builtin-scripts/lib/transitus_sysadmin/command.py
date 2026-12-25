"""Remote commands: one argument vector, quoted once, typed as one line into the bound tab's POSIX shell."""

# region Imports

# Python native packages
import re
import shlex
from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING

# Local packages
from .errors import ValidationError
from .validators import TerminalText, Validators

if TYPE_CHECKING:
	from .protocols import SecretRef

# endregion

# region Globals

MAX_LINE_BYTES = 2048
MAX_FILE_BYTES = 2048
DEFAULT_TIMEOUT_S = 120
# Timeouts by kind of command: a quick read of local state, a read or a service action that can touch slow storage or many objects, and a
# long scan or a directory operation. A script that needs another value names it next to its own constant, with the reason.
READ_TIMEOUT_S = 60
SLOW_TIMEOUT_S = 180
LONG_TIMEOUT_S = 300
PACKAGE_TIMEOUT_S = 1800
MAX_TIMEOUT_S = 3600
# The shell's "command not found" exit status.
NOT_FOUND = 127
DEFAULT_MAX_OUTPUT_BYTES = 256 * 1024
MAX_OUTPUT_BYTES = 8 * 1024 * 1024
# The `$0` of `Command.sh` scripts, so error messages of the inner shell name their origin.
SH_NAME = "transitus-sh"
# What `Command.as_user` puts in front of the words, around the user name: a new session, so the process has no controlling terminal to push
# input into (TIOCSTI), then `runuser -u`, which runs the program itself (login shells and account locks do not matter).
AS_USER_BEFORE = ("setsid", "-w", "runuser", "-u")
AS_USER_AFTER = "--"
# Every command starts with `command` (skips the user's aliases and shell functions) and this environment: plain C
# output, no pagers, no interactive package-manager questions.
ENV_PREFIX = ("env", "LC_ALL=C", "PAGER=cat", "SYSTEMD_PAGER=", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a")
# Debian and SUSE leave the sbin folders out of a user's PATH, so a command that is not run through sudo gets them appended (the tab's own shell expands `$PATH`).
SBIN_PATH_WORD = "PATH=$PATH:/usr/local/sbin:/usr/sbin:/sbin"
_FILE_MODE = re.compile(r"[0-7]{3,4}")

# endregion


# region Enums


class PrivilegeMode(Enum):
	"""How the run gets root on the host: already root, `sudo` with cached credentials, `sudo` with the password the user
	typed for this run, or not (yet) at all."""

	ROOT = "root"
	SUDO_CACHED = "sudo_cached"
	SUDO_PASSWORD = "sudo_password"
	NONE = "none"

	@classmethod
	def _missing_(cls, value: object) -> "PrivilegeMode":
		return cls.NONE

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


@dataclass(frozen=True)
class Command:
	"""One remote command. Build it with `Command.argv`, `Command.sh` or `Command.write_file`; every word is quoted with
	`shlex`, so a value always stays one argument.

	`mutates` marks a command that changes the host: the runner runs it only after the user confirmed the plan. `refresh`
	marks a metadata-only refresh (`apt-get update`, `dnf check-update`, `zypper -n refresh`), the one kind of command a dry
	run may run besides read-only ones; it must not be `mutates`. `needs_root` prefixes `sudo -n` unless the run is root.
	"""

	words: tuple[str, ...]
	mutates: bool
	timeout_s: int = DEFAULT_TIMEOUT_S
	needs_root: bool = False
	refresh: bool = False
	max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES
	secret: "SecretRef | None" = None
	secret_prompt: str | None = None

	def __post_init__(self) -> None:
		if not self.words:
			raise ValidationError("a command needs at least one word")
		for word in self.words:
			if not isinstance(word, str):
				raise ValidationError(f"command words must be text, got {type(word).__name__}")
			if TerminalText.unsafe_char(word) is not None:
				raise ValidationError(f"command `{TerminalText.preview(self.words[0])}`: an argument holds a control or invisible character")
		if self.refresh and self.mutates:
			raise ValidationError(f"command `{self.head}`: a refresh command cannot also be mutating")
		if not 1 <= self.timeout_s <= MAX_TIMEOUT_S:
			raise ValidationError(f"command `{self.head}`: timeout must be 1 to {MAX_TIMEOUT_S} seconds")
		if not 1 <= self.max_output_bytes <= MAX_OUTPUT_BYTES:
			raise ValidationError(f"command `{self.head}`: max_output_bytes must be 1 to {MAX_OUTPUT_BYTES}")
		if (self.secret is None) != (self.secret_prompt is None):
			raise ValidationError(f"command `{self.head}`: a secret and the prompt that asks for it go together")
		if max(len(self.render(mode).encode()) for mode in (PrivilegeMode.SUDO_CACHED, PrivilegeMode.NONE)) > MAX_LINE_BYTES:
			raise ValidationError(f"command `{self.head}`: the command line is longer than {MAX_LINE_BYTES} bytes")

	@classmethod
	def argv(
		cls,
		*parts: str,
		mutates: bool,
		timeout_s: int = DEFAULT_TIMEOUT_S,
		needs_root: bool = False,
		refresh: bool = False,
		max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
	) -> "Command":
		"""A program and its arguments, each quoted as one word."""
		return cls(tuple(parts), mutates, timeout_s, needs_root, refresh, max_output_bytes)

	@classmethod
	def sh(
		cls,
		script: str,
		*args: str,
		mutates: bool,
		timeout_s: int = DEFAULT_TIMEOUT_S,
		needs_root: bool = False,
		refresh: bool = False,
		max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
	) -> "Command":
		"""`sh -c '<script>' transitus-sh args...` for pipes and redirections. `script` must be a string literal in the
		calling code; values only ever travel as the positional arguments `"$1"`, `"$2"` ..."""
		if not script.strip():
			raise ValidationError("Command.sh needs a script")
		return cls(("sh", "-c", script, SH_NAME, *args), mutates, timeout_s, needs_root, refresh, max_output_bytes)

	@classmethod
	def write_file(cls, path: str, lines: Iterable[str], mode: str | None = None, *, needs_root: bool = True, timeout_s: int = DEFAULT_TIMEOUT_S) -> "Command":
		"""Writes `lines` to `path`: a private temporary file next to it (umask 077), then an atomic rename. A file that
		already exists keeps its owner, group, SELinux context and (without `mode`) its permissions, because the temporary
		file starts as a copy of it; a new file gets `mode` (octal, such as `0644`; default `0644`). With `mode`, the
		permissions are always set to it. At most 2 KiB of content; every line travels as one argument. Needs GNU `cp`: every
		supported family ships it and other hosts are refused by the family check."""
		Validators.abs_path(path)
		if path == "/" or path.endswith("/"):
			raise ValidationError(f"write_file: `{TerminalText.preview(path)}` is not a file path")
		if mode is not None and _FILE_MODE.fullmatch(mode) is None:
			raise ValidationError(f"write_file: mode `{TerminalText.preview(mode)}` is not an octal mode")
		content = list(lines)
		if not content:
			raise ValidationError("write_file: no content to write")
		for line in content:
			if "\n" in line or "\r" in line:
				raise ValidationError("write_file: a line holds a line break; pass each line on its own")
		if sum(len(line.encode()) + 1 for line in content) > MAX_FILE_BYTES:
			raise ValidationError(f"write_file: the content is larger than {MAX_FILE_BYTES} bytes")
		return cls.sh(
			'umask 077; t=$(mktemp "$1.transitus.XXXXXX") || exit 1; f=$1; m=$2; shift 2; '
			'{ if [ -e "$f" ]; then cp --preserve=all "$f" "$t"; elif [ -z "$m" ]; then m=0644; fi '
			'&& printf "%s\\n" "$@" > "$t" && { [ -z "$m" ] || chmod "$m" "$t"; } && mv -f "$t" "$f"; } || { rm -f "$t"; exit 1; }',
			path,
			mode or "",
			*content,
			mutates=True,
			needs_root=needs_root,
			timeout_s=timeout_s,
		)

	@classmethod
	def tool_probe(cls, name: str, *, needs_root: bool = False, timeout_s: int = DEFAULT_TIMEOUT_S) -> "Command":
		"""Looks up a program with `command -v`; the command succeeds when `name` is found."""
		return cls.sh('command -v "$1"', name, mutates=False, needs_root=needs_root, timeout_s=timeout_s)

	def with_secret(self, secret: "SecretRef", prompt: str) -> "Command":
		"""A copy that has the host type `secret` once when the last output line matches the regex `prompt`; `render` and `display` never show it."""
		return replace(self, secret=secret, secret_prompt=prompt)

	def as_user(self, name: str) -> "Command":
		"""A copy that runs as the user `name`: root starts it, so `sudoers` needs no rule for the user."""
		Validators.username(name)
		return replace(self, words=(*AS_USER_BEFORE, name, AS_USER_AFTER, *self.words), needs_root=True)

	@property
	def head(self) -> str:
		"""The program this command runs (the script's first word for `Command.sh`), safe to name in a message."""
		words = self.words
		skip = len(AS_USER_BEFORE) + 2
		if words[: len(AS_USER_BEFORE)] == AS_USER_BEFORE and len(words) > skip and words[skip - 1] == AS_USER_AFTER:
			words = words[skip:]
		program = words[0]
		if words[:2] == ("sh", "-c") and len(words) > 2:
			program = words[2].split(maxsplit=1)[0] if words[2].split() else "sh"
		return TerminalText.preview(program.rsplit("/", 1)[-1])

	def display(self) -> str:
		"""The words as one quoted line, without the `command env ...` and `sudo -n` prefix."""
		return shlex.join(self.words)

	def render(self, mode: PrivilegeMode) -> str:
		"""The line typed into the shell for a run in privilege `mode`."""
		prefix = ["command"]
		if self.needs_root and mode is not PrivilegeMode.ROOT:
			prefix += ["sudo", "-n"]
		head = shlex.join([*prefix, *ENV_PREFIX])
		if not self.needs_root and mode is not PrivilegeMode.ROOT:
			head += f' "{SBIN_PATH_WORD}"'
		return f"{head} {shlex.join(self.words)}"


# endregion
