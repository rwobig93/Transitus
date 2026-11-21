# Manages the access of existing local users on the host: list users with their key fingerprints, add or remove one public key, lock or unlock an account, add a user to a group.
# It never creates or deletes users, never sets or reads passwords and never touches private keys; authorized_keys gets an exact-line idempotent append only.
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Lists human accounts with lock state, groups and key fingerprints, and changes one existing user (SSH key, lock, group)"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "action"
# type = "choice"
# label = "Action"
# description = "list shows the human accounts with lock state, groups and key fingerprints; the other actions change one existing user"
# choices = ["list", "add_key", "remove_key", "lock", "unlock", "add_to_group"]
# default = "list"
# [[parameter]]
# name = "user"
# type = "string"
# label = "User"
# description = "An existing local login name; needed by every action except list (list shows all human accounts when empty)"
# pattern = "^[A-Za-z_][A-Za-z0-9_.-]{0,31}$"
# [[parameter]]
# name = "public_key"
# type = "string"
# label = "Public key (one line)"
# description = "For add_key: the content of a .pub file, one line starting with the key type (ssh-ed25519, ssh-rsa, ecdsa-sha2-*, sk-*). Never paste a private key"
# [[parameter]]
# name = "group"
# type = "string"
# label = "Group"
# description = "For add_to_group: an existing group; empty picks the admin group of the distribution (wheel or sudo). The user is appended, never replaced"
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# default = false

"""Users, SSH keys, lock state and groups (33-users-ssh-keys). Built on `transitus_sysadmin`: every value that reaches a command is validated, every
command is an argument vector, and nothing that changes the host runs before the plan is confirmed.

Safety rules: a key is one well-formed line that starts with its key type (no options, no line breaks, never a private key); the login user of
the tab is never locked and never loses the last key; removing a key of the login user needs a typed confirmation because it may be the key in
use; an existing `.ssh` folder and `authorized_keys` keep their owner, mode and SELinux context (only missing ones are created); a `.ssh` folder
or key file that leaves the home directory (a symlink) is refused, because root writes there."""

# region Imports

# Python native packages
import base64
import binascii
import re
import struct
import sys
from dataclasses import dataclass, field

# Local packages
from transitus_sysadmin import (
	CancelledError,
	Choice,
	Command,
	DistroFamily,
	ParamSpec,
	ParamType,
	Plan,
	RefusedError,
	RunReport,
	Step,
	StepFailedError,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	ValidationError,
	ValidatorKind,
	Validators,
	require_api,
)
from transitus_sysadmin.validators import TerminalText

# endregion

# region Globals

SLUG = "users-ssh-keys"
LIST = "list"
ADD_KEY = "add_key"
REMOVE_KEY = "remove_key"
LOCK = "lock"
UNLOCK = "unlock"
ADD_TO_GROUP = "add_to_group"
ACTIONS = (LIST, ADD_KEY, REMOVE_KEY, LOCK, UNLOCK, ADD_TO_GROUP)
KEY_TYPES = (
	"ssh-ed25519",
	"ssh-rsa",
	"ecdsa-sha2-nistp256",
	"ecdsa-sha2-nistp384",
	"ecdsa-sha2-nistp521",
	"sk-ssh-ed25519@openssh.com",
	"sk-ecdsa-sha2-nistp256@openssh.com",
)
# RSA 4096 is about 750 characters; with the command text this stays under the 2 KiB command line limit of `Command`.
MAX_KEY_CHARS = 1000
KEY_LINE = re.compile(r"(?P<type>[a-z0-9@.-]+) (?P<blob>[A-Za-z0-9+/]+={0,2})(?: (?P<comment>[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?))?")
FINGERPRINT_LINE = re.compile(r"(?P<bits>[0-9]+) (?P<digest>[A-Za-z0-9]+:[A-Za-z0-9+/=_-]+) (?P<comment>.*) \((?P<kind>[A-Za-z0-9-]+)\)")
SAFE_TYPE = re.compile(r"[a-z0-9@.-]{1,40}")
FIRST_HUMAN_UID = 1000
NOBODY_UID = 65534
ROOT = "root"
ROOT_HOME = "/root"
HOME_PREFIX = "/home/"
NO_LOGIN_SHELLS = ("nologin", "false")
# `passwd -S` prints `<user> <flag> ...`: L (Debian, RHEL) or LK (SUSE) is a locked password.
LOCKED_FLAGS = frozenset({"L", "LK"})
OPEN_FLAGS = frozenset({"P", "PS", "NP"})
# Groups that give root or the container daemon; adding a user there gets the danger confirmation.
PRIVILEGED_GROUPS = frozenset({"wheel", "sudo", "root", "admin", "docker", "lxd"})
SSH_DIR = ".ssh"
KEY_FILE = "authorized_keys"
# What `sshd -T` prints for `authorizedkeysfile` when nothing was changed: the file this script edits, with or without the old `authorized_keys2`.
DEFAULT_KEY_FILES = (frozenset({f"{SSH_DIR}/{KEY_FILE}"}), frozenset({f"{SSH_DIR}/{KEY_FILE}", f"{SSH_DIR}/{KEY_FILE}2"}))
BACKUP_INFIX = ".transitus-bak-"
NEW_SUFFIX = ".transitus-new"
LOCK_NOTE = "usermod -L locks the password only; key logins can continue until the keys are removed or the account is expired (`chage -E 0`)"
READ_TIMEOUT_S = 60
SHOWN_KEYS = 40

# endregion


# region Classes


class Output:
	"""Small readers of command output."""

	@staticmethod
	def tail(output: str, lines: int = 2) -> str:
		kept = [line for line in output.splitlines() if line.strip()][-lines:]
		return TerminalText.clean(" | ".join(kept), 300) or "no output"


class PublicKeyLine:
	"""One public key as the single `authorized_keys` line to add: `<type> <base64> [comment]`. The line must start with one of the key types
	(so it cannot carry `command=`, `from=` or other options), hold no line break and a blob whose own type field names the same type. A private key
	is refused at once. Nothing of a refused value is ever shown."""

	def __init__(self, text: str, key_type: str) -> None:
		self.__text = text
		self.__key_type = key_type

	@property
	def text(self) -> str:
		return self.__text

	@property
	def key_type(self) -> str:
		return self.__key_type

	@classmethod
	def parse(cls, text: str) -> "PublicKeyLine":
		upper = text.upper()
		if "-----BEGIN" in upper or "PRIVATE KEY" in upper:
			raise ValidationError("the value looks like a private key; it was refused and is not shown. Never paste a private key, give the public key (the .pub file)")
		if len(text) > MAX_KEY_CHARS:
			raise ValidationError(f"the public key line has {len(text)} characters; at most {MAX_KEY_CHARS} are accepted (RSA 4096 fits)")
		if "\n" in text or "\r" in text or TerminalText.unsafe_char(text) is not None:
			raise ValidationError("the public key must be one line without control characters")
		match = KEY_LINE.fullmatch(text)
		if match is None:
			first = text.split(" ", 1)[0]
			shown = f" (it starts with `{first}`)" if SAFE_TYPE.fullmatch(first) else ""
			raise ValidationError(f"the public key must be one line `<type> <base64 key> [comment]` that starts with its key type, without options{shown}")
		key_type = match.group("type")
		if key_type not in KEY_TYPES:
			raise ValidationError(f"key type `{key_type}` is not accepted; use one of {', '.join(KEY_TYPES)}")
		if cls.__blob_type(match.group("blob")) != key_type:
			raise ValidationError(f"the key data is not a {key_type} public key (its own type field differs)")
		return cls(text, key_type)

	@staticmethod
	def __blob_type(blob: str) -> str | None:
		"""The key type written inside the base64 blob (a 4 byte length and the type name), or None when it does not decode."""
		try:
			raw = base64.b64decode(blob, validate=True)
		except (binascii.Error, ValueError):
			return None
		if len(raw) < 4:
			return None
		(size,) = struct.unpack(">I", raw[:4])
		if size > 64 or len(raw) < 4 + size:
			return None
		return raw[4 : 4 + size].decode("ascii", "replace")


@dataclass(frozen=True)
class Fingerprint:
	"""One line of `ssh-keygen -lf`: bits, digest, comment and type. The key itself is never kept in it."""

	bits: str
	digest: str
	comment: str
	kind: str

	@classmethod
	def parse_all(cls, output: str) -> list["Fingerprint"]:
		found: list[Fingerprint] = []
		for raw in output.splitlines():
			match = FINGERPRINT_LINE.fullmatch(raw.strip())
			if match is not None:
				found.append(cls(match.group("bits"), match.group("digest"), TerminalText.clean(match.group("comment"), 80), match.group("kind")))
		return found

	def describe(self) -> str:
		return f"{self.digest} {self.kind} {self.bits} bits {self.comment}".strip()


@dataclass(frozen=True)
class Account:
	"""One line of `getent passwd`."""

	name: str
	uid: int
	gid: int
	home: str
	shell: str

	@classmethod
	def parse(cls, line: str) -> "Account | None":
		parts = line.strip().split(":")
		if len(parts) != 7 or not parts[2].isdigit() or not parts[3].isdigit() or not Validators.is_valid(ValidatorKind.USERNAME, parts[0]):
			return None
		return cls(parts[0], int(parts[2]), int(parts[3]), parts[5], parts[6])

	@property
	def human(self) -> bool:
		return self.uid == 0 or FIRST_HUMAN_UID <= self.uid < NOBODY_UID

	@property
	def interactive(self) -> bool:
		return self.shell.rsplit("/", 1)[-1] not in NO_LOGIN_SHELLS

	@property
	def home_problem(self) -> str | None:
		"""Why the home directory cannot hold the managed files, or None: it must be a plain absolute path under /home or /root."""
		try:
			Validators.abs_path(self.home)
		except ValidationError:
			return "its home directory is not a plain absolute path"
		if self.home != ROOT_HOME and not self.home.startswith(HOME_PREFIX):
			return "its home directory is not under /home or /root"
		return None

	@property
	def ssh_dir(self) -> str:
		return f"{self.home}/{SSH_DIR}"

	@property
	def key_file(self) -> str:
		return f"{self.ssh_dir}/{KEY_FILE}"

	@classmethod
	def parse_all(cls, output: str) -> list["Account"]:
		return [account for account in (cls.parse(line) for line in output.splitlines()) if account is not None]


@dataclass
class AccountState:
	"""What the read-only probe found about one account."""

	account: Account
	locked: bool | None = None
	groups: tuple[str, ...] = ()
	primary_group: str = ""
	home_exists: bool = False
	ssh_dir: bool = False
	key_file: bool = False
	fingerprints: list[Fingerprint] = field(default_factory=list)
	key_note: str = ""

	@property
	def lock_text(self) -> str:
		return "unknown" if self.locked is None else ("locked" if self.locked else "open")


@dataclass(frozen=True)
class KeyFileSetting:
	"""The `authorizedkeysfile` sshd reads for one user, as `sshd -T` reports it (no token is expanded)."""

	files: tuple[str, ...]

	@classmethod
	def parse(cls, output: str) -> "KeyFileSetting | None":
		for line in output.splitlines():
			name, _, values = line.strip().partition(" ")
			if name.lower() == "authorizedkeysfile" and values.split():
				return cls(tuple(values.split()))
		return None

	@property
	def uses_default_files(self) -> bool:
		return frozenset(self.files) in DEFAULT_KEY_FILES

	def shown(self) -> str:
		return TerminalText.clean(" ".join(self.files), 200)


@dataclass(frozen=True)
class KeyLine:
	"""A key line of `authorized_keys` with its file line number and fingerprint (the text stays in memory, it is never printed)."""

	number: int
	text: str
	fingerprint: Fingerprint


class HostReader:
	"""The read-only commands of the script. Files under the home directories are read as root."""

	def __init__(self, ctx: TaskContext) -> None:
		self.__ctx = ctx

	def accounts(self) -> list[Account]:
		"""Human accounts: root and uid 1000 or more (not nobody) with a login shell."""
		result = self.__ctx.run(Command.argv("getent", "passwd", mutates=False, timeout_s=READ_TIMEOUT_S))
		if not result.ok:
			raise StepFailedError(f"`getent passwd` failed (exit {result.exit_code}): {Output.tail(result.output)}")
		return [account for account in Account.parse_all(result.output) if account.human and account.interactive]

	def target(self, user: str) -> Account:
		"""The existing human account `user`; refused for a missing or a system account."""
		result = self.__ctx.run(Command.argv("getent", "passwd", user, mutates=False, timeout_s=READ_TIMEOUT_S))
		accounts = [account for account in Account.parse_all(result.output) if account.name == user] if result.ok else []
		if not accounts:
			raise RefusedError(f"user `{user}` does not exist on this host; this script never creates users")
		if not accounts[0].human:
			raise RefusedError(f"`{user}` is a system account (uid {accounts[0].uid}); this script manages root and uid {FIRST_HUMAN_UID} or more only")
		return accounts[0]

	def key_file_setting(self, name: str) -> KeyFileSetting | None:
		"""What sshd reads for `name`, or None when `sshd -T` is missing or fails (then the standard file is assumed)."""
		result = self.__ctx.run(Command.argv("sshd", "-T", "-C", f"user={name},host=localhost,addr=127.0.0.1", mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S))
		return KeyFileSetting.parse(result.output) if result.ok else None

	def state(self, account: Account, *, files: bool, key_actions: bool = False) -> AccountState:
		state = AccountState(account)
		locked = self.__ctx.run(Command.argv("passwd", "-S", account.name, mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S))
		fields = locked.output.split()
		if locked.ok and len(fields) >= 2 and fields[0] == account.name:
			state.locked = True if fields[1] in LOCKED_FLAGS else (False if fields[1] in OPEN_FLAGS else None)
		groups = self.__ctx.run(Command.argv("id", "-nG", account.name, mutates=False, timeout_s=READ_TIMEOUT_S))
		state.groups = tuple(groups.output.split()) if groups.ok else ()
		if key_actions:
			primary = self.__ctx.run(Command.argv("id", "-gn", account.name, mutates=False, timeout_s=READ_TIMEOUT_S))
			state.primary_group = primary.output.strip() if primary.ok else ""
		if files and account.home_problem is None:
			state.home_exists = self.__exists("-d", account.home)
			state.ssh_dir = state.home_exists and self.__exists("-d", account.ssh_dir)
			state.key_file = state.ssh_dir and self.__exists("-f", account.key_file)
			if state.key_file:
				state.fingerprints, state.key_note = self.fingerprints(account.key_file)
		return state

	def fingerprints(self, path: str) -> tuple[list[Fingerprint], str]:
		"""The fingerprints of the keys in `path` and a note when ssh-keygen could not read it (an empty file has none)."""
		result = self.__ctx.run(Command.argv("ssh-keygen", "-lf", path, mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S))
		if result.ok:
			return Fingerprint.parse_all(result.output), ""
		return [], f"ssh-keygen could not read the file: {Output.tail(result.output, 1)}"

	def key_lines(self, account: Account, state: AccountState) -> list[KeyLine]:
		"""The key lines of the account's file paired with their fingerprints; refused when the two cannot be paired one to one."""
		result = self.__ctx.run(Command.argv("cat", account.key_file, mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S))
		if not result.ok:
			raise StepFailedError(f"reading {account.key_file} failed (exit {result.exit_code}): {Output.tail(result.output)}")
		numbered = [(number, line) for number, line in enumerate(result.output.splitlines(), 1) if line.strip() and not line.lstrip().startswith("#")]
		if len(numbered) != len(state.fingerprints):
			raise RefusedError(f"{account.key_file} holds {len(numbered)} key line(s) but ssh-keygen read {len(state.fingerprints)}; edit the file by hand")
		return [KeyLine(number, line, fingerprint) for (number, line), fingerprint in zip(numbered, state.fingerprints, strict=True)]

	def fingerprint_of(self, key: PublicKeyLine) -> Fingerprint:
		"""Asks the host's ssh-keygen to read the key; refused when it does not."""
		result = self.__ctx.run(Command.sh('printf "%s\\n" "$1" | ssh-keygen -lf -', key.text, mutates=False, timeout_s=READ_TIMEOUT_S))
		found = Fingerprint.parse_all(result.output)
		if not result.ok or len(found) != 1:
			raise RefusedError("ssh-keygen on the host does not accept the public key: " + Output.tail(result.output.replace(key.text, "<key>"), 1))
		return found[0]

	def group_exists(self, name: str) -> bool:
		result = self.__ctx.run(Command.argv("getent", "group", name, mutates=False, timeout_s=READ_TIMEOUT_S))
		return result.ok and bool(result.output.strip())

	def selinux_enforcing(self) -> bool:
		"""Whether SELinux enforces and `restorecon` exists, so a created key file gets its label."""
		mode = self.__ctx.run(Command.argv("getenforce", mutates=False, timeout_s=READ_TIMEOUT_S))
		if not (mode.ok and mode.output.strip() == "Enforcing"):
			return False
		return self.__ctx.run(Command.sh('command -v "$1"', "restorecon", mutates=False, timeout_s=READ_TIMEOUT_S)).ok

	def stamp(self) -> str:
		result = self.__ctx.run(Command.argv("date", "+%Y%m%d-%H%M%S", mutates=False, timeout_s=READ_TIMEOUT_S))
		stamp = result.output.strip()
		if not result.ok or re.fullmatch(r"[0-9]{8}-[0-9]{6}", stamp) is None:
			raise StepFailedError("could not read the date of the host for the backup name")
		return stamp

	def stays_inside_home(self, account: Account, state: AccountState) -> str | None:
		"""Why root must not write under this home, or None. A `.ssh` folder or key file whose real path is outside the home is a symlink the
		user could aim at a system file."""
		home = self.__real(account.home)
		if home is None:
			return f"the real path of {account.home} cannot be read"
		if not state.ssh_dir:
			return None
		ssh_dir = self.__real(account.ssh_dir)
		if ssh_dir != f"{home}/{SSH_DIR}":
			return f"{account.ssh_dir} is not a plain folder inside the home directory (it resolves to {TerminalText.preview(ssh_dir or '?')})"
		if state.key_file and self.__real(account.key_file) != f"{ssh_dir}/{KEY_FILE}":
			return f"{account.key_file} is a symlink or leaves the .ssh folder"
		return None

	def __real(self, path: str) -> str | None:
		result = self.__ctx.run(Command.argv("readlink", "-f", "--", path, mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S))
		lines = [line.strip() for line in result.output.splitlines() if line.strip()]
		return lines[-1] if result.ok and lines else None

	def __exists(self, flag: str, path: str) -> bool:
		result = self.__ctx.run(Command.argv("test", flag, path, mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S))
		if result.ok:
			return True
		if result.exit_code == 1:
			return False
		raise StepFailedError(f"`test {flag}` on {path} failed (exit {result.exit_code}): {Output.tail(result.output)}")


class AddKeyStep(Step):
	"""Appends one public key line. A missing `.ssh` folder (700) and key file (600) are created for the user; existing ones are only appended to,
	so their owner, mode and SELinux context stay."""

	title = "Add the public key to authorized_keys"
	undo_hint = "run this script with remove_key"

	def __init__(self, state: AccountState, key: PublicKeyLine, fingerprint: Fingerprint, reader: HostReader, *, selinux: bool) -> None:
		self.state = state
		self.key = key
		self.fingerprint = fingerprint
		self.selinux = selinux
		self.__reader = reader

	def check(self, ctx: TaskContext) -> bool:
		if not self.state.key_file:
			return False
		result = ctx.run(Command.argv("grep", "-qxF", "--", self.key.text, self.state.account.key_file, mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S))
		if result.exit_code == 1:
			return False
		if not result.ok:
			raise StepFailedError(f"`grep` on {self.state.account.key_file} failed (exit {result.exit_code}): {Output.tail(result.output)}")
		return True

	def commands(self) -> list[Command]:
		account = self.state.account
		owner = ("-o", account.name, "-g", self.state.primary_group)
		commands: list[Command] = []
		if not self.state.ssh_dir:
			commands.append(Command.argv("install", "-d", "-m", "700", *owner, account.ssh_dir, mutates=True, needs_root=True))
		if not self.state.key_file:
			commands.append(Command.argv("install", "-m", "600", *owner, "/dev/null", account.key_file, mutates=True, needs_root=True))
		# Appends one line; a last line without a line break first gets one, so two keys never end up on one line.
		commands.append(
			Command.sh(
				'if [ -s "$2" ] && [ -n "$(tail -c 1 "$2")" ]; then printf "\\n" >> "$2"; fi; printf "%s\\n" "$1" >> "$2"',
				self.key.text,
				account.key_file,
				mutates=True,
				needs_root=True,
			)
		)
		if not self.state.key_file:
			commands.append(Command.argv("chmod", "600", account.key_file, mutates=True, needs_root=True))
		if self.selinux:
			commands.append(Command.argv("restorecon", "-R", account.ssh_dir, mutates=True, needs_root=True))
		return commands

	def apply(self, ctx: TaskContext) -> list[Command]:
		return self.commands()

	def verify(self, ctx: TaskContext) -> bool:
		found, _ = self.__reader.fingerprints(self.state.account.key_file)
		return any(fingerprint.digest == self.fingerprint.digest for fingerprint in found)

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.state.account.name} accepts {self.fingerprint.digest}"


class RemoveKeyStep(Step):
	"""Removes the exact chosen line (and any identical duplicate) after a backup. The login user's own keys need a typed confirmation, because the
	key in use may be among them."""

	title = "Remove the public key from authorized_keys"

	def __init__(self, state: AccountState, chosen: KeyLine, stamp: str, reader: HostReader, *, own: bool) -> None:
		self.state = state
		self.chosen = chosen
		self.stamp = stamp
		self.own = own
		self.destructive = own
		self.backup = f"{state.account.key_file}{BACKUP_INFIX}{stamp}"
		self.undo_hint = f"copy {self.backup} back over {state.account.key_file}"
		self.__reader = reader

	def commands(self) -> list[Command]:
		file = self.state.account.key_file
		# Removes every line equal to "$1" from "$2": the new file starts as a full copy (owner, mode, SELinux context), is rewritten in place and renamed over.
		replace = Command.sh(
			'umask 077; cp --preserve=all "$2" "$3" || { rm -f "$3"; exit 1; }; grep -vxF -- "$1" "$2" > "$3"; s=$?; if [ "$s" -gt 1 ] || ! mv -f "$3" "$2"; then rm -f "$3"; exit 1; fi',
			self.chosen.text,
			file,
			file + NEW_SUFFIX,
			mutates=True,
			needs_root=True,
		)
		return [Command.argv("cp", "-p", file, self.backup, mutates=True, needs_root=True), replace]

	def apply(self, ctx: TaskContext) -> list[Command]:
		return self.commands()

	def verify(self, ctx: TaskContext) -> bool:
		found, _ = self.__reader.fingerprints(self.state.account.key_file)
		return all(fingerprint.digest != self.chosen.fingerprint.digest for fingerprint in found)

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.state.account.name} no longer accepts {self.chosen.fingerprint.digest} (backup {self.backup})"

	def confirm_phrase(self, ctx: TaskContext) -> str:
		return f"REMOVE MY OWN KEY {self.state.account.name}" if self.own else ""


class LockStep(Step):
	"""`usermod -L` or `-U`: locks or unlocks the password of one account."""

	def __init__(self, state: AccountState, reader: HostReader, *, lock: bool) -> None:
		self.state = state
		self.lock = lock
		self.title = "Lock the account" if lock else "Unlock the account"
		self.undo_hint = "run this script with unlock" if lock else "run this script with lock"
		self.__reader = reader

	def check(self, ctx: TaskContext) -> bool:
		return self.state.locked is self.lock

	def commands(self) -> list[Command]:
		return [Command.argv("usermod", "-L" if self.lock else "-U", self.state.account.name, mutates=True, needs_root=True)]

	def apply(self, ctx: TaskContext) -> list[Command]:
		return self.commands()

	def verify(self, ctx: TaskContext) -> bool:
		return self.__reader.state(self.state.account, files=False).locked is self.lock

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.state.account.name} is {'locked' if self.lock else 'unlocked'}"


class GroupStep(Step):
	"""`usermod -aG`: appends the group to the user's supplementary groups; it never replaces them."""

	def __init__(self, state: AccountState, group: str, reader: HostReader) -> None:
		self.state = state
		self.group = group
		self.title = f"Add the user to the group {group}"
		self.undo_hint = f"gpasswd -d {state.account.name} {group}"
		self.__reader = reader

	def check(self, ctx: TaskContext) -> bool:
		return self.group in self.state.groups

	def commands(self) -> list[Command]:
		return [Command.argv("usermod", "-aG", self.group, self.state.account.name, mutates=True, needs_root=True)]

	def apply(self, ctx: TaskContext) -> list[Command]:
		return self.commands()

	def verify(self, ctx: TaskContext) -> bool:
		return self.group in self.__reader.state(self.state.account, files=False).groups

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.state.account.name} is a member of {self.group}"


class KeysPlan(Plan):
	"""A plan whose confirmation carries the danger flag when a step removes access or grants privilege."""

	def __init__(self, steps: list[Step], *, notes: list[str], danger: bool) -> None:
		super().__init__(steps, notes=notes)
		self.__danger = danger

	@property
	def destructive(self) -> bool:
		return self.__danger or super().destructive


class UsersKeysTask(SysadminTask):
	"""List accounts, or change one existing account: key, lock state or group."""

	slug = SLUG
	title = "Users: SSH keys, lock state and groups"
	mutating = True
	supported_families = frozenset({DistroFamily.RHEL, DistroFamily.DEBIAN, DistroFamily.SUSE})
	probe_needs_root = True

	def __init__(self) -> None:
		self.__action = LIST
		self.__reader: HostReader | None = None
		self.__states: list[AccountState] = []
		self.__key: PublicKeyLine | None = None
		self.__fingerprint: Fingerprint | None = None
		self.__group = ""
		self.__selinux = False
		self.__lines: list[KeyLine] = []
		self.__stamp = ""
		self.__key_setting: KeyFileSetting | None = None
		self.__listed_settings: dict[str, KeyFileSetting] = {}

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("action", ParamType.CHOICE, default=LIST, choices=ACTIONS),
			ParamSpec("user", kind=ValidatorKind.USERNAME),
			ParamSpec("public_key"),
			ParamSpec("group", kind=ValidatorKind.GROUP),
		]

	def probe(self, ctx: TaskContext) -> None:
		params = ctx.params
		action = params.require_text("action")
		self.__action = action
		user = params.text("user")
		if action != LIST and user is None:
			raise ValidationError(f"parameter `user` is required for `{action}`")
		if action == ADD_KEY:
			text = params.text("public_key")
			if text is None:
				raise ValidationError("parameter `public_key` is required for `add_key`")
			self.__key = PublicKeyLine.parse(text)
		login = ctx.facts.user
		if action == LOCK and user is not None:
			self.__refuse_lock(user, login)
		reader = HostReader(ctx)
		self.__reader = reader
		if action == LIST:
			accounts = [reader.target(user)] if user is not None else reader.accounts()
			self.__states = [reader.state(account, files=True) for account in accounts]
			settings = {account.name: reader.key_file_setting(account.name) for account in accounts}
			self.__listed_settings = {name: setting for name, setting in settings.items() if setting is not None and not setting.uses_default_files}
			return
		assert user is not None
		account = reader.target(user)
		key_actions = action in (ADD_KEY, REMOVE_KEY)
		if key_actions:
			self.__probe_key_account(ctx, reader, account, login)
			return
		state = reader.state(account, files=False)
		self.__states = [state]
		if action == ADD_TO_GROUP:
			self.__group = self.__resolve_group(ctx, reader, params.text("group"))

	def build_plan(self, ctx: TaskContext) -> Plan:
		reader = self.__require_reader()
		if self.__action == LIST:
			self.__show_list(ctx)
			return Plan([])
		state = self.__states[0]
		account = state.account
		ctx.out(f"Account {account.name}: uid {account.uid}, home {account.home}, shell {account.shell}, password {state.lock_text}, groups {', '.join(state.groups) or 'none'}")
		if self.__action == ADD_KEY:
			return self.__plan_add_key(ctx, reader, state)
		if self.__action == REMOVE_KEY:
			return self.__plan_remove_key(ctx, reader, state)
		if self.__action in (LOCK, UNLOCK):
			lock = LockStep(state, reader, lock=self.__action == LOCK)
			notes = ["Command: " + command.display() for command in lock.commands()]
			return KeysPlan([lock], notes=[*notes, LOCK_NOTE] if lock.lock else notes, danger=lock.lock)
		group = GroupStep(state, self.__group, reader)
		privileged = self.__group in PRIVILEGED_GROUPS
		notes = ["Command: " + command.display() for command in group.commands()]
		return KeysPlan([group], notes=[*notes, f"the group {self.__group} grants administrative rights"] if privileged else notes, danger=privileged)

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		if report.outcome != "applied" or self.__reader is None or not self.__states:
			return
		ctx.progress(None, "Reading the account after the change")
		table = Table(["User", "Password", "Groups", "Keys"])
		key_action = self.__action in (ADD_KEY, REMOVE_KEY)
		for before in self.__states:
			after = self.__reader.state(before.account, files=key_action)
			keys = str(len(after.fingerprints)) if key_action else "-"
			table.add(after.account.name, after.lock_text, " ".join(after.groups), keys)
		report.add_row("Action", self.__action)
		report.add_row("Users", len(self.__states))
		report.add_section("After the change", table.render(), monospace=True)
		report.notes.append(f"After the change:\n{table.render()}")
		if self.__action == LOCK:
			report.result_note(LOCK_NOTE)
		if self.__action == REMOVE_KEY:
			report.next_actions.append("log in as the user in a second SSH session to check that the remaining keys work")
		if self.__action == ADD_KEY:
			unread = "" if self.__key_setting is not None else "; sshd_config (AuthorizedKeysFile) was not read, the standard ~/.ssh/authorized_keys was used"
			report.next_actions.append(f"check the login with the new key{unread}")

	def __probe_key_account(self, ctx: TaskContext, reader: HostReader, account: Account, login: str) -> None:
		problem = account.home_problem
		if problem is not None:
			raise RefusedError(f"cannot manage keys of `{account.name}`: {problem}")
		state = reader.state(account, files=True, key_actions=True)
		if not state.home_exists:
			raise RefusedError(f"the home directory {account.home} of `{account.name}` does not exist")
		problem = reader.stays_inside_home(account, state)
		if problem is not None:
			raise RefusedError(f"refused: {problem}; root would write through it")
		setting = reader.key_file_setting(account.name)
		if setting is not None and not setting.uses_default_files:
			raise RefusedError(f"sshd reads {setting.shown()} for `{account.name}`, not ~/{SSH_DIR}/{KEY_FILE}; edit that file by hand")
		self.__key_setting = setting
		if not account.interactive:
			ctx.out(f"Note: `{account.name}` has the shell {account.shell}, so it cannot log in with a key")
		self.__states = [state]
		if self.__action == ADD_KEY:
			assert self.__key is not None
			self.__fingerprint = reader.fingerprint_of(self.__key)
			self.__selinux = reader.selinux_enforcing()
			if not state.primary_group or not Validators.is_valid(ValidatorKind.GROUP, state.primary_group):
				raise RefusedError(f"the primary group of `{account.name}` could not be read")
			return
		if not state.key_file:
			raise RefusedError(f"`{account.name}` has no {account.key_file}; there is no key to remove")
		if not state.fingerprints:
			raise RefusedError(f"{account.key_file} holds no key that ssh-keygen can read ({state.key_note or 'no keys'}); there is no key to remove")
		if account.name == login and len(state.fingerprints) <= 1:
			raise RefusedError(f"refused: this is the last key of `{login}`, the account this tab is logged in with; removing it could lock you out")
		self.__lines = reader.key_lines(account, state)
		self.__stamp = reader.stamp()

	def __plan_add_key(self, ctx: TaskContext, reader: HostReader, state: AccountState) -> Plan:
		assert self.__key is not None and self.__fingerprint is not None
		fingerprint = self.__fingerprint
		ctx.out(f"Key to add: {fingerprint.describe()}")
		self.__list_keys(ctx, "Keys now in " + state.account.key_file, state.fingerprints)
		step = AddKeyStep(state, self.__key, fingerprint, reader, selinux=self.__selinux)
		notes: list[str] = []
		# The exact line being there already is "done", not a second copy under another comment.
		if any(known.digest == fingerprint.digest for known in state.fingerprints) and not step.check(ctx):
			notes.append("the same key is already in the file as another line (another comment or options); adding this exact line puts it there again")
		if state.key_note:
			notes.append(state.key_note)
		if not state.ssh_dir:
			notes.append(f"{state.account.ssh_dir} does not exist and is created (700, owner {state.account.name})")
		if self.__selinux:
			notes.append("SELinux enforces: restorecon -R relabels the .ssh folder afterwards")
		notes += ["Command: " + self.__shown(command, self.__key.text, fingerprint) for command in step.commands()]
		return KeysPlan([step], notes=notes, danger=False)

	def __plan_remove_key(self, ctx: TaskContext, reader: HostReader, state: AccountState) -> Plan:
		account = state.account
		self.__list_keys(ctx, "Keys now in " + account.key_file, state.fingerprints)
		options = [Choice(str(index), f"line {line.number}: {line.fingerprint.describe()}") for index, line in enumerate(self.__lines)]
		answer = ctx.ui.select(f"Remove which key of {account.name}?", options, title=self.title)
		if answer is None:
			raise CancelledError("no key was chosen")
		chosen = self.__lines[int(answer)]
		ctx.out(f"Key to remove: line {chosen.number}, {chosen.fingerprint.describe()}")
		step = RemoveKeyStep(state, chosen, self.__stamp, reader, own=account.name == ctx.facts.user)
		notes = ["Command: " + self.__shown(command, chosen.text, chosen.fingerprint) for command in step.commands()]
		notes.append("Every line equal to the chosen one is removed; the backup next to the file restores it")
		if step.own:
			notes.append(f"{account.name} is the login user of this tab: the key in use may be the one removed, so a typed confirmation follows")
		return KeysPlan([step], notes=notes, danger=True)

	def __resolve_group(self, ctx: TaskContext, reader: HostReader, given: str | None) -> str:
		if given is not None:
			if not reader.group_exists(given):
				raise RefusedError(f"the group `{given}` does not exist on this host")
			return given
		order = ("sudo", "wheel") if ctx.facts.family is DistroFamily.DEBIAN else ("wheel", "sudo")
		for name in order:
			if reader.group_exists(name):
				ctx.out(f"Admin group of this host: {name}")
				return name
		raise RefusedError("neither the group wheel nor sudo exists; name the group in the `group` parameter")

	@staticmethod
	def __refuse_lock(user: str, login: str) -> None:
		if user == ROOT:
			raise RefusedError("refused: `root` is never locked by this script")
		if not login or user == login:
			raise RefusedError("refused: the account this tab is logged in with is never locked (that would lock you out)")

	def __show_list(self, ctx: TaskContext) -> None:
		table = Table(["User", "UID", "Home", "Shell", "Password", "Groups", "Keys"])
		for state in self.__states:
			account = state.account
			keys = str(len(state.fingerprints)) if state.key_file else ("no file" if account.home_problem is None else "n/a")
			table.add(account.name, account.uid, account.home, account.shell, state.lock_text, " ".join(state.groups), keys)
		ctx.out(f"Human accounts ({len(self.__states)}):\n{table.render()}")
		for state in self.__states:
			if state.fingerprints:
				self.__list_keys(ctx, f"Keys of {state.account.name}", state.fingerprints)
			if state.key_note:
				ctx.out(f"Note: {state.account.name}: {state.key_note}")
			setting = self.__listed_settings.get(state.account.name)
			if setting is not None:
				ctx.out(f"Note: {state.account.name}: sshd reads {setting.shown()}, not ~/{SSH_DIR}/{KEY_FILE}; the keys above are in the standard file")
		ctx.out("Nothing was changed: key bodies are never printed, only fingerprints")

	@staticmethod
	def __list_keys(ctx: TaskContext, title: str, fingerprints: list[Fingerprint]) -> None:
		shown = [TerminalText.clean(fingerprint.describe(), 200) for fingerprint in fingerprints[:SHOWN_KEYS]]
		more = [f"... and {len(fingerprints) - SHOWN_KEYS} more"] if len(fingerprints) > SHOWN_KEYS else []
		ctx.out("\n".join([f"{title}: {len(fingerprints)}", *("  " + line for line in [*shown, *more])]))

	@staticmethod
	def __shown(command: Command, line: str, fingerprint: Fingerprint) -> str:
		"""The command as text with the key line replaced by its fingerprint."""
		return command.display().replace(line, f"<key {fingerprint.digest}>")

	def __require_reader(self) -> HostReader:
		if self.__reader is None:
			raise StepFailedError("the plan was built before the probe")
		return self.__reader


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(UsersKeysTask()))


# endregion

if __name__ == "__main__":
	main()
