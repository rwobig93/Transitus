"""What the user scripts share: the local accounts of the host, the public key lines and their fingerprints, and the read-only commands that
describe one account (lock state, groups, key files, containment of the home directory)."""

# region Imports

# Python native packages
import base64
import binascii
import hashlib
import re
import struct
from collections.abc import Sequence
from dataclasses import dataclass, field

# Local packages
from .batch import BatchedReads
from .command import READ_TIMEOUT_S, Command
from .errors import RefusedError, StepFailedError, ValidationError
from .output import tail
from .plan import Plan, Step
from .protocols import CommandResult
from .task import TaskContext
from .validators import TerminalText, ValidatorKind, Validators

# endregion

# region Globals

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
# A key that only names the line to remove is typed once, in a command without the text around a command run as a user: RSA 8192 fits.
MAX_NAMED_KEY_CHARS = 1600
KEY_LINE = re.compile(r"(?P<type>[a-z0-9@.-]+) (?P<blob>[A-Za-z0-9+/]+={0,2})(?: (?P<comment>[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?))?")
FINGERPRINT_LINE = re.compile(r"(?P<bits>[0-9]+) (?P<digest>[A-Za-z0-9]+:[A-Za-z0-9+/=_-]+) (?P<comment>.*) \((?P<kind>[A-Za-z0-9-]+)\)")
SAFE_TYPE = re.compile(r"[a-z0-9@.-]{1,40}")
FIRST_HUMAN_UID = 1000
NOBODY_UID = 65534
ROOT = "root"
ROOT_HOME = "/root"
# Homes are accepted only under /home or at /root: a home elsewhere (an unusual passwd entry such as /var/backups) is not managed. Everything
# below a home is read and written as its user; `HostReader.stays_inside_home` then checks the real paths of the folders that exist.
HOME_PREFIX = "/home/"
NO_LOGIN_SHELLS = ("nologin", "false")
# `passwd -S` prints `<user> <flag> ...`: L (Debian, RHEL) or LK (SUSE) is a locked password.
LOCKED_FLAGS = frozenset({"L", "LK"})
OPEN_FLAGS = frozenset({"P", "PS", "NP"})
SSH_DIR = ".ssh"
KEY_FILE = "authorized_keys"
# What `sshd -T` prints for `authorizedkeysfile` when nothing was changed: the file this script edits, with or without the old `authorized_keys2`.
DEFAULT_KEY_FILES = (frozenset({f"{SSH_DIR}/{KEY_FILE}"}), frozenset({f"{SSH_DIR}/{KEY_FILE}", f"{SSH_DIR}/{KEY_FILE}2"}))
SHOWN_KEYS = 40
UNREADABLE_NOTE = "could not read as user"

# endregion

__all__ = [
	"DEFAULT_KEY_FILES",
	"FIRST_HUMAN_UID",
	"HOME_PREFIX",
	"KEY_FILE",
	"KEY_TYPES",
	"NOBODY_UID",
	"ROOT",
	"ROOT_HOME",
	"SSH_DIR",
	"UNREADABLE_NOTE",
	"Account",
	"AccountState",
	"Fingerprint",
	"HostReader",
	"KeyFileSetting",
	"KeyLine",
	"KeysPlan",
	"PublicKeyLine",
]


# region Classes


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
	def parse(cls, text: str, max_chars: int = MAX_KEY_CHARS) -> "PublicKeyLine":
		upper = text.upper()
		if "-----BEGIN" in upper or "PRIVATE KEY" in upper:
			raise ValidationError("the value looks like a private key; it was refused and is not shown. Never paste a private key, give the public key (the .pub file)")
		if len(text) > max_chars:
			raise ValidationError(f"the public key line has {len(text)} characters; at most {max_chars} are accepted (RSA 4096 fits)")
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

	@staticmethod
	def list_text(title: str, fingerprints: list["Fingerprint"]) -> str:
		"""A heading with the count and one indented line per fingerprint, at most `SHOWN_KEYS` of them."""
		shown = [TerminalText.clean(fingerprint.describe(), 200) for fingerprint in fingerprints[:SHOWN_KEYS]]
		more = [f"... and {len(fingerprints) - SHOWN_KEYS} more"] if len(fingerprints) > SHOWN_KEYS else []
		return "\n".join([f"{title}: {len(fingerprints)}", *("  " + line for line in [*shown, *more])])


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
	key_setting: "KeyFileSetting | None" = None
	# False when the commands run as the user did not all answer: `home_exists`, `ssh_dir` and `key_file` then say nothing.
	readable: bool = True

	@property
	def lock_text(self) -> str:
		return "unknown" if self.locked is None else ("locked" if self.locked else "open")

	@property
	def summary(self) -> str:
		account = self.account
		return f"Account {account.name}: uid {account.uid}, home {account.home}, shell {account.shell}, password {self.lock_text}, groups {', '.join(self.groups) or 'none'}"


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

	@property
	def digest(self) -> str:
		"""The SHA-256 of the whole line, which names it in a command: a key line can be longer than a command line may be."""
		return hashlib.sha256(self.text.encode()).hexdigest()


class HostReader:
	"""The read-only commands of the script. Files under the home directories are read as their user, never as root: the user controls what is
	there, so a link planted there reaches only what that user can reach anyway."""

	def __init__(self, ctx: TaskContext) -> None:
		self.__ctx = ctx

	def accounts(self) -> list[Account]:
		"""Human accounts: root and uid 1000 or more (not nobody) with a login shell."""
		result = self.__ctx.run(Command.argv("getent", "passwd", mutates=False, timeout_s=READ_TIMEOUT_S))
		if not result.ok:
			raise StepFailedError(f"`getent passwd` failed (exit {result.exit_code}): {tail(result.output, 2, 300)}")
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
		result = self.__ctx.run(self.__sshd_command(name))
		return KeyFileSetting.parse(result.output) if result.ok else None

	def state(self, account: Account, *, files: bool, key_actions: bool = False, sshd: bool = False) -> AccountState:
		return self.states([account], files=files, key_actions=key_actions, sshd=sshd)[0]

	def runs_as(self, account: Account) -> bool:
		"""Whether this host can run a command as the user. Checked first, so a failing `runuser` is never read as a missing file."""
		return self.__ctx.run(self.__true_command(account)).ok

	def states(self, accounts: Sequence[Account], *, files: bool, key_actions: bool = False, sshd: bool = False) -> list[AccountState]:
		"""The state of every account from batched reads: with root (lock state, `sshd -T` when asked), without (groups), and one group per
		account for its key files, run as that user."""
		if not accounts:
			return []
		privileged: list[tuple[str, Command]] = []
		plain: list[tuple[str, Command]] = []
		homes: list[list[tuple[str, Command]]] = []
		for index, account in enumerate(accounts):
			privileged.append((f"pw{index}", Command.argv("passwd", "-S", account.name, mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S)))
			plain.append((f"grp{index}", Command.argv("id", "-nG", account.name, mutates=False, timeout_s=READ_TIMEOUT_S)))
			if key_actions:
				plain.append((f"pri{index}", Command.argv("id", "-gn", account.name, mutates=False, timeout_s=READ_TIMEOUT_S)))
			if sshd:
				privileged.append((f"sshd{index}", self.__sshd_command(account.name)))
			if files and account.home_problem is None:
				parts = [(f"run{index}", self.__true_command(account))]
				for part, flag, path in (("home", "-d", account.home), ("ssh", "-d", account.ssh_dir), ("keys", "-f", account.key_file)):
					parts.append((f"{part}{index}", Command.argv("test", flag, path, mutates=False, timeout_s=READ_TIMEOUT_S).as_user(account.name)))
				parts.append((f"print{index}", self.__keygen_command(account, account.key_file)))
				homes.append(parts)
		many = len(accounts) > 1
		root_reads = BatchedReads.run_groups(self.__ctx, [privileged, *homes], needs_root=True, progress=many)
		plain_reads = BatchedReads.run_groups(self.__ctx, [plain], needs_root=False, progress=many)
		return [self.__state(account, index, root_reads, plain_reads, files=files, key_actions=key_actions, sshd=sshd) for index, account in enumerate(accounts)]

	def __state(
		self,
		account: Account,
		index: int,
		root_reads: dict[str, CommandResult | None],
		plain_reads: dict[str, CommandResult | None],
		*,
		files: bool,
		key_actions: bool,
		sshd: bool,
	) -> AccountState:
		state = AccountState(account)
		locked = root_reads.get(f"pw{index}")
		fields = locked.output.split() if locked is not None else []
		if locked is not None and locked.ok and len(fields) >= 2 and fields[0] == account.name:
			state.locked = True if fields[1] in LOCKED_FLAGS else (False if fields[1] in OPEN_FLAGS else None)
		groups = plain_reads.get(f"grp{index}")
		state.groups = tuple(groups.output.split()) if groups is not None and groups.ok else ()
		if key_actions:
			primary = plain_reads.get(f"pri{index}")
			state.primary_group = primary.output.strip() if primary is not None and primary.ok else ""
		if sshd:
			setting = root_reads.get(f"sshd{index}")
			state.key_setting = KeyFileSetting.parse(setting.output) if setting is not None and setting.ok else None
		if files and account.home_problem is None:
			# The user can stop these commands at any point, which must not fail the read of the other accounts.
			ran = root_reads.get(f"run{index}")
			home, ssh_dir, key_file = (self.__exists(root_reads.get(f"{part}{index}")) for part in ("home", "ssh", "keys"))
			printed = root_reads.get(f"print{index}")
			if ran is None or not ran.ok or home is None or ssh_dir is None or key_file is None or printed is None:
				state.readable = False
				state.key_note = UNREADABLE_NOTE
				return state
			state.home_exists = home
			state.ssh_dir = home and ssh_dir
			state.key_file = state.ssh_dir and key_file
			if state.key_file:
				if printed.ok:
					state.fingerprints = Fingerprint.parse_all(printed.output)
				else:
					state.key_note = f"ssh-keygen could not read the file: {tail(printed.output, 1, 300)}"
		return state

	@staticmethod
	def __true_command(account: Account) -> Command:
		return Command.argv("true", mutates=False, timeout_s=READ_TIMEOUT_S).as_user(account.name)

	@staticmethod
	def __keygen_command(account: Account, path: str) -> Command:
		return Command.argv("ssh-keygen", "-lf", path, mutates=False, timeout_s=READ_TIMEOUT_S).as_user(account.name)

	@staticmethod
	def __sshd_command(name: str) -> Command:
		return Command.argv("sshd", "-T", "-C", f"user={name},host=localhost,addr=127.0.0.1", mutates=False, needs_root=True, timeout_s=READ_TIMEOUT_S)

	def fingerprints(self, account: Account, path: str) -> tuple[list[Fingerprint], str]:
		"""The fingerprints of the keys in `path` and a note when ssh-keygen could not read it (an empty file has none)."""
		result = self.__ctx.run(self.__keygen_command(account, path))
		if result.ok:
			return Fingerprint.parse_all(result.output), ""
		return [], f"ssh-keygen could not read the file: {tail(result.output, 1, 300)}"

	def key_lines(self, account: Account, state: AccountState) -> list[KeyLine]:
		"""The key lines of the account's file paired with their fingerprints; refused when the two cannot be paired one to one."""
		result = self.__ctx.run(Command.argv("cat", account.key_file, mutates=False, timeout_s=READ_TIMEOUT_S).as_user(account.name))
		if not result.ok:
			raise StepFailedError(f"reading {account.key_file} failed (exit {result.exit_code}): {tail(result.output, 2, 300)}")
		numbered = [(number, line) for number, line in enumerate(result.output.splitlines(), 1) if line.strip() and not line.lstrip().startswith("#")]
		if len(numbered) != len(state.fingerprints):
			raise RefusedError(f"{account.key_file} holds {len(numbered)} key line(s) but ssh-keygen read {len(state.fingerprints)}; edit the file by hand")
		return [KeyLine(number, line, fingerprint) for (number, line), fingerprint in zip(numbered, state.fingerprints, strict=True)]

	def fingerprint_of(self, key: PublicKeyLine) -> Fingerprint:
		"""Asks the host's ssh-keygen to read the key; refused when it does not."""
		result = self.__ctx.run(Command.sh('printf "%s\\n" "$1" | ssh-keygen -lf -', key.text, mutates=False, timeout_s=READ_TIMEOUT_S))
		found = Fingerprint.parse_all(result.output)
		if not result.ok or len(found) != 1:
			raise RefusedError("ssh-keygen on the host does not accept the public key: " + tail(result.output.replace(key.text, "<key>"), 1, 300))
		return found[0]

	def group_exists(self, name: str) -> bool:
		result = self.__ctx.run(Command.argv("getent", "group", name, mutates=False, timeout_s=READ_TIMEOUT_S))
		return result.ok and bool(result.output.strip())

	def selinux_enforcing(self) -> bool:
		"""Whether SELinux enforces and `restorecon` exists, so a created key file gets its label."""
		mode = self.__ctx.run(Command.argv("getenforce", mutates=False, timeout_s=READ_TIMEOUT_S))
		if not (mode.ok and mode.output.strip() == "Enforcing"):
			return False
		return self.__ctx.run(Command.tool_probe("restorecon", timeout_s=READ_TIMEOUT_S)).ok

	def stamp(self) -> str:
		result = self.__ctx.run(Command.argv("date", "+%Y%m%d-%H%M%S", mutates=False, timeout_s=READ_TIMEOUT_S))
		stamp = result.output.strip()
		if not result.ok or re.fullmatch(r"[0-9]{8}-[0-9]{6}", stamp) is None:
			raise StepFailedError("could not read the date of the host for the backup name")
		return stamp

	def stays_inside_home(self, account: Account, state: AccountState) -> str | None:
		"""Why the key files are not managed, or None. A `.ssh` folder or key file whose real path differs from its plain path is a symlink,
		which this script does not follow."""
		home = self.__real(account, account.home)
		if home is None:
			return f"the real path of {account.home} cannot be read"
		if not state.ssh_dir:
			return None
		ssh_dir = self.__real(account, account.ssh_dir)
		if ssh_dir != f"{home}/{SSH_DIR}":
			return f"{account.ssh_dir} is not a plain folder inside the home directory (it resolves to {TerminalText.preview(ssh_dir or '?')})"
		if state.key_file and self.__real(account, account.key_file) != f"{ssh_dir}/{KEY_FILE}":
			return f"{account.key_file} is a symlink or leaves the .ssh folder"
		return None

	def __real(self, account: Account, path: str) -> str | None:
		result = self.__ctx.run(Command.argv("readlink", "-f", "--", path, mutates=False, timeout_s=READ_TIMEOUT_S).as_user(account.name))
		lines = [line.strip() for line in result.output.splitlines() if line.strip()]
		return lines[-1] if result.ok and lines else None

	@staticmethod
	def __exists(result: CommandResult | None) -> bool | None:
		"""What a `test` run as the user answered; None when it was stopped, never ran or failed."""
		if result is None or result.exit_code not in (0, 1):
			return None
		return result.ok


class KeysPlan(Plan):
	"""A plan whose confirmation carries the danger flag when a step removes access or grants privilege."""

	def __init__(self, steps: list[Step], *, notes: list[str], danger: bool) -> None:
		super().__init__(steps, notes=notes)
		self.__danger = danger

	@property
	def destructive(self) -> bool:
		return self.__danger or super().destructive


# endregion
