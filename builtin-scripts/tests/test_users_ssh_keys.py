"""Tests of `linux/33-users-ssh-keys.py` against a simulated host: key validation (never a private key, never options), idempotent append with
the owner and mode of existing files kept, SELinux relabel only when enforcing, removal with a backup and the lock-out guards, lock and unlock,
group membership by distribution, hostile values, a pure dry run and a run through the fake SDK client."""

# region Imports

# Python native packages
import base64
import hashlib
import re
import struct
import unittest
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import ClassVar, cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import CommandResult, ExitCode, PrivilegeMode, ResultStatus, RunResult, SysadminRunner
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.testing import (
	SSH_TAB,
	Answer,
	CommandTable,
	EventLog,
	FakeBinding,
	FakeRemote,
	FakeReporter,
	FakeTransitusClient,
	FakeUi,
	Fixture,
	FixtureSet,
	Invocation,
	ProbeOutput,
	ResultReview,
	ScriptLoader,
	SecretVault,
)

# endregion

# region Globals

SLUG = "users-ssh-keys"
SCRIPT: ModuleType = ScriptLoader.load(SLUG)
DISTROS = ("rhel9", "debian12", "ubuntu2404", "sles15")
STAMP = "20261021-101500"
SENTINEL_BODY = "S3NT1NEL-PRIVATE-KEY-BODY-0123456789"
# The keys were generated with OpenSSH 10.3 (`ssh-keygen -t ed25519|rsa -b 3072|ecdsa`); the digests are what `ssh-keygen -lf` printed.
ED1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL8ECyXGXZ3IhenJX/vD6a8kbgI15Mw18opfmeQTDMDP alice@laptop"
ED2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILmyNvw4AE1sDQ7P37acwQji4GbEpUysObLIHTx8X21O alice@workstation"
ED3 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINFL7abm76woKaQBPMBinwz8s4kXCTH65Dq8Wp8NTpkW deploy@ci"
RSA1 = (
	"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCrFZYwjtH7vMZUPsXAvtvR+UPtkAwMwptVux33jERwIrRPvz5wLlvY58NJN7ujAiIlpeIkNPRScylE8OYIRCaNzHg6XWbs73mZTkJnTbgrsoHTC5EG8HJpZ1lIORnwP7AS3J4a"
	"TTIiRjUKAFm+GvB5hKkVttSXucsjZtJlt1kAALEKtDWFbBvC3i7lsn2kCQZFG4SjuyBEHxkQGL9Y6Dvlm6roo5gTPm6JP7zTO2Vya1ZWutPHaUkRtx86TlBhY0xVTfYBGWaoBveXHtDfCNgnRIzoXazto37r61+hB8m3YJUGTFM+"
	"aDRZ8B9CZep+05mHoH7uzVn5VW7D4794ekTgFIQk0alKlQa1giqiA1dUs6AF6v1OWAC3KRbk9pMqg/63BhC45PCZfysftDPZV+P6X6q6rt6EPPVt3sjPmXSZAqDVSBIxQcVFSWB8Ra+o3lvNsax0+3kMgsSDGfeFauh4V3zCxB/"
	"eyBkX/2JbM9EUWO7FdKpJrwPabgqM/Rjyhbk= bob@buildhost"
)
EC1 = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCVNL00jYBvzwrLkmdurbo+HpTurJ0pKv17x4mhXqkE73KV7IE3hD80bZHvIRT1wR76ijV6yV04i8k1jdmJSdlg= carol@phone"
ED3_DIGEST = "SHA256:+hku0PZ5VeExpag37o7RDaQkkkMbIl8G/k3cXCFkVt4"
EC1_DIGEST = "SHA256:/qKA11R/T6vlJ3IlPFeAThUfAbf7VbYw04oRYhxfssY"
ED1_DIGEST = "SHA256:f69wg9F24hdNYJMXFYfonAVp98nlqMNJgCilMrw5iOs"
ED2_DIGEST = "SHA256:TQoS9neMk5C65swn6r4vcRAaYhuJ0RcwEcJ8BT9Iyb0"
RSA1_DIGEST = "SHA256:mikH8nhGDvtAqOHkqhKWuEPwV1Hbdt7rsavJb08S93g"
# The `Command.sh` scripts of the script, word for word; a script that changes one fails the strict table.
KEYGEN_STDIN = 'printf "%s\\n" "$1" | ssh-keygen -lf -'
APPEND_SCRIPT = 'if [ -s "$2" ] && [ -n "$(tail -c 1 "$2")" ]; then printf "\\n" >> "$2"; fi; printf "%s\\n" "$1" >> "$2"'
REPLACE_SCRIPT = (
	'umask 077; cp --preserve=all "$2" "$3" || { rm -f "$3"; exit 1; }; grep -vxF -- "$1" "$2" > "$3"; s=$?; if [ "$s" -gt 1 ] || ! mv -f "$3" "$2"; then rm -f "$3"; exit 1; fi'
)
ROOT_MODES = (PrivilegeMode.ROOT, PrivilegeMode.SUDO_CACHED, PrivilegeMode.SUDO_PASSWORD)
FORBIDDEN_WORDS = ("useradd", "userdel", "chpasswd", "newusers", "adduser", "deluser", "usermod -p", "chage -d")
KEY_ENVIRONMENT = "unconfined_u:object_r:user_home_t:s0"
SSH_ENVIRONMENT = "unconfined_u:object_r:ssh_home_t:s0"
# 4 byte length + `ssh-ed25519` + 4 byte length + 32 byte key.
ED25519_BLOB_BYTES = 51

# endregion


# region Classes


class KeyMath:
	"""What `ssh-keygen -l` prints for a public key line, worked out from the key blob (the digest is the SHA-256 of the blob in base64 without
	padding, the bits come from the blob)."""

	__LINE = re.compile(
		r"(?:^|\s)(?P<type>ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) (?P<blob>[A-Za-z0-9+/]+={0,2})(?: (?P<comment>.*))?$"
	)
	__KINDS: ClassVar[dict[str, str]] = {"ssh-ed25519": "ED25519", "ssh-rsa": "RSA", "sk-ssh-ed25519@openssh.com": "ED25519-SK", "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA-SK"}

	@classmethod
	def fingerprint(cls, line: str) -> str | None:
		match = cls.__LINE.search(line.strip())
		if match is None:
			return None
		try:
			blob = base64.b64decode(match.group("blob"), validate=True)
		except ValueError:
			return None
		key_type = match.group("type")
		if key_type == "ssh-ed25519" and len(blob) != ED25519_BLOB_BYTES:
			return None
		digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
		kind = cls.__KINDS.get(key_type, "ECDSA")
		return f"{cls.__bits(key_type, blob)} SHA256:{digest} {match.group('comment') or 'no comment'} ({kind})"

	@staticmethod
	def __bits(key_type: str, blob: bytes) -> int:
		if key_type == "ssh-rsa":
			(size,) = struct.unpack(">I", blob[:4])
			position = 4 + size
			(exponent,) = struct.unpack(">I", blob[position : position + 4])
			position += 4 + exponent
			(modulus,) = struct.unpack(">I", blob[position : position + 4])
			return int.from_bytes(blob[position + 4 : position + 4 + modulus], "big").bit_length()
		if key_type.startswith("ecdsa-sha2-nistp"):
			return int(key_type.removeprefix("ecdsa-sha2-nistp"))
		return 256


class Fixtures:
	"""The authored fixtures of `fixtures/<distro>/users-ssh-keys/`, read once per distribution (reading them again for every host is slow on a bind mount)."""

	__loaded: ClassVar[dict[str, dict[str, Fixture]]] = {}

	@classmethod
	def of(cls, distro: str) -> dict[str, Fixture]:
		if distro not in cls.__loaded:
			cls.__loaded[distro] = {fixture.path.stem: fixture for fixture in FixtureSet.load(distro, SLUG).fixtures}
		return cls.__loaded[distro]


@dataclass
class HostFile:
	content: str
	mode: str = "600"
	owner: str = "root"
	group: str = "root"
	context: str = KEY_ENVIRONMENT


@dataclass
class HostDir:
	mode: str
	owner: str
	group: str
	context: str = KEY_ENVIRONMENT


@dataclass
class SimulatedUsersHost:
	"""One host: the accounts of the authored fixtures, their lock state and groups, the home directories with `.ssh` folders and key files
	(owner, mode and SELinux context are tracked, so a command that would reset them shows), and the commands of the script answered by their
	exact words (not a shell). Plug it into a table with `table.add_handler(host)`."""

	distro: str = "rhel9"
	selinux: str | None = None
	restorecon: bool | None = None
	append_exit: int = 0
	key_files: str | None = None
	sshd_exit: int = 0
	files: dict[str, HostFile] = field(default_factory=dict)
	dirs: dict[str, HostDir] = field(default_factory=dict)
	links: dict[str, str] = field(default_factory=dict)
	homes: set[str] = field(default_factory=set)

	def __post_init__(self) -> None:
		self.fixtures = Fixtures.of(self.distro)
		self.passwd = {line.split(":")[0]: line for line in self.fixtures["getent-passwd"].output.splitlines() if line}
		self.locked: dict[str, bool] = {name: False for name in self.passwd}
		self.flags = {"open": "", "locked": "", "open_text": "", "locked_text": ""}
		self.__read_lock_fixtures()
		self.suse = self.distro == "sles15"
		self.admin_group = "sudo" if self.distro in ("debian12", "ubuntu2404") else "wheel"
		self.group_names: set[str] = {self.admin_group, "developers", "users"}
		self.groups: dict[str, list[str]] = {name: [self.primary(name)] for name in self.passwd}
		self.groups["alice"].append(self.admin_group)
		self.mutations: list[tuple[str, ...]] = []
		fixture = self.fixtures["getenforce"]
		self.selinux_mode = self.selinux if self.selinux is not None else (fixture.output.strip() if fixture.exit_code == 0 else None)
		self.restorecon_present = self.restorecon if self.restorecon is not None else self.selinux_mode is not None
		self.homes |= {"/root", "/home/alice", "/home/bob", "/home/carol", "/var/backups"}
		for user, keys in (("alice", [ED1, ED2]), ("bob", [RSA1])):
			self.dirs[f"/home/{user}/.ssh"] = HostDir("700", user, self.primary(user))
			self.files[f"/home/{user}/.ssh/authorized_keys"] = HostFile("".join(key + "\n" for key in keys), "600", user, self.primary(user))

	def primary(self, user: str) -> str:
		return "users" if self.passwd[user].split(":")[3] == "100" else user

	def __read_lock_fixtures(self) -> None:
		for stem, fixture in self.fixtures.items():
			if not stem.startswith("passwd-S-"):
				continue
			name = stem.removeprefix("passwd-S-")
			fields = fixture.output.split()
			rest = fixture.output.partition("(")[2]
			is_locked = fields[1] in ("L", "LK")
			self.locked[name] = is_locked
			self.flags["locked" if is_locked else "open"] = fields[1]
			self.flags["locked_text" if is_locked else "open_text"] = f" ({rest.strip()}" if rest else ""
		self.flags["open"] = self.flags["open"] or "P"
		self.flags["locked"] = self.flags["locked"] or "L"

	def keys_of(self, user: str) -> str:
		return self.files[f"/home/{user}/.ssh/authorized_keys"].content

	def __call__(self, invocation: Invocation) -> Answer | None:
		words = invocation.words
		if not words:
			return None
		root = invocation.mode in ROOT_MODES
		handlers: dict[str, Callable[[tuple[str, ...], bool], Answer | None]] = {
			"getent": self.__getent,
			"passwd": self.__passwd,
			"id": self.__id,
			"date": self.__date,
			"test": self.__test,
			"readlink": self.__readlink,
			"cat": self.__cat,
			"grep": self.__grep,
			"ssh-keygen": self.__ssh_keygen,
			"getenforce": self.__getenforce,
			"sshd": self.__sshd,
			"sh": self.__sh,
			"install": self.__install,
			"chmod": self.__chmod,
			"restorecon": self.__restorecon,
			"cp": self.__cp,
			"usermod": self.__usermod,
		}
		handler = handlers.get(words[0])
		return handler(words, root) if handler else None

	# region Reads

	@staticmethod
	def __done(code: int, output: str, mutates: bool) -> Answer:
		return Answer(CommandResult(code, output), mutates=mutates)

	def __getent(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if words == ("getent", "passwd"):
			return self.__done(0, self.fixtures["getent-passwd"].output, False)
		if len(words) == 3 and words[1] == "passwd":
			line = self.passwd.get(words[2])
			return self.__done(0, line + "\n", False) if line else self.__done(2, "", False)
		if len(words) == 3 and words[1] == "group":
			return self.__done(0, f"{words[2]}:x:1500:\n", False) if words[2] in self.group_names else self.__done(2, "", False)
		return None

	def __passwd(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 3 or words[1] != "-S":
			return None
		if not root:
			return self.__done(1, "passwd: Permission denied.\n", False)
		if words[2] not in self.passwd:
			return self.__done(1, f"passwd: user '{words[2]}' does not exist\n", False)
		state = "locked" if self.locked[words[2]] else "open"
		return self.__done(0, f"{words[2]} {self.flags[state]} 2025-09-30 0 99999 7 -1{self.flags[state + '_text']}\n", False)

	def __id(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 3 or words[1] not in ("-nG", "-gn"):
			return None
		if words[2] not in self.groups:
			return self.__done(1, f"id: '{words[2]}': no such user\n", False)
		return self.__done(0, (" ".join(self.groups[words[2]]) if words[1] == "-nG" else self.primary(words[2])) + "\n", False)

	def __date(self, words: tuple[str, ...], root: bool) -> Answer | None:
		return self.__done(0, STAMP + "\n", False) if words == ("date", "+%Y%m%d-%H%M%S") else None

	def __test(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 3 or words[1] not in ("-d", "-f"):
			return None
		path = words[2]
		if not root and path.startswith("/home/"):
			return self.__done(1, "", False)
		exists = (path in self.homes or path in self.dirs) if words[1] == "-d" else path in self.files
		return self.__done(0 if exists else 1, "", False)

	def __readlink(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 4 or words[1:3] != ("-f", "--"):
			return None
		path = words[3]
		for link, target in self.links.items():
			if path == link or path.startswith(link + "/"):
				path = target + path[len(link) :]
		return self.__done(0, path + "\n", False)

	def __cat(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 2:
			return None
		found = self.files.get(words[1])
		if found is None or not root:
			return self.__done(1, f"cat: {words[1]}: No such file or directory\n", False)
		return self.__done(0, found.content, False)

	def __grep(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 5 or words[1:3] != ("-qxF", "--"):
			return None
		found = self.files.get(words[4])
		if found is None or not root:
			return self.__done(2, f"grep: {words[4]}: No such file or directory\n", False)
		return self.__done(0 if words[3] in found.content.splitlines() else 1, "", False)

	def __ssh_keygen(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 3 or words[1] != "-lf":
			return None
		found = self.files.get(words[2])
		if found is None or not root:
			return self.__done(255, f"{words[2]}: No such file or directory\n", False)
		return self.__fingerprints(found.content, words[2])

	def __fingerprints(self, content: str, name: str) -> Answer:
		lines = [KeyMath.fingerprint(line) for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")]
		found = [line for line in lines if line is not None]
		if not found:
			return self.__done(255, f"{name} is not a public key file.\n", False)
		return self.__done(0, "".join(line + "\n" for line in found), False)

	def __sshd(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 4 or words[1:3] != ("-T", "-C") or not re.fullmatch(r"user=[a-z][a-z0-9_-]*,host=localhost,addr=127\.0\.0\.1", words[3]):
			return None
		if not root or self.sshd_exit != 0:
			return self.__done(self.sshd_exit or 255, "sshd: no hostkeys available -- exiting.\n", False)
		output = self.fixtures["sshd-T"].output
		if self.key_files is not None:
			output = re.sub(r"(?m)^authorizedkeysfile .*$", f"authorizedkeysfile {self.key_files}", output)
		return self.__done(0, output, False)

	def __getenforce(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if words != ("getenforce",):
			return None
		if self.selinux_mode is None:
			return self.__done(self.fixtures["getenforce"].exit_code or 127, self.fixtures["getenforce"].output, False)
		return self.__done(0, self.selinux_mode + "\n", False)

	# endregion

	# region Changes

	def __sh(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) < 4 or words[1] != "-c" or words[3] != "transitus-sh":
			return None
		script, args = words[2], words[4:]
		if script == KEYGEN_STDIN:
			return self.__fingerprints(args[0] + "\n", "(stdin)")
		if script == 'command -v "$1"':
			return self.__done(0 if args == ("restorecon",) and self.restorecon_present else 1, "/usr/sbin/restorecon\n" if self.restorecon_present else "", False)
		if script == APPEND_SCRIPT:
			return self.__append(args, root)
		if script == REPLACE_SCRIPT:
			return self.__replace(args, root)
		return None

	def __append(self, args: tuple[str, ...], root: bool) -> Answer:
		line, path = args
		self.mutations.append(("append", path))
		found = self.files.get(path)
		if not root or found is None or self.append_exit:
			return self.__done(self.append_exit or 1, "transitus-sh: Permission denied\n", True)
		found.content += ("" if found.content == "" or found.content.endswith("\n") else "\n") + line + "\n"
		return self.__done(0, "", True)

	def __replace(self, args: tuple[str, ...], root: bool) -> Answer:
		line, path, new = args
		self.mutations.append(("replace", path))
		found = self.files.get(path)
		if not root or found is None or new != path + SCRIPT.NEW_SUFFIX:
			return self.__done(1, "", True)
		found.content = "".join(kept + "\n" for kept in found.content.splitlines() if kept != line)
		return self.__done(0, "", True)

	def __install(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if not root:
			return self.__done(1, "install: Permission denied\n", True)
		if words[:3] == ("install", "-d", "-m") and len(words) == 9 and words[4:5] == ("-o",):
			path = words[8]
			self.mutations.append(("install-dir", path))
			self.dirs[path] = HostDir(words[3], words[5], words[7])
			return self.__done(0, "", True)
		if words[:2] == ("install", "-m") and len(words) == 9 and words[7] == "/dev/null":
			self.mutations.append(("install-file", words[8]))
			self.files[words[8]] = HostFile("", words[2], words[4], words[6])
			return self.__done(0, "", True)
		return None

	def __chmod(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 3 or words[2] not in self.files:
			return None
		self.mutations.append(("chmod", words[2]))
		self.files[words[2]].mode = words[1]
		return self.__done(0, "", True)

	def __restorecon(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 3 or words[1] != "-R":
			return None
		self.mutations.append(("restorecon", words[2]))
		for path, folder in self.dirs.items():
			if path == words[2]:
				folder.context = SSH_ENVIRONMENT
		for path, found in self.files.items():
			if path.startswith(words[2] + "/"):
				found.context = SSH_ENVIRONMENT
		return self.__done(0, "", True)

	def __cp(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if len(words) != 4 or words[1] != "-p" or words[2] not in self.files:
			return None
		self.mutations.append(("backup", words[3]))
		source = self.files[words[2]]
		self.files[words[3]] = HostFile(source.content, source.mode, source.owner, source.group, source.context)
		return self.__done(0, "", True)

	def __usermod(self, words: tuple[str, ...], root: bool) -> Answer | None:
		if not root:
			return self.__done(1, "usermod: Permission denied.\n", True)
		if len(words) == 3 and words[1] in ("-L", "-U") and words[2] in self.passwd:
			self.mutations.append(("lock" if words[1] == "-L" else "unlock", words[2]))
			self.locked[words[2]] = words[1] == "-L"
			return self.__done(0, "", True)
		if len(words) == 4 and words[1] == "-aG" and words[3] in self.passwd and words[2] in self.group_names:
			self.mutations.append(("group", words[3], words[2]))
			if words[2] not in self.groups[words[3]]:
				self.groups[words[3]].append(words[2])
			return self.__done(0, "", True)
		return None

	# endregion


class UsersRun:
	"""One run of the script against a `SimulatedUsersHost`; `login` is the account of the tab and sudo works without a password."""

	def __init__(self, host: SimulatedUsersHost, *, uid: int = 1000, login: str = "alice") -> None:
		self.host = host
		self.log = EventLog()
		self.vault = SecretVault()
		self.table = CommandTable()
		if uid != 0:
			self.table.with_sudo_cached()
		self.table.add_handler(host)
		self.ui = FakeUi(log=self.log, vault=self.vault)
		self.remote = FakeRemote(self.table, probe=ProbeOutput(host.distro, uid, login), log=self.log, vault=self.vault)
		self.output: list[str] = []
		self.reporter = FakeReporter()
		self.code = ExitCode.FAILED

	@property
	def text(self) -> str:
		return "\n".join(self.output)

	def run(self, *argv: str) -> ExitCode:
		self.code = SysadminRunner(FakeBinding(self.remote, self.ui, self.reporter), argv=list(argv), out=self.output.append).run(SCRIPT.UsersKeysTask())
		return self.code

	@property
	def result(self) -> RunResult:
		assert self.reporter.results, "the run reported no result"
		return self.reporter.results[-1]

	def rows(self) -> dict[str, str]:
		return {row.label: row.value for row in self.result.rows}

	def displays(self) -> list[str]:
		return [call.display for call in self.remote.calls]

	def changes(self) -> list[str]:
		"""The commands that changed the host, in order."""
		return [call.display for call in self.remote.calls if call.mutates]

	def steps(self) -> list[str]:
		"""The changing commands as short names, in order."""
		return [self.step(display) for display in self.changes()]

	@staticmethod
	def step(display: str) -> str:
		if display.startswith("install -d"):
			return "install-dir"
		if display.startswith("install -m"):
			return "install-file"
		if APPEND_SCRIPT in display:
			return "append"
		if REPLACE_SCRIPT in display:
			return "replace"
		return display.split(" ", 1)[0]

	def assert_clean(self) -> None:
		"""Pure before the confirmation, every scripted answer used, no forbidden command."""
		self.log.assert_pure_before_confirm()
		self.ui.assert_all_used()
		self.assert_no_forbidden()

	def assert_no_forbidden(self) -> None:
		"""No user is created or deleted and no password is set or read: `passwd` only ever runs with `-S`."""
		for display in self.displays():
			for forbidden in FORBIDDEN_WORDS:
				if forbidden in display:
					raise AssertionError(f"a forbidden command ran: {display}")
			if display.startswith("passwd ") and not display.startswith("passwd -S "):
				raise AssertionError(f"passwd ran with something else than -S: {display}")


class UsersCase(unittest.TestCase):
	def host(self, distro: str = "rhel9", *, selinux: str | None = None, restorecon: bool | None = None, append_exit: int = 0) -> SimulatedUsersHost:
		return SimulatedUsersHost(distro, selinux=selinux, restorecon=restorecon, append_exit=append_exit)

	def run_with(self, host: SimulatedUsersHost, *argv: str, login: str = "alice", uid: int = 1000) -> UsersRun:
		"""A run without scripted answers (a dry run, a refusal or a read-only list)."""
		run = UsersRun(host, uid=uid, login=login)
		run.run(*argv)
		return run

	def answered(self, host: SimulatedUsersHost, *argv: str, confirm: bool = True, login: str = "alice") -> UsersRun:
		"""A run whose one dialog is the confirmation of the plan."""
		run = UsersRun(host, login=login)
		run.ui.answer("confirm", confirm)
		run.run(*argv)
		return run


class KeyLineTests(unittest.TestCase):
	def parse(self, text: str) -> object:
		return SCRIPT.PublicKeyLine.parse(text)

	def refused(self, text: str) -> str:
		with self.assertRaises(SCRIPT.ValidationError) as caught:
			SCRIPT.PublicKeyLine.parse(text)
		return str(caught.exception)

	def test_every_accepted_key_type_parses(self) -> None:
		for line in (ED1, RSA1, EC1, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL8ECyXGXZ3IhenJX/vD6a8kbgI15Mw18opfmeQTDMDP"):
			with self.subTest(line=line[:30]):
				self.assertEqual(SCRIPT.PublicKeyLine.parse(line).text, line)

	def test_a_private_key_is_refused_and_never_shown(self) -> None:
		for text in (
			f"-----BEGIN OPENSSH PRIVATE KEY----- {SENTINEL_BODY}",
			f"-----BEGIN RSA PRIVATE KEY-----\nMIIEow{SENTINEL_BODY}\n-----END RSA PRIVATE KEY-----",
			f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL8ECyXGXZ3IhenJX/vD6a8kbgI15Mw18opfmeQTDMDP {SENTINEL_BODY} PRIVATE KEY",
		):
			with self.subTest(text=text[:25]):
				message = self.refused(text)
				self.assertIn("private key", message)
				self.assertNotIn(SENTINEL_BODY, message)
				self.assertNotIn("-----BEGIN", message)

	def test_a_value_with_options_a_wrong_type_or_a_line_break_is_refused(self) -> None:
		blob = ED1.split(" ")[1]
		for text in (
			f'command="reboot" {ED1}',
			f'from="10.0.0.1" {ED1}',
			f"no-pty {ED1}",
			f"ssh-dss {blob} x",
			f"ssh-ed25519-cert-v01@openssh.com {blob}",
			f"ssh-rsa {blob} mismatch",
			"ssh-ed25519 !!notbase64!! x",
			"ssh-ed25519 AAAA",
			ED1 + "\n" + ED2,
			ED1 + "\n",
			ED1 + "\x1b[2J",
			ED1 + "\u202e",
			"",
			"   ",
			ED1 + " " * 3,
			" " + ED1,
		):
			with self.subTest(text=text[:30]):
				self.refused(text)

	def test_an_over_long_key_is_refused(self) -> None:
		self.assertIn("at most", self.refused("ssh-rsa " + "A" * 1200))

	def test_an_unknown_type_is_named_but_other_text_is_not_echoed(self) -> None:
		self.assertIn("ssh-dss", self.refused(f"ssh-dss {ED1.split(' ')[1]}"))
		self.assertNotIn("rm -rf", self.refused("rm -rf / ; echo"))

	def test_homes_with_dots_or_outside_home_are_refused(self) -> None:
		for home, problem in (("/home/../etc", True), ("/etc/x", True), ("/home/a b", True), ("home/alice", True), ("/home", True), ("/home/alice", False), ("/root", False)):
			with self.subTest(home=home):
				account = SCRIPT.Account("alice", 1000, 1000, home, "/bin/bash")
				self.assertEqual(account.home_problem is not None, problem)


class ListTests(UsersCase):
	def test_the_list_shows_human_accounts_with_fingerprints_and_never_a_key_body(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				host = self.host(distro)
				run = self.run_with(host)
				self.assertEqual(run.code, ExitCode.OK, run.text)
				for name in ("root", "alice", "bob", "carol", "svc-backup"):
					self.assertRegex(run.text, rf"(?m)^{name} ")
				for left_out in ("olduser", "daemon", "nobody", "bin "):
					self.assertNotRegex(run.text, rf"(?m)^{left_out}")
				self.assertRegex(run.text, r"(?m)^bob +1001 .* locked ")
				self.assertRegex(run.text, r"(?m)^alice +1000 .* open +.*(wheel|sudo).* 2$")
				for digest in (ED1_DIGEST, ED2_DIGEST, RSA1_DIGEST):
					self.assertIn(digest, run.text)
				for body in (ED1.split(" ")[1], RSA1.split(" ")[1][:40]):
					self.assertNotIn(body, run.text)
				self.assertEqual(run.changes(), [])
				self.assertEqual(run.ui.prompts, [])
				self.assertIn("nothing to do", run.text)
				run.assert_clean()

	def test_list_of_one_user(self) -> None:
		run = self.run_with(self.host(), "user=bob")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertIn(RSA1_DIGEST, run.text)
		self.assertIn("Human accounts (1)", run.text)

	def test_files_and_passwords_are_read_as_root(self) -> None:
		run = self.run_with(self.host())
		for call in run.remote.calls:
			if call.display.startswith(("passwd -S", "test -", "ssh-keygen -lf /home")):
				self.assertIn(call.mode, ROOT_MODES, call.display)

	def test_the_fixture_output_of_ssh_keygen_equals_what_the_simulator_computes(self) -> None:
		for distro in DISTROS:
			host = self.host(distro)
			for user in ("alice", "bob"):
				with self.subTest(distro=distro, user=user):
					expected = host.fixtures[f"ssh-keygen-{user}"].output
					computed = "".join(cast(str, KeyMath.fingerprint(line)) + "\n" for line in host.keys_of(user).splitlines())
					self.assertEqual(computed, expected)

	def test_the_lock_flags_of_every_distribution_are_read(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				run = self.run_with(self.host(distro), "user=bob")
				self.assertRegex(run.text, r"(?m)^bob +1001 .* locked ")


class AddKeyTests(UsersCase):
	def test_a_fresh_add_creates_the_folder_and_file_in_order_and_relabels_on_selinux(self) -> None:
		host = self.host("rhel9")
		run = self.answered(host, "action=add_key", "user=carol", f"public_key={EC1}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.steps(), ["install-dir", "install-file", "append", "chmod", "restorecon"])
		self.assertEqual(run.changes()[0], "install -d -m 700 -o carol -g carol /home/carol/.ssh")
		self.assertEqual(run.changes()[1], "install -m 600 -o carol -g carol /dev/null /home/carol/.ssh/authorized_keys")
		self.assertEqual(run.changes()[3], "chmod 600 /home/carol/.ssh/authorized_keys")
		self.assertEqual(run.changes()[4], "restorecon -R /home/carol/.ssh")
		made = host.files["/home/carol/.ssh/authorized_keys"]
		self.assertEqual((made.content, made.mode, made.owner, made.group), (EC1 + "\n", "600", "carol", "carol"))
		self.assertEqual((host.dirs["/home/carol/.ssh"].mode, host.dirs["/home/carol/.ssh"].owner), ("700", "carol"))
		self.assertEqual(made.context, SSH_ENVIRONMENT)
		self.assertIn(EC1_DIGEST, run.text)
		self.assertIn("applied", run.text)
		(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
		self.assertFalse(confirm.danger)
		run.assert_clean()

	def test_the_primary_group_of_suse_is_used_for_a_new_folder(self) -> None:
		host = self.host("sles15")
		run = self.answered(host, "action=add_key", "user=carol", f"public_key={EC1}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.changes()[0], "install -d -m 700 -o carol -g users /home/carol/.ssh")
		self.assertEqual(run.steps(), ["install-dir", "install-file", "append", "chmod"])

	def test_an_add_to_an_existing_file_only_appends_and_keeps_owner_mode_and_context(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				host = self.host(distro)
				path = "/home/alice/.ssh/authorized_keys"
				host.files[path].mode = "640"
				host.dirs["/home/alice/.ssh"].mode = "750"
				run = self.answered(host, "action=add_key", "user=alice", f"public_key={ED3}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertEqual(run.steps(), ["append", "restorecon"] if distro == "rhel9" else ["append"])
				found = host.files[path]
				self.assertEqual(found.content, ED1 + "\n" + ED2 + "\n" + ED3 + "\n")
				self.assertEqual((found.mode, found.owner, found.group), ("640", "alice", host.primary("alice")))
				self.assertEqual((host.dirs["/home/alice/.ssh"].mode, host.dirs["/home/alice/.ssh"].owner), ("750", "alice"))
				self.assertFalse([display for display in run.changes() if display.startswith(("install", "chmod", "chown"))])
				run.assert_clean()

	def test_a_duplicate_add_is_a_no_op(self) -> None:
		host = self.host()
		run = UsersRun(host)
		self.assertEqual(run.run("action=add_key", "user=alice", f"public_key={ED1}"), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.steps(), [])
		self.assertEqual(run.ui.prompts, [])
		self.assertTrue([display for display in run.displays() if display.startswith("grep -qxF -- ")])
		self.assertIn("nothing to do", run.text)
		self.assertIn("already done", run.text)
		self.assertEqual(host.keys_of("alice"), ED1 + "\n" + ED2 + "\n")
		run.assert_clean()

	def test_the_same_key_with_another_comment_is_added_and_noted(self) -> None:
		host = self.host()
		other = ED1.rsplit(" ", 1)[0] + " renamed@laptop"
		run = self.answered(host, "action=add_key", "user=alice", f"public_key={other}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertIn("already in the file as another line", run.text)
		self.assertEqual(host.keys_of("alice").splitlines()[-1], other)

	def test_the_default_authorizedkeysfile_of_every_distribution_adds_and_removes_as_before(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				host = self.host(distro)
				run = self.answered(host, "action=add_key", "user=alice", f"public_key={EC1}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertIn("sshd -T -C user=alice,host=localhost,addr=127.0.0.1", run.displays())
				self.assertNotIn("was not read", run.text)
				self.assertEqual(host.keys_of("alice").splitlines()[-1], EC1)
		host = self.host()
		run = UsersRun(host, login="carol")
		run.ui.answer("select", "1").answer("confirm", True)
		self.assertEqual(run.run("action=remove_key", "user=alice"), ExitCode.OK, run.text)
		self.assertEqual(host.keys_of("alice"), ED1 + "\n")

	def test_another_authorizedkeysfile_refuses_add_and_remove_and_changes_nothing(self) -> None:
		for setting in ("/etc/ssh/authorized_keys/%u", ".ssh/authorized_keys /etc/ssh/extra", ".ssh/authorized_keys3", "none"):
			for argv in (("action=add_key", "user=alice", f"public_key={EC1}"), ("action=remove_key", "user=alice")):
				with self.subTest(setting=setting, action=argv[0]):
					host = self.host()
					host.key_files = setting
					before = host.keys_of("alice")
					run = UsersRun(host, login="carol")
					self.assertEqual(run.run(*argv), ExitCode.REFUSED, run.text)
					self.assertIn(f"sshd reads {setting} for `alice`, not ~/.ssh/authorized_keys; edit that file by hand", run.text)
					self.assertEqual(run.changes(), [])
					self.assertEqual(run.ui.prompts, [])
					self.assertEqual(host.keys_of("alice"), before)

	def test_the_second_default_file_alone_or_with_the_first_is_the_default(self) -> None:
		for setting in (".ssh/authorized_keys", ".ssh/authorized_keys .ssh/authorized_keys2", ".ssh/authorized_keys2 .ssh/authorized_keys"):
			with self.subTest(setting=setting):
				host = self.host()
				host.key_files = setting
				run = self.answered(host, "action=add_key", "user=alice", f"public_key={EC1}")
				self.assertEqual(run.code, ExitCode.OK, run.text)

	def test_a_missing_or_failing_sshd_keeps_the_standard_file_and_the_old_note(self) -> None:
		for exit_code in (255, 127):
			with self.subTest(exit_code=exit_code):
				host = self.host()
				host.sshd_exit = exit_code
				run = self.answered(host, "action=add_key", "user=alice", f"public_key={EC1}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertIn("sshd_config (AuthorizedKeysFile) was not read", run.text)
				self.assertEqual(host.keys_of("alice").splitlines()[-1], EC1)

	def test_the_list_names_a_non_default_authorizedkeysfile(self) -> None:
		host = self.host()
		host.key_files = "/etc/ssh/authorized_keys/%u"
		run = self.run_with(host, "user=bob")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertIn("Note: bob: sshd reads /etc/ssh/authorized_keys/%u, not ~/.ssh/authorized_keys", run.text)
		default = self.run_with(self.host(), "user=bob")
		self.assertNotIn("sshd reads", default.text)

	def test_a_file_without_a_final_line_break_gets_the_key_on_its_own_line(self) -> None:
		host = self.host()
		host.files["/home/alice/.ssh/authorized_keys"].content = ED1
		run = self.answered(host, "action=add_key", "user=alice", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(host.keys_of("alice"), ED1 + "\n" + ED3 + "\n")

	def test_restorecon_runs_only_when_selinux_enforces_and_the_tool_exists(self) -> None:
		cases: tuple[tuple[str, str, str | None, bool | None], ...] = (
			("enforcing", "rhel9", "Enforcing", None),
			("permissive", "rhel9", "Permissive", None),
			("disabled", "rhel9", "Disabled", None),
			("no restorecon", "rhel9", "Enforcing", False),
			("apparmor debian", "debian12", None, None),
			("apparmor ubuntu", "ubuntu2404", None, None),
			("apparmor suse", "sles15", None, None),
		)
		for label, distro, selinux, restorecon in cases:
			with self.subTest(case=label):
				host = self.host(distro, selinux=selinux, restorecon=restorecon)
				run = self.answered(host, "action=add_key", "user=alice", f"public_key={ED3}")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				issued = [display for display in run.changes() if display.startswith("restorecon")]
				self.assertEqual(issued, ["restorecon -R /home/alice/.ssh"] if label == "enforcing" else [], label)

	def test_the_dry_run_is_pure_and_shows_the_fingerprint_and_commands(self) -> None:
		host = self.host()
		run = self.run_with(host, "action=add_key", "user=carol", f"public_key={EC1}", "dry_run_only=true")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertEqual(run.ui.prompts, [])
		self.assertIn("dry run only, nothing was changed", run.text)
		self.assertIn(f"Key to add: {EC1_DIGEST} ECDSA 256 bits carol@phone", run.text)
		self.assertIn("install -d -m 700 -o carol -g carol /home/carol/.ssh", run.text)
		self.assertNotIn("/home/carol/.ssh/authorized_keys", "\n".join(host.files))
		run.assert_clean()

	def test_a_declined_confirmation_applies_nothing(self) -> None:
		host = self.host()
		run = self.answered(host, "action=add_key", "user=carol", f"public_key={EC1}", confirm=False)
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertIn("declined", run.text)
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(host.mutations, [])

	def test_a_failing_append_stops_before_chmod_and_fails_the_run(self) -> None:
		host = self.host(append_exit=1)
		run = self.answered(host, "action=add_key", "user=carol", f"public_key={EC1}")
		self.assertEqual(run.code, ExitCode.FAILED, run.text)
		self.assertEqual(run.steps(), ["install-dir", "install-file", "append"])

	def test_the_key_must_be_accepted_by_the_host_too(self) -> None:
		host = self.host()
		# Passes the local check (the blob names its type) but holds no key data, so the host's ssh-keygen refuses it.
		truncated = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 truncated"
		self.assertEqual(SCRIPT.PublicKeyLine.parse(truncated).text, truncated)
		run = self.answered(host, "action=add_key", "user=carol", f"public_key={truncated}")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("ssh-keygen on the host does not accept", run.text)
		self.assertEqual(run.changes(), [])

	def test_a_key_can_be_added_to_root(self) -> None:
		host = self.host()
		run = self.answered(host, "action=add_key", "user=root", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(host.files["/root/.ssh/authorized_keys"].content, ED3 + "\n")
		self.assertEqual(run.changes()[0], "install -d -m 700 -o root -g root /root/.ssh")


class RefusalTests(UsersCase):
	def test_a_private_key_never_reaches_a_command_a_dialog_or_the_log(self) -> None:
		for text in (
			f"-----BEGIN OPENSSH PRIVATE KEY----- {SENTINEL_BODY}",
			f"-----BEGIN RSA PRIVATE KEY-----\nMIIEow{'A' * 60}{SENTINEL_BODY}\n-----END RSA PRIVATE KEY-----",
			f"{ED1} -----BEGIN {SENTINEL_BODY}",
		):
			with self.subTest(text=text[:25]):
				run = self.run_with(self.host(), "action=add_key", "user=alice", f"public_key={text}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				everything = "\n".join([run.text, *[call.line for call in run.remote.calls], *run.ui.texts()])
				self.assertNotIn(SENTINEL_BODY, everything)
				self.assertEqual(run.changes(), [])
				self.assertFalse([display for display in run.displays() if "ssh-keygen" in display])

	def test_options_an_unknown_type_and_a_multi_line_value_are_refused_before_any_key_command(self) -> None:
		for text in (f'command="reboot" {ED1}', "ssh-dss AAAAB3NzaC1kc3MAAACB x", ED1 + "\n" + ED2):
			with self.subTest(text=text[:20]):
				run = self.run_with(self.host(), "action=add_key", "user=alice", f"public_key={text}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertFalse([display for display in run.displays() if "ssh-keygen" in display or display.startswith("getent")])
				self.assertEqual(run.changes(), [])

	def test_hostile_user_and_group_values_are_refused_before_any_host_command(self) -> None:
		for argument in (
			"user=bob;reboot",
			"user=bob && id",
			"user=$(id)",
			"user=`id`",
			"user=../etc",
			"user=-r",
			"user=bob\nroot",
			"user=ro ot",
			"user=" + "a" * 33,
			"group=wheel;id",
			"group=$(id)",
			"group=-g",
			"group=a..b",
		):
			with self.subTest(argument=argument):
				action = "add_to_group" if argument.startswith("group=") else "unlock"
				extra = ("user=carol",) if argument.startswith("group=") else ()
				run = self.run_with(self.host(), f"action={action}", argument, *extra)
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertFalse([display for display in run.displays() if display.startswith(("getent", "usermod", "passwd"))])
				self.assertEqual(run.changes(), [])

	def test_missing_unknown_and_system_accounts_are_refused(self) -> None:
		for user in ("nosuchuser", "daemon", "nobody"):
			with self.subTest(user=user):
				run = self.run_with(self.host(), "action=unlock", f"user={user}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertEqual(run.changes(), [])
		run = self.run_with(self.host(), "action=unlock")
		self.assertEqual(run.code, ExitCode.REFUSED)
		self.assertIn("`user` is required", run.text)

	def test_an_account_whose_home_is_not_under_home_or_root_gets_no_key_changes(self) -> None:
		run = self.answered(self.host(), "action=add_key", "user=svc-backup", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("not under /home or /root", run.text)
		self.assertEqual(run.changes(), [])

	def test_a_missing_home_directory_is_refused(self) -> None:
		run = self.answered(self.host(), "action=add_key", "user=olduser", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("does not exist", run.text)

	def test_a_symlinked_ssh_folder_or_key_file_is_refused_because_root_would_write_through_it(self) -> None:
		for link, target in (("/home/alice/.ssh", "/etc"), ("/home/alice/.ssh/authorized_keys", "/etc/passwd")):
			with self.subTest(link=link):
				host = self.host()
				host.links[link] = target
				run = self.answered(host, "action=add_key", "user=alice", f"public_key={ED3}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertEqual(run.changes(), [])

	def test_a_symlinked_home_that_stays_consistent_is_accepted(self) -> None:
		host = self.host()
		host.links["/home"] = "/var/home"
		run = self.answered(host, "action=add_key", "user=alice", f"public_key={ED3}")
		self.assertEqual(run.code, ExitCode.OK, run.text)

	def test_no_command_ever_creates_users_or_sets_passwords(self) -> None:
		for arguments in (
			("action=add_key", "user=carol", f"public_key={EC1}"),
			("action=remove_key", "user=bob"),
			("action=lock", "user=carol"),
			("action=unlock", "user=bob"),
			("action=add_to_group", "user=carol"),
			("action=list",),
		):
			with self.subTest(arguments=arguments[0]):
				run = UsersRun(self.host())
				run.ui.answer("confirm", True).answer("select", "0")
				run.run(*arguments)
				run.assert_no_forbidden()
		source = Path(__file__).resolve().parents[1].joinpath("linux", "33-users-ssh-keys.py").read_text(encoding="utf-8")
		for word in ("useradd", "userdel", "chpasswd", "newusers", "adduser", "deluser", "usermod -p"):
			self.assertNotIn(word, source)


class RemoveKeyTests(UsersCase):
	def test_removing_a_key_of_another_user_backs_up_and_keeps_owner_and_mode(self) -> None:
		host = self.host()
		host.files["/home/alice/.ssh/authorized_keys"].mode = "640"
		run = UsersRun(host, login="carol")
		run.ui.answer("select", "1").answer("confirm", True)
		code = run.run("action=remove_key", "user=alice")
		self.assertEqual(code, ExitCode.OK, run.text)
		self.assertEqual(run.steps(), ["cp", "replace"])
		self.assertEqual(run.changes()[0], f"cp -p /home/alice/.ssh/authorized_keys /home/alice/.ssh/authorized_keys.transitus-bak-{STAMP}")
		found = host.files["/home/alice/.ssh/authorized_keys"]
		self.assertEqual(found.content, ED1 + "\n")
		self.assertEqual((found.mode, found.owner, found.group), ("640", "alice", "alice"))
		self.assertEqual(host.files[f"/home/alice/.ssh/authorized_keys.transitus-bak-{STAMP}"].content, ED1 + "\n" + ED2 + "\n")
		run.assert_clean()

	def test_the_select_lists_fingerprints_with_line_numbers_and_the_confirm_is_a_danger_confirm(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", "0").answer("confirm", True).answer("text", "REMOVE MY OWN KEY alice")
		run.run("action=remove_key", "user=alice")
		(select,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "select"]
		self.assertEqual(
			[option.label for option in select.options], [f"line 1: {ED1_DIGEST} ED25519 256 bits alice@laptop", f"line 2: {ED2_DIGEST} ED25519 256 bits alice@workstation"]
		)
		(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
		self.assertTrue(confirm.danger)
		for body in (ED1.split(" ")[1], ED2.split(" ")[1]):
			self.assertNotIn(body, "\n".join([run.text, *run.ui.texts()]))

	def test_a_key_of_another_user_needs_no_typed_confirmation(self) -> None:
		host = self.host()
		host.files["/home/bob/.ssh/authorized_keys"].content = RSA1 + "\n" + ED3 + "\n"
		run = UsersRun(host)
		run.ui.answer("select", "0").answer("confirm", True)
		self.assertEqual(run.run("action=remove_key", "user=bob"), ExitCode.OK, run.text)
		self.assertEqual(run.ui.prompts[-1].dialog, "confirm")
		self.assertEqual(host.keys_of("bob"), ED3 + "\n")
		run.assert_clean()

	def test_the_last_key_of_another_user_may_be_removed_and_leaves_an_empty_file(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", "0").answer("confirm", True)
		self.assertEqual(run.run("action=remove_key", "user=bob"), ExitCode.OK, run.text)
		found = host.files["/home/bob/.ssh/authorized_keys"]
		self.assertEqual((found.content, found.mode, found.owner), ("", "600", "bob"))

	def test_the_login_users_own_key_needs_a_typed_confirmation(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", "0").answer("confirm", True).answer("text", "REMOVE MY OWN KEY alice")
		self.assertEqual(run.run("action=remove_key", "user=alice"), ExitCode.OK, run.text)
		(typed,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "text"]
		self.assertIn("Type REMOVE MY OWN KEY alice to go ahead", typed.text)
		self.assertEqual(host.keys_of("alice"), ED2 + "\n")

	def test_a_dismissed_typed_confirmation_removes_nothing(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", "0").answer("confirm", True).answer("text", None)
		self.assertEqual(run.run("action=remove_key", "user=alice"), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(host.keys_of("alice"), ED1 + "\n" + ED2 + "\n")

	def test_the_last_key_of_the_login_user_is_refused_before_any_dialog(self) -> None:
		host = self.host()
		host.files["/home/alice/.ssh/authorized_keys"].content = ED1 + "\n"
		run = self.run_with(host, "action=remove_key", "user=alice")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("last key", run.text)
		self.assertEqual(run.ui.prompts, [])
		self.assertEqual(run.changes(), [])

	def test_the_last_key_of_root_is_refused_when_root_is_the_login(self) -> None:
		host = self.host()
		host.dirs["/root/.ssh"] = HostDir("700", "root", "root")
		host.files["/root/.ssh/authorized_keys"] = HostFile(ED3 + "\n", "600", "root", "root")
		run = self.run_with(host, "action=remove_key", "user=root", login="root", uid=0)
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertEqual(run.changes(), [])

	def test_comments_blank_lines_and_option_lines_keep_their_line_numbers_and_stay(self) -> None:
		host = self.host()
		options = f'from="10.0.0.0/8",no-pty {ED2}'
		host.files["/home/alice/.ssh/authorized_keys"].content = f"# admin keys\n\n{ED1}\n# ci\n{options}\n{ED3}\n"
		run = UsersRun(host)
		run.ui.answer("select", "1").answer("confirm", True).answer("text", "REMOVE MY OWN KEY alice")
		self.assertEqual(run.run("action=remove_key", "user=alice"), ExitCode.OK, run.text)
		(select,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "select"]
		self.assertEqual([option.label.split(":")[0] for option in select.options if option.label], ["line 3", "line 5", "line 6"])
		self.assertEqual(host.keys_of("alice"), f"# admin keys\n\n{ED1}\n# ci\n{ED3}\n")

	def test_a_file_ssh_keygen_cannot_pair_with_its_lines_is_refused(self) -> None:
		host = self.host()
		host.files["/home/alice/.ssh/authorized_keys"].content = ED1 + "\nnot a key line\n" + ED2 + "\n"
		run = self.run_with(host, "action=remove_key", "user=alice")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertIn("edit the file by hand", run.text)

	def test_a_dismissed_select_cancels_without_changes(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", None)
		self.assertEqual(run.run("action=remove_key", "user=bob"), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])

	def test_no_file_or_no_key_means_nothing_to_remove(self) -> None:
		for user in ("carol", "root"):
			with self.subTest(user=user):
				run = self.run_with(self.host(), "action=remove_key", f"user={user}")
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertEqual(run.changes(), [])

	def test_a_declined_confirmation_removes_nothing(self) -> None:
		host = self.host()
		run = UsersRun(host)
		run.ui.answer("select", "0").answer("confirm", False)
		self.assertEqual(run.run("action=remove_key", "user=bob"), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		run.log.assert_nothing_applied_after_decline()
		self.assertEqual(host.mutations, [])


class LockTests(UsersCase):
	def test_lock_and_unlock_on_every_distribution(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				host = self.host(distro)
				run = self.answered(host, "action=lock", "user=carol")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertEqual(run.changes(), ["usermod -L carol"])
				self.assertTrue(host.locked["carol"])
				(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
				self.assertTrue(confirm.danger)
				self.assertIn("locks the password only", run.text)
				self.assertRegex(run.text, r"(?m)^carol +(locked|open)")
				run.assert_clean()
				again = self.answered(host, "action=unlock", "user=carol")
				self.assertEqual(again.changes(), ["usermod -U carol"])
				self.assertFalse(host.locked["carol"])
				(plain,) = [prompt for prompt in again.ui.prompts if prompt.dialog == "confirm"]
				self.assertFalse(plain.danger)

	def test_root_and_the_login_user_are_never_locked(self) -> None:
		for user, login in (("root", "alice"), ("root", "root"), ("alice", "alice")):
			with self.subTest(user=user, login=login):
				host = self.host()
				run = self.answered(host, "action=lock", f"user={user}", login=login)
				self.assertEqual(run.code, ExitCode.REFUSED, run.text)
				self.assertEqual(run.changes(), [])
				self.assertFalse(host.locked[user])

	def test_an_account_already_in_the_wanted_state_is_skipped(self) -> None:
		host = self.host()
		for action, user in (("lock", "bob"), ("unlock", "carol")):
			with self.subTest(action=action):
				run = UsersRun(host)
				self.assertEqual(run.run(f"action={action}", f"user={user}"), ExitCode.OK, run.text)
				self.assertEqual(run.changes(), [])
				self.assertEqual(run.ui.prompts, [])
				self.assertIn("nothing to do", run.text)

	def test_the_dry_run_changes_nothing(self) -> None:
		host = self.host()
		run = self.run_with(host, "action=lock", "user=carol", "dry_run_only=true")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		self.assertEqual(run.changes(), [])
		self.assertFalse(host.locked["carol"])
		self.assertIn("usermod -L carol", run.text)
		run.assert_clean()

	def test_a_declined_lock_changes_nothing(self) -> None:
		host = self.host()
		run = self.answered(host, "action=lock", "user=carol", confirm=False)
		self.assertEqual(run.changes(), [])
		run.log.assert_nothing_applied_after_decline()


class GroupTests(UsersCase):
	def test_the_admin_group_is_wheel_on_rhel_and_suse_and_sudo_on_debian(self) -> None:
		for distro, group in (("rhel9", "wheel"), ("sles15", "wheel"), ("debian12", "sudo"), ("ubuntu2404", "sudo")):
			with self.subTest(distro=distro):
				host = self.host(distro)
				run = self.answered(host, "action=add_to_group", "user=carol")
				self.assertEqual(run.code, ExitCode.OK, run.text)
				self.assertEqual(run.changes(), [f"usermod -aG {group} carol"])
				self.assertIn(group, host.groups["carol"])
				self.assertEqual(host.groups["carol"][0], host.primary("carol"))
				(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
				self.assertTrue(confirm.danger)
				run.assert_clean()

	def test_suse_without_wheel_falls_back_to_sudo_and_a_host_with_neither_is_refused(self) -> None:
		host = self.host("sles15")
		host.group_names = {"sudo", "users", "developers"}
		run = self.answered(host, "action=add_to_group", "user=carol")
		self.assertEqual(run.changes(), ["usermod -aG sudo carol"])
		host = self.host("rhel9")
		host.group_names = {"users", "developers"}
		refused = self.run_with(host, "action=add_to_group", "user=carol")
		self.assertEqual(refused.code, ExitCode.REFUSED, refused.text)
		self.assertEqual(refused.changes(), [])

	def test_a_named_group_is_appended_with_a_plain_confirmation(self) -> None:
		host = self.host()
		run = self.answered(host, "action=add_to_group", "user=carol", "group=developers")
		self.assertEqual(run.changes(), ["usermod -aG developers carol"])
		(confirm,) = [prompt for prompt in run.ui.prompts if prompt.dialog == "confirm"]
		self.assertFalse(confirm.danger)
		self.assertEqual(host.groups["carol"], ["carol", "developers"])

	def test_every_group_command_uses_the_append_flag(self) -> None:
		for group in ("developers", None):
			host = self.host("debian12")
			arguments = ["action=add_to_group", "user=carol"] + ([f"group={group}"] if group else [])
			run = self.answered(host, *arguments)
			for display in run.changes():
				self.assertTrue(display.startswith("usermod -aG "), display)

	def test_a_missing_group_is_refused_and_a_member_is_skipped(self) -> None:
		host = self.host()
		run = self.run_with(host, "action=add_to_group", "user=carol", "group=nosuchgroup")
		self.assertEqual(run.code, ExitCode.REFUSED, run.text)
		self.assertEqual(run.changes(), [])
		member = UsersRun(host)
		self.assertEqual(member.run("action=add_to_group", "user=alice"), ExitCode.OK, member.text)
		self.assertEqual(member.changes(), [])
		self.assertIn("nothing to do", member.text)

	def test_a_dry_run_and_a_decline_change_nothing(self) -> None:
		host = self.host()
		dry = self.run_with(host, "action=add_to_group", "user=carol", "dry_run_only=true")
		self.assertEqual(dry.changes(), [])
		declined = self.answered(host, "action=add_to_group", "user=carol", confirm=False)
		self.assertEqual(declined.changes(), [])
		declined.log.assert_nothing_applied_after_decline()
		self.assertEqual(host.groups["carol"], ["carol"])


class ResultTests(UsersCase):
	def test_an_added_key_reports_the_action_the_user_count_the_key_count_and_the_table(self) -> None:
		run = self.answered(self.host("rhel9"), "action=add_key", "user=carol", f"public_key={EC1}")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		rows = run.rows()
		self.assertEqual({label: value for label, value in rows.items() if label not in ("Host", "Changes applied")}, {"Action": "add_key", "Users": "1"})
		self.assertEqual(ResultReview.repeats(run.result), [])
		after = next(section for section in run.result.sections if section.title == "After the change")
		self.assertTrue(after.monospace)
		self.assertRegex(after.text or "", r"User\s+Password\s+Groups\s+Keys")
		self.assertRegex(after.text or "", r"(?m)carol\s+\S+\s+.*1\s*$")
		for text in run.reporter.texts():
			run.vault.assert_absent(text, "the result")
			self.assertNotIn(EC1.split()[1], text)

	def test_a_lock_reports_no_key_count(self) -> None:
		run = self.answered(self.host("rhel9"), "action=lock", "user=carol")
		self.assertEqual(run.code, ExitCode.OK, run.text)
		rows = run.rows()
		self.assertEqual((rows["Action"], rows["Users"]), ("lock", "1"))
		notes = next(section for section in run.result.sections if section.title == "Notes")
		self.assertIn("usermod -L locks the password only", notes.text or "")

	def test_a_declined_change_reports_information_and_no_after_table(self) -> None:
		run = self.answered(self.host("rhel9"), "action=lock", "user=carol", confirm=False)
		self.assertEqual(run.result.status, ResultStatus.INFO)
		self.assertNotIn("Users", run.rows())
		self.assertEqual([section.title for section in run.result.sections if section.title == "After the change"], [])


class SdkRunTests(UsersCase):
	def test_a_full_add_through_the_fake_sdk_client(self) -> None:
		host = self.host("debian12")
		table = CommandTable().with_sudo_cached().add_handler(host)
		ui = FakeUi().answer("confirm", True)
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("debian12", 1000))
		lines: list[str] = []
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=["action=add_key", "user=carol", f"public_key={EC1}"], out=lines.append).run(
			SCRIPT.UsersKeysTask()
		)
		self.assertEqual(code, ExitCode.OK, lines)
		self.assertEqual(
			host.mutations,
			[
				("install-dir", "/home/carol/.ssh"),
				("install-file", "/home/carol/.ssh/authorized_keys"),
				("append", "/home/carol/.ssh/authorized_keys"),
				("chmod", "/home/carol/.ssh/authorized_keys"),
			],
		)
		self.assertEqual(host.files["/home/carol/.ssh/authorized_keys"].content, EC1 + "\n")
		self.assertTrue(client.closed)
		self.assertEqual(
			[
				method
				for method, _ in client.calls
				if method not in ("tabs.run_command", "tabs.list", "sessions.get", "run.info", "run.set_progress", "run.set_result", "ui.confirm")
			],
			[],
		)
		ui.assert_all_used()


# endregion
