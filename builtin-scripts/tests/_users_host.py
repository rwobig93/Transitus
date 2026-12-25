"""A simulated host for the tests of the user scripts (`12-users-list`, `13-user-ssh-keys`, `14-user-account`): the accounts of the authored
fixtures, their lock state and groups, the home directories with `.ssh` folders and key files, and the commands of the scripts answered by their exact words."""

# region Imports

# Python native packages
import base64
import hashlib
import re
import shlex
import struct
import unittest
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

# Local packages
from transitus_sysadmin import BatchRead, Choice, Command, CommandResult, ExitCode, PrivilegeMode, RefusedError, RunResult, SysadminRunner, SysadminTask
from transitus_sysadmin.protocols import SecretRef
from transitus_sysadmin.testing import (
	Answer,
	CommandTable,
	EventLog,
	FakeBinding,
	FakeRemote,
	FakeReporter,
	FakeUi,
	Fixture,
	FixtureSet,
	Invocation,
	ProbeOutput,
	SecretVault,
)

# endregion

# region Globals


FIXTURE_SLUG = "users"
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
# Not a usable key, but one of the shape and size of an 8192 bit one.
RSA8192 = "ssh-rsa " + base64.b64encode(b"\0\0\0\7ssh-rsa\0\0\0\3\1\0\1" + struct.pack(">I", 1025) + b"\0" + b"\xa5" * 1024).decode() + " bob@vault"
EC1 = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBCVNL00jYBvzwrLkmdurbo+HpTurJ0pKv17x4mhXqkE73KV7IE3hD80bZHvIRT1wR76ijV6yV04i8k1jdmJSdlg= carol@phone"
ED3_DIGEST = "SHA256:+hku0PZ5VeExpag37o7RDaQkkkMbIl8G/k3cXCFkVt4"
EC1_DIGEST = "SHA256:/qKA11R/T6vlJ3IlPFeAThUfAbf7VbYw04oRYhxfssY"
ED1_DIGEST = "SHA256:f69wg9F24hdNYJMXFYfonAVp98nlqMNJgCilMrw5iOs"
ED2_DIGEST = "SHA256:TQoS9neMk5C65swn6r4vcRAaYhuJ0RcwEcJ8BT9Iyb0"
RSA1_DIGEST = "SHA256:mikH8nhGDvtAqOHkqhKWuEPwV1Hbdt7rsavJb08S93g"
# The `Command.sh` scripts of the script, word for word; a script that changes one fails the strict table.
KEYGEN_STDIN = 'printf "%s\\n" "$1" | ssh-keygen -lf -'
APPEND_SCRIPT = 'if [ -s "$2" ] && [ -n "$(tail -c 1 "$2")" ]; then printf "\\n" >> "$2"; fi; printf "%s\\n" "$1" >> "$2"'
BACKUP_SCRIPT = 'if [ -e "$2" ] || [ -L "$2" ]; then echo "$2 already exists"; exit 1; fi; cp -p -- "$1" "$2"'
REPLACE_SCRIPT = (
	'umask 077; while IFS= read -r l || [ -n "$l" ]; do h=$(printf "%s" "$l" | sha256sum); [ "${h%% *}" = "$1" ] && break; done < "$2"; '
	'[ -n "$l" ] || { echo "the key is no longer in $2"; exit 1; }; '
	't=$(mktemp "$2.transitus-new.XXXXXX") || exit 1; cp --preserve=all "$2" "$t" || { rm -f "$t"; exit 1; }; '
	'grep -vxF -- "$l" "$2" > "$t"; s=$?; if [ "$s" -gt 1 ] || ! mv -f "$t" "$2"; then rm -f "$t"; exit 1; fi'
)
# What `Command.as_user` puts in front of a command; the user name is the group.
AS_USER = re.compile(r"runuser -u ([A-Za-z_][A-Za-z0-9_.-]*) -- ")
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
	"""The authored fixtures of `fixtures/<distro>/users/`, read once per distribution (reading them again for every host is slow on a bind mount)."""

	__loaded: ClassVar[dict[str, dict[str, Fixture]]] = {}

	@classmethod
	def of(cls, distro: str) -> dict[str, Fixture]:
		if distro not in cls.__loaded:
			cls.__loaded[distro] = {fixture.path.stem: fixture for fixture in FixtureSet.load(distro, FIXTURE_SLUG).fixtures}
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
	exact words (not a shell). A command run through `runuser` acts with that user's rights: their own home only, and only what they own and may
	write. Plug it into a table with `table.add_handler(host)`."""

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
	# Accounts `runuser` fails for, and paths their owner cannot write (immutable, read-only mount).
	blocked_users: set[str] = field(default_factory=set)
	unwritable: set[str] = field(default_factory=set)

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
		# The actor is whose rights the command has: a user name, or "" for the login user without root.
		actor = "root" if invocation.mode in ROOT_MODES else ""
		if words[:2] == ("runuser", "-u") and len(words) > 4 and words[3] == "--":
			if actor != "root":
				return self.__done(1, "runuser: may not be used by non-root users\n", False)
			actor, words = words[2], words[4:]
			if actor in self.blocked_users or actor not in self.passwd:
				return self.__done(1, "runuser: failed to execute\n", self.__changes(words))
		handlers: dict[str, Callable[[tuple[str, ...], str], Answer | None]] = {
			"true": self.__true,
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
			"usermod": self.__usermod,
		}
		handler = handlers.get(words[0])
		return handler(words, actor) if handler else None

	@staticmethod
	def __changes(words: tuple[str, ...]) -> bool:
		return words[0] in ("install", "chmod") or (words[0] == "sh" and words[2] != KEYGEN_STDIN)

	def __may_read(self, actor: str, path: str) -> bool:
		if actor == "root":
			return True
		if actor not in self.passwd:
			return False
		home = self.passwd[actor].split(":")[5]
		return path == home or path.startswith(home + "/")

	def __may_write(self, actor: str, path: str) -> bool:
		if actor == "root":
			return True
		if not self.__may_read(actor, path) or path in self.unwritable:
			return False
		entry = self.files.get(path) or self.dirs.get(path)
		return entry is None or (entry.owner == actor and int(entry.mode[0]) & 2 != 0)

	def __may_create(self, actor: str, path: str) -> bool:
		return self.__may_write(actor, path.rpartition("/")[0]) and self.__may_write(actor, path)

	# region Reads

	@staticmethod
	def __done(code: int, output: str, mutates: bool) -> Answer:
		return Answer(CommandResult(code, output), mutates=mutates)

	def __true(self, words: tuple[str, ...], actor: str) -> Answer | None:
		return self.__done(0, "", False) if words == ("true",) else None

	def __getent(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if words == ("getent", "passwd"):
			return self.__done(0, self.fixtures["getent-passwd"].output, False)
		if len(words) == 3 and words[1] == "passwd":
			line = self.passwd.get(words[2])
			return self.__done(0, line + "\n", False) if line else self.__done(2, "", False)
		if len(words) == 3 and words[1] == "group":
			return self.__done(0, f"{words[2]}:x:1500:\n", False) if words[2] in self.group_names else self.__done(2, "", False)
		return None

	def __passwd(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 3 or words[1] != "-S":
			return None
		if actor != "root":
			return self.__done(1, "passwd: Permission denied.\n", False)
		if words[2] not in self.passwd:
			return self.__done(1, f"passwd: user '{words[2]}' does not exist\n", False)
		state = "locked" if self.locked[words[2]] else "open"
		return self.__done(0, f"{words[2]} {self.flags[state]} 2025-09-30 0 99999 7 -1{self.flags[state + '_text']}\n", False)

	def __id(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 3 or words[1] not in ("-nG", "-gn"):
			return None
		if words[2] not in self.groups:
			return self.__done(1, f"id: '{words[2]}': no such user\n", False)
		return self.__done(0, (" ".join(self.groups[words[2]]) if words[1] == "-nG" else self.primary(words[2])) + "\n", False)

	def __date(self, words: tuple[str, ...], actor: str) -> Answer | None:
		return self.__done(0, STAMP + "\n", False) if words == ("date", "+%Y%m%d-%H%M%S") else None

	def __test(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 3 or words[1] not in ("-d", "-f", "-w"):
			return None
		path = words[2]
		if not self.__may_read(actor, path):
			return self.__done(1, "", False)
		if words[1] == "-w":
			return self.__done(0 if self.__may_write(actor, path) else 1, "", False)
		exists = (path in self.homes or path in self.dirs) if words[1] == "-d" else path in self.files
		return self.__done(0 if exists else 1, "", False)

	def __readlink(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 4 or words[1:3] != ("-f", "--"):
			return None
		path = words[3]
		for link, target in self.links.items():
			if path == link or path.startswith(link + "/"):
				path = target + path[len(link) :]
		return self.__done(0, path + "\n", False)

	def __cat(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 2:
			return None
		found = self.files.get(words[1])
		if found is None or not self.__may_read(actor, words[1]):
			return self.__done(1, f"cat: {words[1]}: No such file or directory\n", False)
		return self.__done(0, found.content, False)

	def __grep(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 5 or words[1:3] != ("-qxF", "--"):
			return None
		found = self.files.get(words[4])
		if found is None or not self.__may_read(actor, words[4]):
			return self.__done(2, f"grep: {words[4]}: No such file or directory\n", False)
		return self.__done(0 if words[3] in found.content.splitlines() else 1, "", False)

	def __ssh_keygen(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 3 or words[1] != "-lf":
			return None
		found = self.files.get(words[2])
		if found is None or not self.__may_read(actor, words[2]):
			return self.__done(255, f"{words[2]}: No such file or directory\n", False)
		return self.__fingerprints(found.content, words[2])

	def __fingerprints(self, content: str, name: str) -> Answer:
		lines = [KeyMath.fingerprint(line) for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")]
		found = [line for line in lines if line is not None]
		if not found:
			return self.__done(255, f"{name} is not a public key file.\n", False)
		return self.__done(0, "".join(line + "\n" for line in found), False)

	def __sshd(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 4 or words[1:3] != ("-T", "-C") or not re.fullmatch(r"user=[a-z][a-z0-9_-]*,host=localhost,addr=127\.0\.0\.1", words[3]):
			return None
		if actor != "root" or self.sshd_exit != 0:
			return self.__done(self.sshd_exit or 255, "sshd: no hostkeys available -- exiting.\n", False)
		output = self.fixtures["sshd-T"].output
		if self.key_files is not None:
			output = re.sub(r"(?m)^authorizedkeysfile .*$", f"authorizedkeysfile {self.key_files}", output)
		return self.__done(0, output, False)

	def __getenforce(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if words != ("getenforce",):
			return None
		if self.selinux_mode is None:
			return self.__done(self.fixtures["getenforce"].exit_code or 127, self.fixtures["getenforce"].output, False)
		return self.__done(0, self.selinux_mode + "\n", False)

	# endregion

	# region Changes

	def __sh(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) < 4 or words[1] != "-c" or words[3] != "transitus-sh":
			return None
		script, args = words[2], words[4:]
		if script == KEYGEN_STDIN:
			return self.__fingerprints(args[0] + "\n", "(stdin)")
		if script == 'command -v "$1"':
			return self.__done(0 if args == ("restorecon",) and self.restorecon_present else 1, "/usr/sbin/restorecon\n" if self.restorecon_present else "", False)
		if script == APPEND_SCRIPT:
			return self.__append(args, actor)
		if script == BACKUP_SCRIPT:
			return self.__backup(args, actor)
		if script == REPLACE_SCRIPT:
			return self.__replace(args, actor)
		return None

	def __append(self, args: tuple[str, ...], actor: str) -> Answer:
		line, path = args
		self.mutations.append(("append", path))
		found = self.files.get(path)
		if found is None or not self.__may_write(actor, path) or self.append_exit:
			return self.__done(self.append_exit or 1, "transitus-sh: Permission denied\n", True)
		found.content += ("" if found.content == "" or found.content.endswith("\n") else "\n") + line + "\n"
		return self.__done(0, "", True)

	def __backup(self, args: tuple[str, ...], actor: str) -> Answer:
		path, backup = args
		if backup in self.files or backup in self.dirs or backup in self.links:
			return self.__done(1, f"{backup} already exists\n", True)
		if path not in self.files or not self.__may_create(actor, backup):
			return self.__done(1, "cp: Permission denied\n", True)
		self.mutations.append(("backup", backup))
		source = self.files[path]
		self.files[backup] = HostFile(source.content, source.mode, actor, self.primary(actor), source.context)
		return self.__done(0, "", True)

	def __replace(self, args: tuple[str, ...], actor: str) -> Answer:
		digest, path = args
		self.mutations.append(("replace", path))
		found = self.files.get(path)
		if found is None or not self.__may_create(actor, path):
			return self.__done(1, "", True)
		line = next((line for line in found.content.splitlines() if hashlib.sha256(line.encode()).hexdigest() == digest), None)
		if line is None:
			return self.__done(1, f"the key is no longer in {path}\n", True)
		found.content = "".join(kept + "\n" for kept in found.content.splitlines() if kept != line)
		return self.__done(0, "", True)

	def __install(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if words[:3] == ("install", "-d", "-m") and len(words) == 5:
			path = words[4]
			if not self.__may_create(actor, path):
				return self.__done(1, "install: Permission denied\n", True)
			self.mutations.append(("install-dir", path))
			self.dirs[path] = HostDir(words[3], actor, self.primary(actor))
			return self.__done(0, "", True)
		if words[:2] == ("install", "-m") and len(words) == 5 and words[3] == "/dev/null":
			path = words[4]
			if not self.__may_create(actor, path):
				return self.__done(1, "install: Permission denied\n", True)
			self.mutations.append(("install-file", path))
			self.files[path] = HostFile("", words[2], actor, self.primary(actor))
			return self.__done(0, "", True)
		return None

	def __chmod(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 3 or words[2] not in self.files:
			return None
		if not self.__may_write(actor, words[2]):
			return self.__done(1, "chmod: Operation not permitted\n", True)
		self.mutations.append(("chmod", words[2]))
		self.files[words[2]].mode = words[1]
		return self.__done(0, "", True)

	def __restorecon(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if len(words) != 4 or words[1] != "--" or actor != "root":
			return None
		for path in words[2:]:
			self.mutations.append(("restorecon", path))
			entry = self.dirs.get(path) or self.files.get(path)
			if entry is not None:
				entry.context = SSH_ENVIRONMENT
		return self.__done(0, "", True)

	def __usermod(self, words: tuple[str, ...], actor: str) -> Answer | None:
		if actor != "root":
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


class UnattendedUi(FakeUi):
	"""A run nobody can answer: every list dialog is refused like the host does."""

	def select(self, text: str, options: Sequence[Choice], *, title: str | None = None, default: str | None = None) -> str | None:
		raise RefusedError("no one can answer dialogs in this run")

	def checklist(self, text: str, options: Sequence[Choice], *, title: str | None = None, minimum: int | None = None, maximum: int | None = None) -> list[str] | None:
		raise RefusedError("no one can answer dialogs in this run")


class HostRun:
	"""One run of a user script against a `SimulatedUsersHost`; `factory` makes the task of the script under test, `login` is the account of the tab
	and sudo works without a password."""

	factory: ClassVar[type[SysadminTask]]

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
		self.code = SysadminRunner(FakeBinding(self.remote, self.ui, self.reporter), argv=list(argv), out=self.output.append).run(self.factory())
		return self.code

	@property
	def result(self) -> RunResult:
		assert self.reporter.results, "the run reported no result"
		return self.reporter.results[-1]

	def rows(self) -> dict[str, str]:
		return {row.label: row.value for row in self.result.rows}

	@staticmethod
	def parts(call: Any) -> list[str]:
		"""The commands of one call: the parts of a batched read, or the command itself."""
		words = tuple(shlex.split(call.display))
		user = words[:4] if words[:2] == ("runuser", "-u") else ()
		batch = BatchRead.split(words[len(user) :])
		return [shlex.join((*user, *part)) for _, part in batch] if batch is not None else [call.display]

	def displays(self) -> list[str]:
		"""Every command that ran, each part of a batched read as its own line."""
		return [display for call in self.remote.calls for display in self.parts(call)]

	def changes(self) -> list[str]:
		"""The commands that changed the host, in order."""
		return [call.display for call in self.remote.calls if call.mutates]

	def steps(self) -> list[str]:
		"""The changing commands as short names, in order."""
		return [self.step(display) for display in self.changes()]

	@staticmethod
	def step(display: str) -> str:
		display = AS_USER.sub("", display, count=1)
		if BACKUP_SCRIPT in display:
			return "cp"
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


class StoppedRemote(FakeRemote):
	"""The tab of `run`, where the batch of the account `user` ends with exit `code` after its first `sections` parts; with all of them, a signal
	ended the second part."""

	def __init__(self, run: HostRun, user: str, sections: int, code: int) -> None:
		super().__init__(run.table, probe=ProbeOutput(run.host.distro, 1000, "carol"), log=run.log, vault=run.vault)
		self.__user = user
		self.__sections = sections
		self.__code = code

	def run(self, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE, secret: SecretRef | None = None, secret_prompt: str | None = None) -> CommandResult:
		result = super().run(command, mode=mode, secret=secret, secret_prompt=secret_prompt)
		parts = re.findall(r"@@[a-z]+\d+\n.*?\n@@=\d+\n", result.output, re.DOTALL)
		if command.run_as != self.__user or not parts:
			return result
		if self.__sections == len(parts):
			parts[1] = re.sub(r"@@=\d+", "@@=137", parts[1])
			return CommandResult(self.__code, "".join(parts) + "@@end\n")
		return CommandResult(self.__code, "".join(parts[: self.__sections]))


class HostCase(unittest.TestCase):
	"""The helpers of a test class; `run_class` is the `HostRun` subclass of the script under test."""

	run_class: ClassVar[type[HostRun]]

	def host(self, distro: str = "rhel9", *, selinux: str | None = None, restorecon: bool | None = None, append_exit: int = 0) -> SimulatedUsersHost:
		return SimulatedUsersHost(distro, selinux=selinux, restorecon=restorecon, append_exit=append_exit)

	def run_with(self, host: SimulatedUsersHost, *argv: str, login: str = "alice", uid: int = 1000) -> HostRun:
		"""A run without scripted answers (a dry run, a refusal or a read-only list)."""
		run = self.run_class(host, uid=uid, login=login)
		run.run(*argv)
		return run

	def answered(self, host: SimulatedUsersHost, *argv: str, confirm: bool = True, login: str = "alice") -> HostRun:
		"""A run whose one dialog is the confirmation of the plan."""
		run = self.run_class(host, login=login)
		run.ui.answer("confirm", confirm)
		run.run(*argv)
		return run


# endregion
