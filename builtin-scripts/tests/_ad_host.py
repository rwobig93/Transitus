"""A simulated host for the Active Directory join and leave scripts: realmd, SSSD, authselect/PAM, sudoers and the files the
scripts write, answering the scripts' exact command words (not a shell). Read-only answers come from the authored fixtures in
`tests/fixtures/<distro>/ad-join/`; changes update the state, so a second run sees the first run's result."""

# region Imports

# Python native packages
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from types import ModuleType

# Local packages
from transitus_sysadmin import Command, CommandResult, ExitCode, PrivilegeMode, ResultSection, RunResult, SecretRef, SysadminRunner, SysadminTask
from transitus_sysadmin.active_directory import ABSENT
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
	ScriptLoader,
	SecretVault,
)

# endregion

# region Globals

JOIN: ModuleType = ScriptLoader.load("ad-join")
LEAVE: ModuleType = ScriptLoader.load("ad-leave")
DOMAIN = "corp.example.com"
OTHER_DOMAIN = "other.example.org"
STAMP = "20261021-101500"
SRV_NAME = f"_ldap._tcp.dc._msdcs.{DOMAIN}"
FAMILIES = {"rhel9": "rhel", "fedora41": "rhel", "ubuntu2404": "debian", "debian12": "debian", "sles15": "suse"}
WRITE_FILE_PREFIX = "umask 077; t=$(mktemp"
# The `Command.sh` scripts of the two scripts, word for word; a script that changes one fails the strict table.
READ_SCRIPT = 'if [ -e "$1" ]; then cat "$1"; else echo @@absent; fi'
BACKUP_SCRIPT = 'umask 077; d=$1; shift; mkdir -p "$d" || exit 1; for f in "$@"; do if [ -e "$f" ]; then cp -p "$f" "$d/" || exit 1; fi; done'
AUTHSELECT_RECORD_SCRIPT = 'umask 077; authselect current > "$1" 2>&1 || [ -s "$1" ]'
MKDIR_SCRIPT = '[ -d "$1" ] || mkdir -m 0711 "$1"'
RECORDS_SCRIPT = 'for f in /root/transitus-backup-*/authselect-before-join.txt; do if [ -f "$f" ]; then echo "$f"; fi; done'

# endregion


# region Classes


@dataclass
class HostFile:
	content: str
	mode: str


@dataclass
class SimulatedAdHost:
	"""The state of one host; plug it into a table with `table.add_handler(host)`."""

	distro: str = "rhel9"
	packages_installed: bool = False
	joined: bool = False
	other_domain: str | None = None
	hostname: str = "web01.corp.example.com"
	ntp_synced: bool = True
	skew_s: float = 0.000012345
	srv: bool = True
	missing_tools: set[str] = field(default_factory=set)
	closed_ports: set[str] = field(default_factory=set)
	server_software: tuple[str, ...] = ("active-directory",)
	policy: str = "allow-realm-logins"
	permitted_groups: list[str] = field(default_factory=list)
	permitted_logins: list[str] = field(default_factory=list)
	authselect_profile: str | None = "sssd"
	authselect_features: list[str] = field(default_factory=list)
	oddjobd_enabled: bool = False
	pam_mkhomedir: bool = False
	config_check_ok: bool = True
	visudo_ok: bool = True
	local_users: list[str] = field(default_factory=lambda: ["root", "alice"])
	login_groups: list[str] = field(default_factory=lambda: ["alice", "wheel"])
	files: dict[str, HostFile] = field(default_factory=dict)
	backups: dict[str, list[str]] = field(default_factory=dict)
	join_words: list[tuple[str, ...]] = field(default_factory=list)

	def __post_init__(self) -> None:
		self.fixtures: dict[str, Fixture] = {fixture.path.stem: fixture for fixture in FixtureSet.load(self.distro, "ad-join").fixtures}
		if self.family == "debian":
			self.missing_tools.add("chronyc")
		if self.family == "rhel" and not self.authselect_features and "authselect-current" in self.fixtures:
			self.authselect_features = [line[2:] for line in self.fixtures["authselect-current"].output.splitlines() if line.startswith("- ")]

	@property
	def family(self) -> str:
		return FAMILIES[self.distro]

	@property
	def packages(self) -> tuple[str, ...]:
		packages: tuple[str, ...] = JOIN.PACKAGES[JOIN.DistroFamily(self.family)]
		return packages

	@classmethod
	def joined_host(cls, distro: str = "rhel9") -> "SimulatedAdHost":
		"""A host 10-ad-join.py joined with the defaults (drop-in written, home directories on)."""
		host = cls(distro, packages_installed=True, joined=True, oddjobd_enabled=True, pam_mkhomedir=True)
		host.authselect_features = [*host.authselect_features, "with-mkhomedir"]
		host.files[JOIN.DROP_IN] = HostFile("\n".join([JOIN.MANAGED_HEADER, f"[domain/{DOMAIN}]", "use_fully_qualified_names = True"]), "0600")
		return host

	@classmethod
	def with_realms(cls, count: int, distro: str = "rhel9") -> "SimulatedAdHost":
		"""A host whose `realm list` shows `count` joined realms: none (realmd installed, nothing joined), one (`DOMAIN`) or two (`DOMAIN` and `other.example.org`)."""
		if count not in (0, 1, 2):
			raise ValueError("the simulator shows no, one or two realms")
		host = cls.joined_host(distro) if count else cls(distro, packages_installed=True)
		if count == 2:
			host.other_domain = OTHER_DOMAIN
		return host

	def add_record(self, profile: str | None, *features: str, stamp: str = STAMP) -> str:
		"""A transitus backup that recorded the authselect profile before a join."""
		path = f"{JOIN.BACKUP_PREFIX}{stamp}/{JOIN.AUTHSELECT_RECORD}"
		self.files[path] = HostFile(self.__authselect_text(profile, list(features)), "0600")
		return path

	def __call__(self, invocation: Invocation) -> Answer | None:
		words = invocation.words
		if not words:
			return None
		if words[0] in self.missing_tools:
			return self.__done(127, f"env: '{words[0]}': No such file or directory\n", None)
		handlers: dict[str, Callable[[tuple[str, ...]], Answer | None]] = {
			"date": self.__date,
			"hostnamectl": self.__hostname,
			"hostname": self.__hostname,
			"resolvectl": self.__resolvectl,
			"cat": self.__cat,
			"host": self.__host,
			"dig": self.__dig,
			"timedatectl": self.__timedatectl,
			"chronyc": self.__chronyc,
			"timeout": self.__port,
			"realm": self.__realm,
			"rpm": self.__rpm,
			"dpkg-query": self.__dpkg,
			"dnf": self.__install,
			"yum": self.__install,
			"zypper": self.__install,
			"apt-get": self.__install,
			"sh": self.__sh,
			"authselect": self.__authselect,
			"systemctl": self.__systemctl,
			"grep": self.__grep,
			"pam-auth-update": self.__pam_update,
			"pam-config": self.__pam_update,
			"sssctl": self.__sssctl,
			"sss_cache": lambda _: self.__done(0, "", True),
			"rm": self.__rm,
			"visudo": self.__visudo,
			"install": self.__install_file,
			"cut": self.__cut,
			"id": self.__id,
			"getent": self.__getent,
			"klist": self.__klist,
		}
		handler = handlers.get(words[0])
		return handler(words) if handler else None

	# region Reads

	def __date(self, words: tuple[str, ...]) -> Answer | None:
		return self.__done(0, STAMP + "\n", False) if words == ("date", "+%Y%m%d-%H%M%S") else None

	def __hostname(self, words: tuple[str, ...]) -> Answer | None:
		return self.__done(0, self.hostname + "\n", False)

	def __resolvectl(self, words: tuple[str, ...]) -> Answer | None:
		if "resolvectl-status" in self.fixtures:
			return self.__fixture("resolvectl-status")
		return self.__done(1, "Failed to get global data: Unit dbus-org.freedesktop.resolve1.service not found.\n", False)

	def __cat(self, words: tuple[str, ...]) -> Answer | None:
		if words == ("cat", "/etc/resolv.conf"):
			return self.__done(0, "# Generated by NetworkManager\nsearch corp.example.com\nnameserver 10.0.0.10\n", False)
		return None

	def __host(self, words: tuple[str, ...]) -> Answer | None:
		if words != ("host", "-t", "SRV", SRV_NAME):
			return None
		return self.__fixture("host-srv") if self.srv else self.__done(1, f"Host {SRV_NAME} not found: 3(NXDOMAIN)\n", False)

	def __dig(self, words: tuple[str, ...]) -> Answer | None:
		if words != ("dig", "+short", "SRV", SRV_NAME):
			return None
		return self.__done(0, "0 100 389 dc1.corp.example.com.\n" if self.srv else "", False)

	def __timedatectl(self, words: tuple[str, ...]) -> Answer | None:
		if words == ("timedatectl", "show", "-p", "NTPSynchronized", "--value"):
			return self.__done(0, "yes\n" if self.ntp_synced else "no\n", False)
		if words == ("timedatectl", "timesync-status"):
			fixture = self.fixtures.get("timesync-status")
			if fixture is None:
				return self.__done(1, "Failed to query server: Unit systemd-timesyncd.service not found.\n", False)
			return self.__done(0, re.sub(r"Offset: \S+", f"Offset: +{self.skew_s * 1000:.3f}ms", fixture.output), False)
		return None

	def __chronyc(self, words: tuple[str, ...]) -> Answer | None:
		if words != ("chronyc", "tracking"):
			return None
		output = self.fixtures["chronyc-tracking"].output
		return self.__done(0, re.sub(r"System time     : \S+", f"System time     : {self.skew_s:.9f}", output), False)

	def __port(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 8 or words[1:6] != ("3", "bash", "-c", JOIN.PORT_SCRIPT, "transitus-sh"):
			return None
		if words[7] in self.closed_ports:
			return self.__done(1, f"transitus-sh: connect: Connection refused\ntransitus-sh: line 1: /dev/tcp/{words[6]}/{words[7]}: Connection refused\n", False)
		return self.__done(0, "", False)

	def __rpm(self, words: tuple[str, ...]) -> Answer | None:
		if words[1] != "-q":
			return None
		lines = [f"{name}-1.0-1.x86_64" if self.packages_installed else f"package {name} is not installed" for name in words[2:]]
		return self.__done(0 if self.packages_installed else len(words) - 2, "\n".join(lines) + "\n", False)

	def __dpkg(self, words: tuple[str, ...]) -> Answer | None:
		if words[1:4] != ("-W", "-f", "${Package} ${db:Status-Status}\\n"):
			return None
		if self.packages_installed:
			return self.__done(0, "".join(f"{name} installed\n" for name in words[4:]), False)
		return self.__done(1, "".join(f"dpkg-query: no packages found matching {name}\n" for name in words[4:]), False)

	def __cut(self, words: tuple[str, ...]) -> Answer | None:
		return self.__done(0, "".join(user + "\n" for user in self.local_users), False) if words == ("cut", "-d:", "-f1", "/etc/passwd") else None

	def __id(self, words: tuple[str, ...]) -> Answer | None:
		if words == ("id", "-nG"):
			return self.__done(0, " ".join(self.login_groups) + "\n", False)
		if len(words) == 2 and self.joined:
			return self.__done(0, f"uid=1855401104({words[1]}) gid=1855400513(domain users@{DOMAIN}) groups=1855400513(domain users@{DOMAIN})\n", False)
		return self.__done(1, f"id: '{words[-1]}': no such user\n", False)

	def __getent(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) == 3 and words[1] == "passwd" and self.joined:
			return self.__done(0, f"{words[2]}:*:1855401104:1855400513:Probe User:/home/{words[2]}:/bin/bash\n", False)
		return self.__done(2, "", False)

	def __klist(self, words: tuple[str, ...]) -> Answer | None:
		if not self.joined:
			return self.__done(1, "klist: Key table file '/etc/krb5.keytab' not found while starting keytab scan\n", False)
		return self.__done(0, "Keytab name: FILE:/etc/krb5.keytab\nKVNO Principal\n---- ----------------\n   2 WEB01$@CORP.EXAMPLE.COM\n", False)

	def __grep(self, words: tuple[str, ...]) -> Answer | None:
		if words != ("grep", "-qs", "pam_mkhomedir", JOIN.PAM_SESSION):
			return None
		return self.__done(0 if self.pam_mkhomedir else 1, "", False)

	# endregion

	# region realm

	def __realm(self, words: tuple[str, ...]) -> Answer | None:
		if not self.packages_installed:
			return self.__done(127, "env: 'realm': No such file or directory\n", words[1] in ("join", "leave", "permit"))
		if words == ("realm", "list"):
			return self.__done(0, self.__realm_list(), False)
		if words[:2] == ("realm", "discover") and len(words) == 3:
			return self.__discover(words[2])
		if words[:2] == ("realm", "join"):
			return self.__join(words)
		if words[:2] == ("realm", "permit"):
			return self.__permit(words[2:])
		if words[:2] == ("realm", "leave"):
			return self.__leave(words)
		return None

	def __realm_list(self) -> str:
		text = ""
		if self.joined:
			text = self.fixtures["realm-list-joined"].output.replace("login-policy: allow-realm-logins", f"login-policy: {self.policy}")
			if self.permitted_logins:
				text += f"  permitted-logins: {', '.join(self.permitted_logins)}\n"
			if self.permitted_groups:
				text += f"  permitted-groups: {', '.join(self.permitted_groups)}\n"
		if self.other_domain is not None:
			text += f"{self.other_domain}\n  type: kerberos\n  domain-name: {self.other_domain}\n  configured: kerberos-member\n  server-software: active-directory\n"
		return text

	def __discover(self, domain: str) -> Answer:
		if domain.lower() != DOMAIN:
			return self.__done(1, "realm: No such realm found\n", False)
		base = self.fixtures["realm-discover"].output
		sections = [base.replace("server-software: active-directory", f"server-software: {software}") for software in self.server_software]
		return self.__done(0, "".join(sections), False)

	def __join(self, words: tuple[str, ...]) -> Answer:
		self.join_words.append(words)
		user = words[words.index("-U") + 1] if "-U" in words else "Administrator"
		self.joined = True
		self.policy = "allow-realm-logins"
		return Answer(CommandResult(0, f" * Resolving: {SRV_NAME}\n * Successfully enrolled machine in realm\n"), mutates=True, prompt=f"Password for {user}: ")

	def __permit(self, args: tuple[str, ...]) -> Answer:
		if args[:1] != ("-R",) or len(args) < 3 or args[1] != DOMAIN:
			return self.__done(1, "realm: No such realm found\n", False)
		args = args[2:]
		if args == ("--all",):
			self.policy, self.permitted_groups, self.permitted_logins = "allow-realm-logins", [], []
		elif args[:1] == ("-g",):
			self.policy = "allow-permitted-logins"
			self.permitted_groups += [name for name in args[1:] if name not in self.permitted_groups]
		else:
			self.policy = "allow-permitted-logins"
			self.permitted_logins += [name for name in args if name not in self.permitted_logins]
		return self.__done(0, "", True)

	def __leave(self, words: tuple[str, ...]) -> Answer:
		if not self.joined:
			return self.__done(1, "realm: Couldn't leave realm: Not joined to this domain\n", True)
		self.joined = False
		if "--remove" in words:
			user = words[words.index("-U") + 1]
			return Answer(CommandResult(0, ""), mutates=True, prompt=f"Password for {user}: ")
		return self.__done(0, "", True)

	# endregion

	# region Packages, PAM and services

	def __install(self, words: tuple[str, ...]) -> Answer | None:
		if words == ("apt-get", "update"):
			return self.__done(0, "Reading package lists... Done\n", False)
		self.packages_installed = True
		return self.__done(0, "Complete!\n", True)

	def __authselect(self, words: tuple[str, ...]) -> Answer | None:
		if words == ("authselect", "current"):
			code = 0 if self.authselect_profile is not None else 2
			return self.__done(code, self.__authselect_text(self.authselect_profile, self.authselect_features), False)
		if words == ("authselect", "enable-feature", "with-mkhomedir"):
			self.authselect_features.append("with-mkhomedir")
			return self.__done(0, "", True)
		if words[:2] == ("authselect", "select") and "--force" not in words:
			if self.authselect_profile is None:
				return self.__done(1, "[error] File [/etc/pam.d/system-auth] was not created by authselect! Use --force to overwrite it.\n", True)
			self.authselect_profile, self.authselect_features = words[2], list(words[3:])
			return self.__done(0, "", True)
		return None

	@staticmethod
	def __authselect_text(profile: str | None, features: list[str]) -> str:
		if profile is None:
			return "No existing configuration detected.\n"
		listed = "".join(f"- {feature}\n" for feature in features) if features else ""
		return f"Profile ID: {profile}\nEnabled features:{'' if features else ' None'}\n{listed}"

	def __systemctl(self, words: tuple[str, ...]) -> Answer | None:
		if words == ("systemctl", "is-enabled", "oddjobd.service"):
			return self.__done(0 if self.oddjobd_enabled else 1, "enabled\n" if self.oddjobd_enabled else "disabled\n", False)
		if words == ("systemctl", "enable", "--now", "oddjobd.service"):
			self.oddjobd_enabled = True
			return self.__done(0, "", True)
		if words == ("systemctl", "is-active", "sssd.service"):
			return self.__done(0 if self.joined else 3, "active\n" if self.joined else "inactive\n", False)
		if words in (("systemctl", "restart", "sssd.service"), ("systemctl", "try-restart", "sssd.service")):
			return self.__done(0, "", True)
		return None

	def __pam_update(self, words: tuple[str, ...]) -> Answer | None:
		if words not in (("pam-auth-update", "--enable", "mkhomedir"), ("pam-config", "-a", "--mkhomedir")):
			return None
		self.pam_mkhomedir = True
		return self.__done(0, "", True)

	def __sssctl(self, words: tuple[str, ...]) -> Answer | None:
		if words != ("sssctl", "config-check"):
			return None
		if self.config_check_ok:
			return self.__done(0, "Issues identified by validators: 0\n", False)
		return self.__done(1, "Issues identified by validators: 1\n[rule/allowed_domain_options]: Attribute 'use_fully_qualified_names' is not allowed\n", False)

	# endregion

	# region Files

	def __sh(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) < 4 or words[1] != "-c" or words[3] != "transitus-sh":
			return None
		script, args = words[2], words[4:]
		if script == READ_SCRIPT and len(args) == 1:
			found = self.files.get(args[0])
			return self.__done(0, (found.content if found else ABSENT) + "\n", False)
		if script.startswith(WRITE_FILE_PREFIX):
			path, mode, lines = args[0], args[1], args[2:]
			old = self.files.get(path)
			self.files[path] = HostFile("\n".join(lines), mode or (old.mode if old else "0644"))
			return self.__done(0, "", True)
		if script == BACKUP_SCRIPT:
			self.backups[args[0]] = [path for path in args[1:]]
			return self.__done(0, "", True)
		if script == AUTHSELECT_RECORD_SCRIPT:
			self.files[args[0]] = HostFile(self.__authselect_text(self.authselect_profile, self.authselect_features), "0600")
			return self.__done(0, "", True)
		if script == MKDIR_SCRIPT:
			return self.__done(0, "", True)
		if script == RECORDS_SCRIPT and not args:
			pattern = re.compile(rf"^{re.escape(JOIN.BACKUP_PREFIX)}[^/]+/{re.escape(JOIN.AUTHSELECT_RECORD)}$")
			return self.__done(0, "".join(path + "\n" for path in sorted(self.files) if pattern.match(path)), False)
		return None

	def __rm(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 3 or words[1] != "-f":
			return None
		self.files.pop(words[2], None)
		return self.__done(0, "", True)

	def __visudo(self, words: tuple[str, ...]) -> Answer | None:
		if len(words) != 3 or words[1] != "-cf":
			return None
		if self.visudo_ok and words[2] in self.files:
			return self.__done(0, f"{words[2]}: parsed OK\n", False)
		return self.__done(1, f'{words[2]}:2:1: syntax error\n%bad\n^\n"{words[2]}": bad permissions, should be mode 0440\n', False)

	def __install_file(self, words: tuple[str, ...]) -> Answer | None:
		if words[:7] != ("install", "-m", "0440", "-o", "root", "-g", "root") or len(words) != 9:
			return None
		source = self.files.get(words[7])
		if source is None:
			return self.__done(1, f"install: cannot stat '{words[7]}': No such file or directory\n", True)
		self.files[words[8]] = HostFile(source.content, "0440")
		return self.__done(0, "", True)

	# endregion

	def __fixture(self, name: str) -> Answer:
		fixture = self.fixtures[name]
		return self.__done(fixture.exit_code, fixture.output, False)

	@staticmethod
	def __done(code: int, output: str, mutates: bool | None) -> Answer:
		return Answer(CommandResult(code, output), mutates=mutates)


class RecordingRemote(FakeRemote):
	"""A `FakeRemote` that also keeps which secret reference and prompt each command got."""

	def __init__(self, table: CommandTable, *, probe: ProbeOutput, log: EventLog, vault: SecretVault) -> None:
		super().__init__(table, probe=probe, log=log, vault=vault)
		self.secrets: list[tuple[str, SecretRef | None, str | None]] = []

	def run(self, command: Command, *, mode: PrivilegeMode = PrivilegeMode.NONE, secret: SecretRef | None = None, secret_prompt: str | None = None) -> CommandResult:
		self.secrets.append((command.display(), secret, secret_prompt))
		return super().run(command, mode=mode, secret=secret, secret_prompt=secret_prompt)


class RecordingUi(FakeUi):
	"""A `FakeUi` that also keeps the reference each secret dialog gave out, by dialog text."""

	def __init__(self, *, log: EventLog, vault: SecretVault) -> None:
		super().__init__(log=log, vault=vault)
		self.issued: list[tuple[str, SecretRef | None]] = []

	def secret(self, text: str, *, title: str | None = None) -> SecretRef | None:
		reference = super().secret(text, title=title)
		self.issued.append((text, reference))
		return reference


class AdRun:
	"""One run of a script against a `SimulatedAdHost`: sudo needs a password unless `uid` is 0."""

	def __init__(self, host: SimulatedAdHost, *, uid: int = 1000, user: str = "alice", overrides: Sequence[Callable[[Invocation], Answer | None]] = ()) -> None:
		self.host = host
		self.log = EventLog()
		self.vault = SecretVault()
		self.table = CommandTable()
		if uid != 0:
			self.table.with_sudo_password()
		for override in overrides:
			self.table.add_handler(override)
		self.table.add_handler(host)
		self.ui = RecordingUi(log=self.log, vault=self.vault)
		self.remote = RecordingRemote(self.table, probe=ProbeOutput(host.distro, uid, user), log=self.log, vault=self.vault)
		self.output: list[str] = []
		self.reporter = FakeReporter()

	@property
	def text(self) -> str:
		return "\n".join(self.output)

	def run(self, task: SysadminTask, *argv: str) -> ExitCode:
		return SysadminRunner(FakeBinding(self.remote, self.ui, self.reporter), argv=list(argv), out=self.output.append).run(task)

	@property
	def progress(self) -> list[tuple[float | None, str | None]]:
		return self.reporter.progress_calls

	@property
	def result(self) -> RunResult:
		assert self.reporter.results, "the run reported no result"
		return self.reporter.results[-1]

	def rows(self) -> dict[str, str]:
		return {row.label: row.value for row in self.result.rows}

	def section(self, title: str) -> ResultSection:
		return next(section for section in self.result.sections if section.title == title)

	def displays(self) -> list[str]:
		return [call.display for call in self.remote.calls]

	def changes(self) -> list[str]:
		"""The commands that changed the host, in order."""
		return [call.display for call in self.remote.calls if call.mutates]

	def secret_of(self, prefix: str) -> tuple[SecretRef | None, str | None]:
		"""The secret reference and prompt the command starting with `prefix` was run with."""
		matches = [(secret, prompt) for display, secret, prompt in self.remote.secrets if display.startswith(prefix)]
		if len(matches) != 1:
			raise AssertionError(f"expected one command starting with {prefix!r}, found {len(matches)}")
		return matches[0]

	def issued(self, prefix: str) -> SecretRef | None:
		"""The reference the secret dialog whose text starts with `prefix` gave out."""
		matches = [reference for text, reference in self.ui.issued if text.startswith(prefix)]
		if len(matches) != 1:
			raise AssertionError(f"expected one secret dialog starting with {prefix!r}, found {len(matches)}")
		return matches[0]

	def assert_no_secret_leaks(self) -> None:
		for call in self.remote.calls:
			self.vault.assert_absent(call.line, "a command line")
		for text in self.ui.texts():
			self.vault.assert_absent(text, "a dialog text")
		self.vault.assert_absent(self.text, "the run log")
		for text in self.reporter.texts():
			self.vault.assert_absent(text, "a progress message or the result")

	def assert_never_forbidden(self) -> None:
		"""Never `realm deny`, never forced authselect, never a password in a command."""
		for display in self.displays():
			if display.startswith("realm deny") or "--force" in display.split():
				raise AssertionError(f"a forbidden command ran: {display}")


# endregion
