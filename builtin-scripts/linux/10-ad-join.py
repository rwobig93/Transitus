# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Joins the host to an Active Directory domain with realmd and SSSD, after read-only checks and one confirmed plan"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "domain"
# type = "string"
# label = "Active Directory domain"
# description = "The DNS name of the domain, such as corp.example.com"
# required = true
# [[parameter]]
# name = "join_user"
# type = "string"
# label = "Domain account that joins the host"
# description = "Its password is asked for after you confirm the plan"
# default = "Administrator"
# [[parameter]]
# name = "computer_ou"
# type = "string"
# label = "OU of the computer account"
# description = "Such as OU=Linux Servers,DC=corp,DC=example,DC=com; empty for the default Computers container"
# [[parameter]]
# name = "computer_name"
# type = "string"
# label = "Computer account name"
# description = "At most 15 characters; empty for the host name"
# max_length = 15
# [[parameter]]
# name = "login_policy"
# type = "choice"
# label = "Who may log in"
# choices = ["all", "groups_users"]
# default = "all"
# [[parameter]]
# name = "permit_groups"
# type = "string"
# label = "Domain groups that may log in"
# description = "Comma-separated group names without spaces or @domain (login_policy groups_users)"
# [[parameter]]
# name = "permit_users"
# type = "string"
# label = "Domain users that may log in"
# description = "Comma-separated user names without @domain (login_policy groups_users)"
# [[parameter]]
# name = "fqdn_usernames"
# type = "boolean"
# label = "Log in with user@domain names"
# default = true
# [[parameter]]
# name = "home_pattern"
# type = "choice"
# label = "Home directory of a domain user"
# choices = ["/home/%u@%d", "/home/%u", "/home/%d/%u"]
# default = "/home/%u@%d"
# [[parameter]]
# name = "mkhomedir"
# type = "boolean"
# label = "Create home directories at the first login"
# default = true
# [[parameter]]
# name = "sudo_group"
# type = "string"
# label = "Domain group that may use sudo"
# description = "One group name without spaces; empty for none"
# [[parameter]]
# name = "ad_gpo_permissive"
# type = "boolean"
# label = "Log GPO access decisions instead of enforcing them"
# default = false
# [[parameter]]
# name = "probe_user"
# type = "string"
# label = "Domain user to look up after the join"
# description = "Checked with getent and id; empty to skip"
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# default = false

"""Joins the host of the bound SSH tab to an Active Directory domain with realmd and SSSD.

Read-only preflight checks (host name, DNS, SRV records, time, ports to the domain controller, current membership), then a
plan with a dry run and one confirmation, then packages, discovery, the join, home directories, the login policy and the
transitus-managed SSSD and sudo drop-ins. The join password is asked for after the confirmation, right before `realm join`,
and only ever travels as a secret handle that Transitus types at the `Password for` prompt; it never reaches a command
line, an argument, the log or the summary."""

# region Imports

# Python native packages
import re
import sys
from dataclasses import dataclass, field
from enum import Enum

# Local packages
from transitus_sysadmin import (
	CancelledError,
	Command,
	CommandResult,
	DistroFamily,
	PackageManager,
	Params,
	ParamSpec,
	ParamType,
	Plan,
	RefusedError,
	RunReport,
	Step,
	StepFailedError,
	StepStatus,
	SysadminRunner,
	SysadminTask,
	Table,
	TaskContext,
	ValidationError,
	ValidatorKind,
	Validators,
	require_api,
)
from transitus_sysadmin.command import PACKAGE_TIMEOUT_S
from transitus_sysadmin.validators import TerminalText

# endregion

# region Globals

MANAGED_HEADER = "# managed by transitus"
DROP_IN_DIR = "/etc/sssd/conf.d"
DROP_IN = "/etc/sssd/conf.d/50-transitus.conf"
SUDOERS = "/etc/sudoers.d/transitus-ad"
BACKUP_PREFIX = "/root/transitus-backup-"
AUTHSELECT_RECORD = "authselect-before-join.txt"
BACKUP_FILES = ("/etc/sssd/sssd.conf", "/etc/krb5.conf", "/etc/nsswitch.conf")
PAM_SESSION = "/etc/pam.d/common-session"
# realm(8) asks `Password for <user>: ` on its own line; anchored so the echo of the command line never matches.
JOIN_PROMPT_REGEX = r"^Password for [^\s:]+: ?$"
DC_PORTS = ("53", "88", "389", "445", "464", "3268")
# Kerberos refuses tickets beyond a 300 s clock skew by default.
MAX_SKEW_S = 300.0
WARN_SKEW_S = 60.0
NETBIOS_MAX = 15
JOIN_TIMEOUT_S = 300
DISCOVER_TIMEOUT_S = 60
PORT_TIMEOUT_S = 10
NOT_FOUND = 127
ABSENT = "@@absent"
STAMP = re.compile(r"[0-9]{8}-[0-9]{6}")
UNMANAGED_PAM = "PAM is not managed by authselect, so home directories are not created: review authselect-migration(7) and select the sssd profile with with-mkhomedir"

# The port probe's bash script; the host and the port only travel as "$1" and "$2".
PORT_SCRIPT = 'exec 3<>"/dev/tcp/$1/$2"'

PACKAGES: dict[DistroFamily, tuple[str, ...]] = {
	DistroFamily.RHEL: ("realmd", "sssd", "sssd-tools", "oddjob", "oddjob-mkhomedir", "adcli", "samba-common-tools", "krb5-workstation", "authselect"),
	DistroFamily.DEBIAN: ("realmd", "sssd", "sssd-ad", "sssd-tools", "adcli", "libnss-sss", "libpam-sss", "samba-common-bin", "packagekit", "krb5-user"),
	DistroFamily.SUSE: ("realmd", "adcli", "sssd", "sssd-tools", "sssd-ad", "samba-client", "krb5-client"),
}

# endregion


# region Enums


class Verdict(Enum):
	"""The result of one preflight check; any FAIL stops the run before anything changes."""

	PASS = "pass"
	WARN = "warn"
	FAIL = "fail"

	@classmethod
	def _missing_(cls, value: object) -> "Verdict":
		return cls.FAIL

	def __str__(self) -> str:
		return self.value


class LoginPolicy(Enum):
	"""Who may log in after the join: every domain user, or only the listed groups and users."""

	ALL = "all"
	GROUPS_USERS = "groups_users"

	@classmethod
	def _missing_(cls, value: object) -> "LoginPolicy":
		return cls.ALL

	def __str__(self) -> str:
		return self.value


# endregion


# region Classes


class Output:
	"""Small readers of command output."""

	@staticmethod
	def tail(output: str, lines: int = 3) -> str:
		"""The last non-empty lines, cleaned for a message."""
		kept = [line for line in output.splitlines() if line.strip()][-lines:]
		return TerminalText.clean(" | ".join(kept), 400) or "no output"

	@staticmethod
	def missing_tool(result: CommandResult) -> bool:
		"""Whether the program was not found (`env` exits 127)."""
		return result.exit_code == NOT_FOUND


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

	def other_joined(self, domain: str) -> str | None:
		"""Another domain this host is a member of, or None."""
		return next((entry.domain for entry in self.__entries if entry.joined and entry.domain != domain.lower()), None)


@dataclass(frozen=True)
class AuthselectState:
	"""What `authselect current` printed: the profile and its features, or no profile when authselect does not manage PAM."""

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


class NameList:
	"""A comma list of domain group or user names from a parameter; every name goes through `Validators`."""

	@staticmethod
	def parse(text: str | None, kind: ValidatorKind, parameter: str) -> tuple[str, ...]:
		if text is None or not text.strip():
			return ()
		names: list[str] = []
		for item in text.split(","):
			name = item.strip()
			if not name:
				raise ValidationError(f"parameter `{parameter}`: an empty name in the list")
			if " " in name or "@" in name:
				raise ValidationError(f"parameter `{parameter}`: `{TerminalText.preview(name)}` is refused (give names without spaces and without @domain)")
			try:
				Validators.check(kind, name)
			except ValidationError as error:
				raise ValidationError(f"parameter `{parameter}`: {error}") from error
			if name.lower() not in (known.lower() for known in names):
				names.append(name)
		return tuple(names)


@dataclass(frozen=True)
class JoinSettings:
	"""The checked parameters of a join."""

	domain: str
	join_user: str
	computer_ou: str | None
	computer_name: str | None
	login_policy: LoginPolicy
	permit_groups: tuple[str, ...]
	permit_users: tuple[str, ...]
	fqdn_usernames: bool
	home_pattern: str
	mkhomedir: bool
	sudo_group: str | None
	ad_gpo_permissive: bool
	probe_user: str | None

	@property
	def section(self) -> str:
		"""The SSSD domain section realm writes, lower case."""
		return self.domain.lower()

	@classmethod
	def from_params(cls, params: Params) -> "JoinSettings":
		domain = Validators.domain(params.require_text("domain"))
		computer_name = params.text("computer_name")
		if computer_name is not None:
			Validators.hostname(computer_name)
			if "." in computer_name or len(computer_name) > NETBIOS_MAX:
				raise ValidationError(f"parameter `computer_name`: at most {NETBIOS_MAX} characters and no dots (NetBIOS name)")
		sudo_groups = NameList.parse(params.text("sudo_group"), ValidatorKind.GROUP, "sudo_group")
		if len(sudo_groups) > 1:
			raise ValidationError("parameter `sudo_group`: one group only")
		policy = LoginPolicy(params.require_text("login_policy"))
		groups = NameList.parse(params.text("permit_groups"), ValidatorKind.GROUP, "permit_groups")
		users = NameList.parse(params.text("permit_users"), ValidatorKind.USERNAME, "permit_users")
		if policy is LoginPolicy.GROUPS_USERS and not (groups or users):
			raise ValidationError("login_policy groups_users needs permit_groups or permit_users")
		if policy is LoginPolicy.ALL and (groups or users):
			raise ValidationError("permit_groups and permit_users need login_policy groups_users")
		ou = params.text("computer_ou")
		probe_user = params.text("probe_user")
		return cls(
			domain=domain,
			join_user=Validators.username(params.require_text("join_user")),
			computer_ou=Validators.dn(ou) if ou is not None else None,
			computer_name=computer_name,
			login_policy=policy,
			permit_groups=groups,
			permit_users=users,
			fqdn_usernames=params.flag("fqdn_usernames"),
			home_pattern=params.require_text("home_pattern"),
			mkhomedir=params.flag("mkhomedir"),
			sudo_group=sudo_groups[0] if sudo_groups else None,
			ad_gpo_permissive=params.flag("ad_gpo_permissive"),
			probe_user=Validators.username(probe_user) if probe_user is not None else None,
		)

	def drop_in_lines(self) -> list[str]:
		lines = [
			MANAGED_HEADER,
			f"[domain/{self.section}]",
			f"use_fully_qualified_names = {'True' if self.fqdn_usernames else 'False'}",
			f"fallback_homedir = {self.home_pattern}",
		]
		if self.ad_gpo_permissive:
			lines.append("ad_gpo_access_control = permissive")
		return lines

	def sudoers_lines(self) -> list[str]:
		if self.sudo_group is None:
			return []
		# With short names, sudo sees the group as `name`; with fully qualified names as `name@domain`.
		group = f"{self.sudo_group}@{self.section}" if self.fqdn_usernames else self.sudo_group
		return [MANAGED_HEADER, f"%{group} ALL=(ALL) ALL"]

	def qualified(self, name: str) -> str:
		return f"{name}@{self.domain}"


@dataclass(frozen=True)
class Check:
	"""One row of the preflight table."""

	name: str
	verdict: Verdict
	detail: str


class Preflight:
	"""The preflight table: pass, warn or fail per check."""

	def __init__(self) -> None:
		self.__rows: list[Check] = []

	@property
	def rows(self) -> list[Check]:
		return list(self.__rows)

	@property
	def failures(self) -> list[Check]:
		return [row for row in self.__rows if row.verdict is Verdict.FAIL]

	def add(self, name: str, verdict: Verdict, detail: str) -> None:
		self.__rows.append(Check(name, verdict, detail))

	def table(self) -> str:
		table = Table(["Check", "Result", "Detail"], max_cell=110)
		for row in self.__rows:
			table.add(row.name, row.verdict, row.detail)
		return table.render()

	def stop_on_failure(self) -> None:
		if self.failures:
			names = ", ".join(row.name for row in self.failures)
			raise RefusedError(f"preflight failed ({names}); nothing was changed")


@dataclass
class HostState:
	"""What the preflight learned; steps read it, and the join steps update it."""

	stamp: str
	realm_available: bool = False
	realms: RealmList = field(default_factory=lambda: RealmList([]))
	discovered: RealmList | None = None
	missing_packages: tuple[str, ...] = ()
	authselect: AuthselectState | None = None
	oddjobd_enabled: bool = False
	pam_mkhomedir: bool = False
	drop_in: str | None = None
	sudoers: str | None = None
	notes: list[str] = field(default_factory=list)
	manual: list[str] = field(default_factory=list)

	@property
	def backup_dir(self) -> str:
		return f"{BACKUP_PREFIX}{self.stamp}"


class HostCommands:
	"""The read-only commands the preflight, the steps and the verification share."""

	@staticmethod
	def realm_list() -> Command:
		return Command.argv("realm", "list", mutates=False)

	@staticmethod
	def discover(domain: str) -> Command:
		return Command.argv("realm", "discover", domain, mutates=False, timeout_s=DISCOVER_TIMEOUT_S)

	@staticmethod
	def read_root_file(path: str) -> Command:
		return Command.sh('if [ -e "$1" ]; then cat "$1"; else echo @@absent; fi', path, mutates=False, needs_root=True)

	@staticmethod
	def authselect_current() -> Command:
		return Command.argv("authselect", "current", mutates=False)

	@staticmethod
	def file_text(result: CommandResult) -> str | None:
		"""The content `read_root_file` printed, or None for a missing file."""
		if not result.ok:
			raise StepFailedError(f"reading a file as root failed (exit {result.exit_code}): {Output.tail(result.output)}")
		text = result.output.rstrip("\n")
		return None if text == ABSENT else text

	@staticmethod
	def managed(text: str | None) -> bool:
		return text is None or text.splitlines()[:1] == [MANAGED_HEADER]

	@classmethod
	def discovery(cls, ctx: TaskContext, domain: str) -> RealmList:
		"""`realm discover`; refused when the domain does not answer as Active Directory."""
		result = ctx.run(cls.discover(domain))
		if not result.ok:
			raise StepFailedError(f"`realm discover` found no domain {domain}: {Output.tail(result.output)}")
		found = RealmList.parse(result.output)
		if not any(entry.server_software == "active-directory" for entry in found.entries):
			kinds = ", ".join(sorted({entry.server_software or "unknown" for entry in found.entries})) or "nothing"
			raise StepFailedError(f"{domain} is not an Active Directory domain (realm discover found {kinds})")
		return found


class JoinPreflight:
	"""Runs the read-only preflight checks into a `Preflight` table and a `HostState`."""

	def __init__(self, ctx: TaskContext, settings: JoinSettings) -> None:
		self.__ctx = ctx
		self.__settings = settings
		self.__table = Preflight()

	@property
	def table(self) -> Preflight:
		return self.__table

	def run(self) -> HostState:
		state = HostState(self.__stamp())
		self.__ctx.progress(None, "Checking the host name")
		self.__hostname(state)
		self.__ctx.progress(None, f"Discovering the domain controllers of {self.__settings.domain}")
		self.__dns()
		dc = self.__srv()
		self.__ctx.progress(None, "Checking the time and the domain controller ports")
		self.__time()
		self.__ports(dc)
		self.__ctx.progress(None, "Reading the join state, packages and PAM")
		self.__membership(state)
		self.__packages(state)
		self.__pam(state)
		state.drop_in = self.__managed_file(DROP_IN, "SSSD drop-in")
		state.sudoers = self.__managed_file(SUDOERS, "sudoers drop-in")
		return state

	def __run(self, command: Command) -> CommandResult:
		return self.__ctx.run(command)

	def __stamp(self) -> str:
		stamp = self.__run(Command.argv("date", "+%Y%m%d-%H%M%S", mutates=False)).output.strip()
		if STAMP.fullmatch(stamp) is None:
			raise StepFailedError("the host's `date` printed no usable time stamp")
		return stamp

	def __hostname(self, state: HostState) -> None:
		result = self.__run(Command.argv("hostnamectl", "--static", mutates=False))
		if not result.ok:
			result = self.__run(Command.argv("hostname", mutates=False))
		name = result.output.strip().splitlines()[0].strip() if result.ok and result.output.strip() else ""
		if not name or name.split(".")[0].lower() == "localhost":
			self.__table.add("Host name", Verdict.FAIL, f"`{TerminalText.preview(name) or 'empty'}`: set a real host name first (hostnamectl set-hostname)")
			return
		short = name.split(".")[0]
		if self.__settings.computer_name is None and len(short) > NETBIOS_MAX:
			self.__table.add("Host name", Verdict.WARN, f"{TerminalText.preview(name)}: the computer account name is cut to {NETBIOS_MAX} characters; set computer_name")
			state.notes.append(f"the computer account name of {TerminalText.preview(short)} is cut to {NETBIOS_MAX} characters")
			return
		self.__table.add("Host name", Verdict.PASS, TerminalText.preview(name))

	def __dns(self) -> None:
		result = self.__run(Command.argv("resolvectl", "status", mutates=False))
		servers: list[str] = []
		if result.ok:
			for line in result.output.splitlines():
				key, separator, value = line.strip().partition(":")
				if separator and key in ("DNS Servers", "Current DNS Server"):
					servers += value.split()
		else:
			result = self.__run(Command.argv("cat", "/etc/resolv.conf", mutates=False))
			for line in result.output.splitlines() if result.ok else []:
				words = line.split()
				if len(words) >= 2 and words[0] == "nameserver":
					servers.append(words[1])
		unique = list(dict.fromkeys(servers))
		if unique:
			self.__table.add("DNS servers", Verdict.PASS, TerminalText.preview(", ".join(unique)))
		else:
			self.__table.add("DNS servers", Verdict.WARN, "no DNS server found; the domain's DNS servers must resolve its SRV records")

	def __srv(self) -> str | None:
		name = f"_ldap._tcp.dc._msdcs.{self.__settings.domain}"
		targets: list[str] = []
		result = self.__run(Command.argv("host", "-t", "SRV", name, mutates=False))
		if Output.missing_tool(result):
			result = self.__run(Command.argv("dig", "+short", "SRV", name, mutates=False))
			if Output.missing_tool(result):
				self.__table.add("SRV records", Verdict.WARN, "cannot check SRV: neither host nor dig is installed")
				return None
			for line in result.output.splitlines() if result.ok else []:
				words = line.split()
				if len(words) == 4 and words[0].isdigit():
					targets.append(words[3])
		else:
			for line in result.output.splitlines() if result.ok else []:
				words = line.split()
				if "SRV" in words and len(words) >= 4 and words[-4].isdigit():
					targets.append(words[-1])
		if not targets:
			self.__table.add("SRV records", Verdict.FAIL, f"no SRV record for {name}: the host's DNS does not point at the domain")
			return None
		dc = targets[0].rstrip(".")
		if not Validators.is_valid(ValidatorKind.HOSTNAME, dc):
			self.__table.add("SRV records", Verdict.FAIL, f"the SRV target `{TerminalText.preview(dc)}` is not a host name")
			return None
		self.__table.add("SRV records", Verdict.PASS, f"{len(targets)} domain controller(s), first {dc}")
		return dc

	def __time(self) -> None:
		synced = self.__run(Command.argv("timedatectl", "show", "-p", "NTPSynchronized", "--value", mutates=False))
		if synced.ok and synced.output.strip() == "yes":
			self.__table.add("Time sync", Verdict.PASS, "NTP synchronized")
		elif synced.ok:
			self.__table.add("Time sync", Verdict.WARN, "the clock is not NTP synchronized; Kerberos needs it within 5 minutes of the domain")
		else:
			self.__table.add("Time sync", Verdict.WARN, "cannot read the NTP state (timedatectl)")
		offset = self.__offset()
		if offset is None:
			self.__table.add("Clock offset", Verdict.WARN, "cannot read the clock offset (chronyc tracking, timedatectl timesync-status)")
		elif offset > MAX_SKEW_S:
			self.__table.add("Clock offset", Verdict.FAIL, f"{offset:.0f} s off; Kerberos refuses more than {MAX_SKEW_S:.0f} s")
		elif offset > WARN_SKEW_S:
			self.__table.add("Clock offset", Verdict.WARN, f"{offset:.0f} s off; fix the time source before it reaches {MAX_SKEW_S:.0f} s")
		else:
			self.__table.add("Clock offset", Verdict.PASS, f"{offset:.3f} s")

	def __offset(self) -> float | None:
		result = self.__run(Command.argv("chronyc", "tracking", mutates=False))
		if result.ok:
			match = re.search(r"^System time\s*:\s*([0-9.]+) seconds", result.output, re.MULTILINE)
			if match is not None:
				return float(match.group(1))
		result = self.__run(Command.argv("timedatectl", "timesync-status", mutates=False))
		if result.ok:
			match = re.search(r"^\s*Offset:\s*[+-]?([0-9.]+)(us|ms|s|min)\s*$", result.output, re.MULTILINE)
			if match is not None:
				scale = {"us": 1e-6, "ms": 1e-3, "s": 1.0, "min": 60.0}[match.group(2)]
				return float(match.group(1)) * scale
		return None

	def __ports(self, dc: str | None) -> None:
		if dc is None:
			self.__table.add("Ports to the DC", Verdict.WARN, "skipped: no domain controller found")
			return
		closed: list[str] = []
		for port in DC_PORTS:
			result = self.__run(Command.argv("timeout", "3", "bash", "-c", PORT_SCRIPT, "transitus-sh", dc, port, mutates=False, timeout_s=PORT_TIMEOUT_S))
			if Output.missing_tool(result):
				self.__table.add("Ports to the DC", Verdict.WARN, "cannot check ports: bash or timeout is missing")
				return
			if not result.ok:
				closed.append(port)
		if closed:
			self.__table.add("Ports to the DC", Verdict.FAIL, f"{dc}: closed or filtered {', '.join(closed)} (needs {', '.join(DC_PORTS)})")
		else:
			self.__table.add("Ports to the DC", Verdict.PASS, f"{dc}: {', '.join(DC_PORTS)} open")

	def __membership(self, state: HostState) -> None:
		domain = self.__settings.domain
		result = self.__run(HostCommands.realm_list())
		if Output.missing_tool(result):
			self.__table.add("Membership", Verdict.PASS, "realmd is not installed yet, so the host is not joined")
			self.__table.add("Discovery", Verdict.WARN, "realmd is not installed yet; the domain is discovered after the package step")
			return
		if not result.ok:
			self.__table.add("Membership", Verdict.FAIL, f"`realm list` failed: {Output.tail(result.output)}")
			return
		state.realm_available = True
		state.realms = RealmList.parse(result.output)
		other = state.realms.other_joined(domain)
		if other is not None:
			self.__table.add("Membership", Verdict.FAIL, f"already joined to {TerminalText.preview(other)}; leave it first (11-ad-leave.py)")
			return
		if state.realms.joined_to(domain):
			self.__table.add("Membership", Verdict.PASS, f"already joined to {domain}: the join is skipped")
			return
		self.__table.add("Membership", Verdict.PASS, "not joined")
		try:
			state.discovered = HostCommands.discovery(self.__ctx, domain)
		except StepFailedError as error:
			self.__table.add("Discovery", Verdict.FAIL, TerminalText.clean(str(error), 200))
			return
		self.__table.add("Discovery", Verdict.PASS, f"{domain} answers as Active Directory")

	def __packages(self, state: HostState) -> None:
		facts = self.__ctx.facts
		if facts.package_manager is None:
			self.__table.add("Packages", Verdict.FAIL, "no package manager found")
			return
		wanted = PACKAGES[facts.family]
		state.missing_packages = PackageQuery.missing(self.__ctx, facts.family, wanted)
		detail = f"to install: {', '.join(state.missing_packages)}" if state.missing_packages else "all installed"
		self.__table.add("Packages", Verdict.PASS, detail)

	def __pam(self, state: HostState) -> None:
		if not self.__settings.mkhomedir:
			return
		if self.__ctx.facts.family is DistroFamily.RHEL:
			result = self.__run(HostCommands.authselect_current())
			state.authselect = None if Output.missing_tool(result) else AuthselectState.parse(result.output)
			enabled = self.__run(Command.argv("systemctl", "is-enabled", "oddjobd.service", mutates=False))
			state.oddjobd_enabled = enabled.ok and enabled.output.strip() == "enabled"
			if state.authselect is not None and not state.authselect.managed and state.realms.joined_to(self.__settings.domain):
				self.__table.add("Home directories", Verdict.WARN, "PAM is not managed by authselect; home directories need a manual step")
			return
		state.pam_mkhomedir = self.__run(Command.argv("grep", "-qs", "pam_mkhomedir", PAM_SESSION, mutates=False)).ok

	def __managed_file(self, path: str, label: str) -> str | None:
		text = HostCommands.file_text(self.__run(HostCommands.read_root_file(path)))
		if not HostCommands.managed(text):
			self.__table.add(label, Verdict.FAIL, f"{path} exists and is not managed by transitus; move it away first")
		return text


class PackageQuery:
	"""Which packages of a list are missing, with rpm or dpkg-query."""

	@staticmethod
	def missing(ctx: TaskContext, family: DistroFamily, wanted: tuple[str, ...]) -> tuple[str, ...]:
		if family is DistroFamily.DEBIAN:
			result = ctx.run(Command.argv("dpkg-query", "-W", "-f", "${Package} ${db:Status-Status}\\n", *wanted, mutates=False))
			installed: set[str] = set()
			for line in result.output.splitlines():
				words = line.split()
				if len(words) == 2 and words[1] == "installed":
					installed.add(words[0].split(":")[0])
			return tuple(name for name in wanted if name not in installed)
		result = ctx.run(Command.argv("rpm", "-q", *wanted, mutates=False))
		absent = set(re.findall(r"^package (\S+) is not installed$", result.output, re.MULTILINE))
		if not result.ok and not absent:
			raise StepFailedError(f"`rpm -q` failed (exit {result.exit_code}): {Output.tail(result.output)}")
		return tuple(name for name in wanted if name in absent)

	@staticmethod
	def install(manager: PackageManager, names: tuple[str, ...]) -> list[Command]:
		if manager is PackageManager.APT:
			return [
				Command.argv("apt-get", "update", mutates=False, refresh=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S),
				Command.argv("apt-get", "install", "-y", *names, mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S),
			]
		if manager is PackageManager.ZYPPER:
			return [Command.argv("zypper", "-n", "install", *names, mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)]
		program = "yum" if manager is PackageManager.YUM else "dnf"
		return [Command.argv(program, "install", "-y", *names, mutates=True, needs_root=True, timeout_s=PACKAGE_TIMEOUT_S)]


class JoinStep(Step):
	"""Base of the join steps: the settings and the shared host state."""

	def __init__(self, settings: JoinSettings, state: HostState) -> None:
		self.settings = settings
		self.state = state

	def run_checked(self, ctx: TaskContext, command: Command) -> CommandResult:
		"""Runs `command` (inside `apply`) and fails the step when it fails."""
		result = ctx.run(command)
		if not result.ok:
			raise StepFailedError(f"`{command.head}` failed (exit {result.exit_code}): {Output.tail(result.output)}")
		return result


class BackupStep(JoinStep):
	"""Copies the files the join changes in place into /root/transitus-backup-<ts>/, and on RHEL the authselect profile."""

	title = "Back up the SSSD, Kerberos and NSS configuration"
	undo_hint = "delete the backup folder"

	def __init__(self, settings: JoinSettings, state: HostState, changes: list[Step]) -> None:
		super().__init__(settings, state)
		self.changes = changes

	def check(self, ctx: TaskContext) -> bool:
		# Only the package, join, PAM and login policy steps change files in place; the drop-ins are new files.
		return all(step.check(ctx) for step in self.changes)

	def apply(self, ctx: TaskContext) -> list[Command]:
		commands = [
			Command.sh(
				'umask 077; d=$1; shift; mkdir -p "$d" || exit 1; for f in "$@"; do if [ -e "$f" ]; then cp -p "$f" "$d/" || exit 1; fi; done',
				self.state.backup_dir,
				*BACKUP_FILES,
				mutates=True,
				needs_root=True,
			)
		]
		joining = not self.state.realms.joined_to(self.settings.domain)
		if ctx.facts.family is DistroFamily.RHEL and joining:
			commands.append(Command.sh('umask 077; authselect current > "$1" 2>&1 || [ -s "$1" ]', f"{self.state.backup_dir}/{AUTHSELECT_RECORD}", mutates=True, needs_root=True))
		return commands

	def expected(self, ctx: TaskContext) -> str:
		return f"copies in {self.state.backup_dir}"


class PackagesStep(JoinStep):
	"""Installs realmd, SSSD and the tools of the join; asks its own yes."""

	title = "Install the realmd and SSSD packages"
	undo_hint = "remove the packages with the package manager"

	def __init__(self, settings: JoinSettings, state: HostState) -> None:
		super().__init__(settings, state)
		missing = ", ".join(state.missing_packages)
		self.separate_confirm = f"Install these packages now?\n\n{missing}"

	def check(self, ctx: TaskContext) -> bool:
		return not self.state.missing_packages

	def apply(self, ctx: TaskContext) -> list[Command]:
		manager = ctx.facts.package_manager
		if manager is None:
			raise StepFailedError("no package manager found")
		return PackageQuery.install(manager, self.state.missing_packages)

	def verify(self, ctx: TaskContext) -> bool:
		facts = ctx.facts
		return not PackageQuery.missing(ctx, facts.family, PACKAGES[facts.family])

	def expected(self, ctx: TaskContext) -> str:
		return f"installs {', '.join(self.state.missing_packages)}" if self.state.missing_packages else "installed"


class DiscoverStep(JoinStep):
	"""`realm discover` once realmd is installed (read-only)."""

	title = "Discover the domain"
	undo_hint = "nothing to undo (read-only)"
	needs_root = False

	def apply(self, ctx: TaskContext) -> list[Command]:
		self.state.discovered = HostCommands.discovery(ctx, self.settings.domain)
		return []

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.settings.domain} answers as Active Directory"


class RealmJoinStep(JoinStep):
	"""`realm join`, with the join password typed by Transitus at realm's `Password for` prompt."""

	title = "Join the domain"
	undo_hint = "leave with 11-ad-leave.py"

	def check(self, ctx: TaskContext) -> bool:
		return self.state.realms.joined_to(self.settings.domain)

	def command(self) -> Command:
		settings = self.settings
		words = ["realm", "join", "--verbose", "-U", settings.join_user]
		if settings.computer_ou is not None:
			words.append(f"--computer-ou={settings.computer_ou}")
		if settings.computer_name is not None:
			words.append(f"--computer-name={settings.computer_name}")
		discovered = self.state.discovered
		if discovered is not None and len({entry.server_software for entry in discovered.entries}) > 1:
			words.append("--server-software=active-directory")
		words.append(settings.domain)
		return Command.argv(*words, mutates=True, needs_root=True, timeout_s=JOIN_TIMEOUT_S)

	def apply(self, ctx: TaskContext) -> list[Command]:
		if self.state.discovered is None:
			self.state.discovered = HostCommands.discovery(ctx, self.settings.domain)
		command = self.command()
		secret = ctx.ui.secret(f"Password of the domain account {self.settings.join_user} that joins this host to {self.settings.domain}", title="Join the domain")
		if secret is None:
			raise CancelledError("no join password was given, so the host was not joined")
		return [command.with_secret(secret, JOIN_PROMPT_REGEX)]

	def verify(self, ctx: TaskContext) -> bool:
		result = ctx.run(HostCommands.realm_list())
		self.state.realms = RealmList.parse(result.output) if result.ok else self.state.realms
		return result.ok and self.state.realms.joined_to(self.settings.domain)

	def expected(self, ctx: TaskContext) -> str:
		where = f" in {self.settings.computer_ou}" if self.settings.computer_ou else ""
		return f"member of {self.settings.domain}, computer account{where}"


class HomeDirectoryStep(JoinStep):
	"""Home directories created at the first login: authselect with-mkhomedir and oddjobd on RHEL, pam-auth-update on Debian,
	pam-config on SUSE. Never forces authselect over a configuration it does not manage."""

	title = "Create home directories at the first login"

	def __init__(self, settings: JoinSettings, state: HostState, family: DistroFamily) -> None:
		super().__init__(settings, state)
		self.family = family
		self.undo_hint = {
			DistroFamily.RHEL: "authselect disable-feature with-mkhomedir",
			DistroFamily.DEBIAN: "pam-auth-update --disable mkhomedir",
		}.get(family, "pam-config -d --mkhomedir")

	def check(self, ctx: TaskContext) -> bool:
		if self.family is DistroFamily.RHEL:
			return self.state.authselect is not None and self.state.authselect.mkhomedir and self.state.oddjobd_enabled
		return self.state.pam_mkhomedir

	def apply(self, ctx: TaskContext) -> list[Command]:
		if self.family is DistroFamily.DEBIAN:
			return [Command.argv("pam-auth-update", "--enable", "mkhomedir", mutates=True, needs_root=True)]
		if self.family is DistroFamily.SUSE:
			return [Command.argv("pam-config", "-a", "--mkhomedir", mutates=True, needs_root=True)]
		# realm join may have selected the profile already; read it again now.
		result = ctx.run(HostCommands.authselect_current())
		current = AuthselectState.parse(result.output)
		enable_oddjobd = Command.argv("systemctl", "enable", "--now", "oddjobd.service", mutates=True, needs_root=True)
		if current.mkhomedir:
			return [enable_oddjobd]
		if not current.managed:
			self.state.manual.append(UNMANAGED_PAM)
			ctx.out(f"Note: {UNMANAGED_PAM}")
			return []
		if current.profile == "sssd":
			return [Command.argv("authselect", "enable-feature", "with-mkhomedir", mutates=True, needs_root=True), enable_oddjobd]
		return [Command.argv("authselect", "select", "sssd", "with-mkhomedir", mutates=True, needs_root=True), enable_oddjobd]

	def expected(self, ctx: TaskContext) -> str:
		return "home directory created at a domain user's first login"


class LoginPolicyStep(JoinStep):
	"""`realm permit -R <realm> --all`, or `realm permit -R <realm>` for the listed groups and users. Never `realm deny`."""

	title = "Set who may log in"
	undo_hint = "realm permit -R <realm> --all, or realm permit -R <realm> -x for a listed name"

	def satisfied_by(self, realms: RealmList) -> bool:
		entry = realms.find(self.settings.domain)
		if entry is None or not entry.joined:
			return False
		if self.settings.login_policy is LoginPolicy.ALL:
			return entry.login_policy == "allow-realm-logins"
		groups = {self.settings.qualified(name).lower() for name in self.settings.permit_groups}
		users = {self.settings.qualified(name).lower() for name in self.settings.permit_users}
		return entry.login_policy == "allow-permitted-logins" and groups <= entry.names("permitted-groups") and users <= entry.names("permitted-logins")

	def check(self, ctx: TaskContext) -> bool:
		return self.satisfied_by(self.state.realms)

	def apply(self, ctx: TaskContext) -> list[Command]:
		realms = RealmList.parse(self.run_checked(ctx, HostCommands.realm_list()).output)
		if self.satisfied_by(realms):
			return []
		realm = self.settings.section
		if self.settings.login_policy is LoginPolicy.ALL:
			return [Command.argv("realm", "permit", "-R", realm, "--all", mutates=True, needs_root=True)]
		commands: list[Command] = []
		if self.settings.permit_groups:
			groups = [self.settings.qualified(name) for name in self.settings.permit_groups]
			commands.append(Command.argv("realm", "permit", "-R", realm, "-g", *groups, mutates=True, needs_root=True))
		if self.settings.permit_users:
			users = [self.settings.qualified(name) for name in self.settings.permit_users]
			commands.append(Command.argv("realm", "permit", "-R", realm, *users, mutates=True, needs_root=True))
		return commands

	def verify(self, ctx: TaskContext) -> bool:
		result = ctx.run(HostCommands.realm_list())
		return result.ok and self.satisfied_by(RealmList.parse(result.output))

	def expected(self, ctx: TaskContext) -> str:
		if self.settings.login_policy is LoginPolicy.ALL:
			return "every domain user may log in"
		names = [f"group {name}" for name in self.settings.permit_groups] + [f"user {name}" for name in self.settings.permit_users]
		return "only " + ", ".join(names) + " may log in"


class SssdDropInStep(JoinStep):
	"""Writes /etc/sssd/conf.d/50-transitus.conf (0600, managed header), checks it with `sssctl config-check` (removed again when
	the check fails), restarts SSSD and clears its cache. /etc/sssd/sssd.conf itself is never edited."""

	title = "Write the SSSD drop-in"
	undo_hint = f"delete {DROP_IN} and restart sssd"

	def check(self, ctx: TaskContext) -> bool:
		return self.state.drop_in == "\n".join(self.settings.drop_in_lines())

	def apply(self, ctx: TaskContext) -> list[Command]:
		self.run_checked(ctx, Command.sh('[ -d "$1" ] || mkdir -m 0711 "$1"', DROP_IN_DIR, mutates=True, needs_root=True))
		self.run_checked(ctx, Command.write_file(DROP_IN, self.settings.drop_in_lines(), "0600"))
		checked = ctx.run(Command.argv("sssctl", "config-check", mutates=False, needs_root=True))
		if not checked.ok:
			self.run_checked(ctx, Command.argv("rm", "-f", DROP_IN, mutates=True, needs_root=True))
			self.state.drop_in = None
			raise StepFailedError(f"`sssctl config-check` refused the configuration, so {DROP_IN} was removed again: {Output.tail(checked.output)}")
		self.state.drop_in = "\n".join(self.settings.drop_in_lines())
		return [
			Command.argv("systemctl", "restart", "sssd.service", mutates=True, needs_root=True),
			Command.argv("sss_cache", "-E", mutates=True, needs_root=True),
		]

	def expected(self, ctx: TaskContext) -> str:
		names = "user@domain names" if self.settings.fqdn_usernames else "short names"
		gpo = ", GPO access permissive" if self.settings.ad_gpo_permissive else ""
		return f"{DROP_IN} (0600): {names}, home {self.settings.home_pattern}{gpo}"


class SudoersStep(JoinStep):
	"""Lets one domain group use sudo: a temporary file checked with `visudo -cf`, installed only when the check passes."""

	title = "Let the domain group use sudo"
	undo_hint = f"delete {SUDOERS}"

	def check(self, ctx: TaskContext) -> bool:
		return self.state.sudoers == "\n".join(self.settings.sudoers_lines())

	def apply(self, ctx: TaskContext) -> list[Command]:
		temporary = f"/root/transitus-sudoers-{self.state.stamp}.tmp"
		remove = Command.argv("rm", "-f", temporary, mutates=True, needs_root=True)
		self.run_checked(ctx, Command.write_file(temporary, self.settings.sudoers_lines(), "0440"))
		checked = ctx.run(Command.argv("visudo", "-cf", temporary, mutates=False, needs_root=True))
		if not checked.ok:
			self.run_checked(ctx, remove)
			raise StepFailedError(f"`visudo -cf` refused the sudoers line, so nothing was installed: {Output.tail(checked.output)}")
		return [Command.argv("install", "-m", "0440", "-o", "root", "-g", "root", temporary, SUDOERS, mutates=True, needs_root=True), remove]

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.settings.sudoers_lines()[-1].split(' ')[0]} may use sudo ({SUDOERS})"


class AdJoinTask(SysadminTask):
	"""Joins the host to an Active Directory domain."""

	slug = "ad-join"
	title = "Join an Active Directory domain"
	mutating = True
	# The settings are checked first, then sudo is asked for once, before the preflight reads root-only files.
	probe_needs_root = False

	def __init__(self) -> None:
		self.__settings: JoinSettings | None = None
		self.__state: HostState | None = None
		self.__lockout: str | None = None

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("domain", required=True, kind=ValidatorKind.DOMAIN),
			ParamSpec("join_user", default="Administrator", kind=ValidatorKind.USERNAME),
			ParamSpec("computer_ou", kind=ValidatorKind.DN),
			ParamSpec("computer_name", kind=ValidatorKind.HOSTNAME),
			ParamSpec("login_policy", ParamType.CHOICE, default="all", choices=("all", "groups_users")),
			ParamSpec("permit_groups"),
			ParamSpec("permit_users"),
			ParamSpec("fqdn_usernames", ParamType.BOOLEAN, default="true"),
			ParamSpec("home_pattern", ParamType.CHOICE, default="/home/%u@%d", choices=("/home/%u@%d", "/home/%u", "/home/%d/%u")),
			ParamSpec("mkhomedir", ParamType.BOOLEAN, default="true"),
			ParamSpec("sudo_group", kind=ValidatorKind.GROUP),
			ParamSpec("ad_gpo_permissive", ParamType.BOOLEAN, default="false"),
			ParamSpec("probe_user", kind=ValidatorKind.USERNAME),
			ParamSpec("dry_run_only", ParamType.BOOLEAN, default="false"),
		]

	def probe(self, ctx: TaskContext) -> None:
		settings = JoinSettings.from_params(ctx.params)
		self.__settings = settings
		ctx.privilege.ensure(ctx.remote, ctx.ui)
		preflight = JoinPreflight(ctx, settings)
		state = preflight.run()
		self.__state = state
		self.__lockout = self.__lockout_risk(ctx, settings)
		if self.__lockout is not None:
			preflight.table.add("Lockout", Verdict.WARN, self.__lockout)
		ctx.out("Preflight:")
		ctx.out(preflight.table.table())
		preflight.table.stop_on_failure()

	def build_plan(self, ctx: TaskContext) -> Plan:
		settings, state = self.__require()
		family = ctx.facts.family
		joined = state.realms.joined_to(settings.domain)
		packages = PackagesStep(settings, state)
		join = RealmJoinStep(settings, state)
		policy = LoginPolicyStep(settings, state)
		changes: list[Step] = [packages, join, policy]
		if settings.mkhomedir and not (family is DistroFamily.RHEL and joined and state.authselect is not None and not state.authselect.managed):
			home = HomeDirectoryStep(settings, state, family)
			changes.insert(2, home)
		elif settings.mkhomedir:
			state.manual.append(UNMANAGED_PAM)
		steps: list[Step] = [BackupStep(settings, state, list(changes)), packages]
		if not joined and state.discovered is None:
			steps.append(DiscoverStep(settings, state))
		steps += changes[1:]
		steps.append(SssdDropInStep(settings, state))
		if settings.sudo_group is not None:
			steps.append(SudoersStep(settings, state))
		plan = Plan(steps, notes=state.notes)
		if self.__lockout is not None:
			plan.note(self.__lockout)
		for manual in state.manual:
			plan.note(manual)
		return plan

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		if self.__settings is None or self.__state is None:
			return
		settings, state = self.__settings, self.__state
		backed_up = any(result.title == BackupStep.title and result.status is StepStatus.APPLIED for result in report.results)
		if backed_up:
			report.notes.append(f"Backup of the files the join changes: {state.backup_dir}")
		report.next_actions += list(dict.fromkeys(state.manual))
		if report.outcome not in ("applied", "nothing to do"):
			if backed_up:
				report.add_row("Backup", state.backup_dir)
			return
		report.notes.append("Reboot: not required")
		report.add_row("Domain", settings.domain)
		# The defaults (the host name, all domain users) go without saying.
		if settings.computer_name:
			report.add_row("Computer account", settings.computer_name)
		if settings.login_policy is not LoginPolicy.ALL:
			report.add_row("Login policy", "only the listed groups and users")
		ctx.progress(None, "Verifying the join")
		report.add_row("Verified", "yes" if JoinVerifier(ctx, settings).verify(report) else "no")
		if backed_up:
			report.add_row("Backup", state.backup_dir)
		example = settings.probe_user or "a domain user"
		report.next_actions.append(f"log in as {example} ({settings.domain}) in a second SSH session before you close this one")

	def __require(self) -> tuple[JoinSettings, HostState]:
		if self.__settings is None or self.__state is None:
			raise StepFailedError("the plan was built before the preflight")
		return self.__settings, self.__state

	@staticmethod
	def __lockout_risk(ctx: TaskContext, settings: JoinSettings) -> str | None:
		"""A warning when the tab's login user is a domain account the group/user list does not cover."""
		if settings.login_policy is not LoginPolicy.GROUPS_USERS:
			return None
		user = ctx.facts.user
		local = ctx.run(Command.argv("cut", "-d:", "-f1", "/etc/passwd", mutates=False))
		if not user or user == "root" or (local.ok and user in local.output.split()):
			return None
		short = user.split("@", 1)[0].lower()
		if short in {name.lower() for name in settings.permit_users}:
			return None
		groups = ctx.run(Command.argv("id", "-nG", mutates=False))
		member_of = {name.split("@", 1)[0].lower() for name in groups.output.split()} if groups.ok else set()
		if member_of & {name.lower() for name in settings.permit_groups}:
			return None
		return (
			f"you are logged in as the domain account {TerminalText.preview(user)}, which the new login policy does not cover: "
			"add it to permit_users or permit_groups, or you may lock yourself out after this session"
		)


class JoinVerifier:
	"""The read-only checks after a join; each result is a note of the console summary, and all of them are the Verification
	section of the result when one did not pass."""

	def __init__(self, ctx: TaskContext, settings: JoinSettings) -> None:
		self.__ctx = ctx
		self.__settings = settings
		self.__lines: list[str] = []
		self.__passed = True

	def verify(self, report: RunReport) -> bool:
		"""Runs the checks; True when every one passed."""
		settings = self.__settings
		realms = self.__ctx.run(HostCommands.realm_list())
		joined = realms.ok and RealmList.parse(realms.output).joined_to(settings.domain)
		self.__note(report, f"realm list shows {settings.domain} as kerberos-member", joined)
		if settings.probe_user is not None:
			name = settings.qualified(settings.probe_user)
			self.__note(report, f"getent passwd {name}", self.__ctx.run(Command.argv("getent", "passwd", name, mutates=False)).ok)
			self.__note(report, f"id {name}", self.__ctx.run(Command.argv("id", name, mutates=False)).ok)
		keytab = self.__ctx.run(Command.argv("klist", "-k", mutates=False, needs_root=True))
		self.__note(report, "klist -k lists the host keytab", keytab.ok)
		active = self.__ctx.run(Command.argv("systemctl", "is-active", "sssd.service", mutates=False))
		self.__note(report, "sssd is active", active.ok and active.output.strip() == "active")
		if not self.__passed:
			report.add_section("Verification", "\n".join(self.__lines), monospace=True)
		return self.__passed

	def __note(self, report: RunReport, what: str, passed: bool) -> None:
		line = f"{what}: {'ok' if passed else 'FAILED'}"
		report.notes.append(f"Verify: {line}")
		self.__lines.append(line)
		self.__passed = self.__passed and passed


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(AdJoinTask()))


# endregion

if __name__ == "__main__":
	main()
