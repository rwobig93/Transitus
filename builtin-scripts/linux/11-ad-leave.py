# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Takes the host out of an Active Directory domain joined with the AD join script, optionally deleting its computer account"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "domain"
# type = "string"
# label = "Active Directory domain to leave"
# description = "The DNS name of the domain, such as corp.example.com"
# required = true
# [[parameter]]
# name = "remove_account"
# type = "boolean"
# label = "Also delete the computer account in the domain"
# description = "Needs a domain account that may delete it; its password is asked for after you confirm"
# default = false
# [[parameter]]
# name = "join_user"
# type = "string"
# label = "Domain account that deletes the computer account"
# default = "Administrator"
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# default = false

"""Takes the host of the bound SSH tab out of an Active Directory domain that 10-ad-join.py joined.

`realm leave` (local only), or `realm leave --remove` to also delete the computer account, with the domain password typed by
Transitus at realm's `Password for` prompt from a secret handle. Then only the transitus-managed drop-ins are removed (the SSSD
drop-in and the sudoers file, recognised by their `# managed by transitus` first line), and on RHEL the authselect profile
recorded before the join is restored when a transitus backup holds it. The domain name must be typed to confirm."""

# region Imports

# Python native packages
import sys
from dataclasses import dataclass, field

# Local packages
from transitus_sysadmin import (
	CancelledError,
	Command,
	DistroFamily,
	ParamSpec,
	ParamType,
	Plan,
	RunReport,
	Step,
	StepFailedError,
	StepStatus,
	SysadminRunner,
	SysadminTask,
	TaskContext,
	ValidatorKind,
	Validators,
	require_api,
)
from transitus_sysadmin.validators import TerminalText

# endregion

# region Globals

MANAGED_HEADER = "# managed by transitus"
DROP_IN = "/etc/sssd/conf.d/50-transitus.conf"
SUDOERS = "/etc/sudoers.d/transitus-ad"
AUTHSELECT_RECORD = "authselect-before-join.txt"
# realm(8) asks `Password for <user>: ` on its own line; anchored so the echo of the command line never matches.
LEAVE_PROMPT_REGEX = r"^Password for [^\s:]+: ?$"
LEAVE_TIMEOUT_S = 300
NOT_FOUND = 127
ABSENT = "@@absent"
MANUAL_PAM: dict[DistroFamily, str] = {
	DistroFamily.DEBIAN: "pam-auth-update --disable mkhomedir",
	DistroFamily.SUSE: "pam-config -d --mkhomedir",
}


# endregion


# region Classes


class Output:
	"""Small readers of command output."""

	@staticmethod
	def tail(output: str, lines: int = 3) -> str:
		kept = [line for line in output.splitlines() if line.strip()][-lines:]
		return TerminalText.clean(" | ".join(kept), 400) or "no output"


@dataclass(frozen=True)
class RealmEntry:
	"""One realm of `realm list`: its name line and the `key: value` lines under it."""

	name: str
	fields: dict[str, str] = field(default_factory=dict)

	@property
	def domain(self) -> str:
		return self.fields.get("domain-name", self.name).lower()

	@property
	def joined(self) -> bool:
		return self.fields.get("configured", "") == "kerberos-member"


class RealmList:
	"""The realms `realm list` printed."""

	def __init__(self, entries: list[RealmEntry]) -> None:
		self.__entries = list(entries)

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
			if separator and entries:
				entries[-1].fields[key] = value.strip()
		return cls(entries)

	def joined_to(self, domain: str) -> bool:
		return any(entry.joined and entry.domain == domain.lower() for entry in self.__entries)

	def joined_domains(self) -> list[str]:
		return [entry.domain for entry in self.__entries if entry.joined]


@dataclass(frozen=True)
class AuthselectState:
	"""What `authselect current` printed (or a transitus backup recorded): the profile and its features."""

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
	def restorable(self) -> bool:
		"""Whether every name is plain enough to pass to `authselect select` (custom profiles are left to the admin)."""
		return self.profile is not None and all(Validators.is_valid(ValidatorKind.PACKAGE, name) for name in (self.profile, *self.features))

	def same_as(self, other: "AuthselectState") -> bool:
		return self.profile == other.profile and set(self.features) == set(other.features)

	def describe(self) -> str:
		return " ".join((self.profile or "none", *self.features))


@dataclass
class LeaveState:
	"""What the probe learned."""

	joined: bool = False
	other_domains: list[str] = field(default_factory=list)
	drop_in: str | None = None
	sudoers: str | None = None
	record_path: str | None = None
	record: AuthselectState | None = None
	current: AuthselectState | None = None
	notes: list[str] = field(default_factory=list)


class Files:
	"""Reading root-only files and recognising the transitus-managed ones."""

	@staticmethod
	def read(ctx: TaskContext, path: str) -> str | None:
		result = ctx.run(Command.sh('if [ -e "$1" ]; then cat "$1"; else echo @@absent; fi', path, mutates=False, needs_root=True))
		if not result.ok:
			raise StepFailedError(f"reading {path} as root failed (exit {result.exit_code}): {Output.tail(result.output)}")
		text = result.output.rstrip("\n")
		return None if text == ABSENT else text

	@staticmethod
	def managed(text: str | None) -> bool:
		return text is not None and text.splitlines()[:1] == [MANAGED_HEADER]


class LeaveStep(Step):
	"""`realm leave` (local) or `realm leave --remove` with the password typed by Transitus at realm's prompt."""

	title = "Leave the domain"
	destructive = True
	undo_hint = "join again with 10-ad-join.py"

	def __init__(self, domain: str, remove_account: bool, join_user: str, state: LeaveState) -> None:
		self.domain = domain
		self.remove_account = remove_account
		self.join_user = join_user
		self.state = state

	def check(self, ctx: TaskContext) -> bool:
		return not self.state.joined

	def apply(self, ctx: TaskContext) -> list[Command]:
		if not self.remove_account:
			return [Command.argv("realm", "leave", self.domain, mutates=True, needs_root=True, timeout_s=LEAVE_TIMEOUT_S)]
		command = Command.argv("realm", "leave", "-U", self.join_user, "--remove", self.domain, mutates=True, needs_root=True, timeout_s=LEAVE_TIMEOUT_S)
		secret = ctx.ui.secret(f"Password of the domain account {self.join_user} that deletes this host's computer account in {self.domain}", title="Leave the domain")
		if secret is None:
			raise CancelledError("no password was given, so the host did not leave the domain")
		result = ctx.remote.run(command, secret=secret, secret_prompt=LEAVE_PROMPT_REGEX)
		if not result.ok:
			raise StepFailedError(f"`realm leave` failed (exit {result.exit_code}): {Output.tail(result.output)}")
		return []

	def verify(self, ctx: TaskContext) -> bool:
		result = ctx.run(Command.argv("realm", "list", mutates=False))
		return result.ok and not RealmList.parse(result.output).joined_to(self.domain)

	def expected(self, ctx: TaskContext) -> str:
		account = "computer account deleted" if self.remove_account else "computer account kept in the domain"
		return f"not a member of {self.domain} ({account})"

	def confirm_phrase(self, ctx: TaskContext) -> str:
		return self.domain


class RemoveManagedFileStep(Step):
	"""Deletes a file 10-ad-join.py wrote; a file without the managed header is never in the plan."""

	def __init__(self, path: str, title: str, after: list[Command]) -> None:
		self.path = path
		self.title = title
		self.after = after
		self.undo_hint = "run 10-ad-join.py again"

	def apply(self, ctx: TaskContext) -> list[Command]:
		return [Command.argv("rm", "-f", self.path, mutates=True, needs_root=True), *self.after]

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.path} removed"


class RestoreAuthselectStep(Step):
	"""Selects the authselect profile a transitus backup recorded before the join; asks its own yes. Never forces."""

	title = "Restore the authselect profile from before the join"

	def __init__(self, state: LeaveState, record: AuthselectState) -> None:
		self.state = state
		self.record = record
		self.undo_hint = f"authselect select {state.current.describe() if state.current else 'sssd'}"
		self.separate_confirm = f"Select the authselect profile recorded before the join ({record.describe()}, from {state.record_path})?"

	def check(self, ctx: TaskContext) -> bool:
		return self.state.current is not None and self.state.current.same_as(self.record)

	def apply(self, ctx: TaskContext) -> list[Command]:
		result = ctx.run(Command.argv("authselect", "current", mutates=False))
		if AuthselectState.parse(result.output).same_as(self.record):
			return []
		assert self.record.profile is not None
		return [Command.argv("authselect", "select", self.record.profile, *self.record.features, mutates=True, needs_root=True)]

	def expected(self, ctx: TaskContext) -> str:
		return f"authselect profile {self.record.describe()}"


class AdLeaveTask(SysadminTask):
	"""Leaves an Active Directory domain and removes what 10-ad-join.py added."""

	slug = "ad-leave"
	title = "Leave an Active Directory domain"
	mutating = True
	probe_needs_root = True

	def __init__(self) -> None:
		self.__state: LeaveState | None = None
		self.__left_alone: list[str] = []
		self.__domain = ""

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("domain", required=True, kind=ValidatorKind.DOMAIN),
			ParamSpec("remove_account", ParamType.BOOLEAN, default="false"),
			ParamSpec("join_user", default="Administrator", kind=ValidatorKind.USERNAME),
			ParamSpec("dry_run_only", ParamType.BOOLEAN, default="false"),
		]

	def probe(self, ctx: TaskContext) -> None:
		domain = Validators.domain(ctx.params.require_text("domain"))
		self.__domain = domain
		state = LeaveState()
		ctx.progress(None, f"Checking the membership of {domain}")
		realms = ctx.run(Command.argv("realm", "list", mutates=False))
		if realms.ok:
			parsed = RealmList.parse(realms.output)
			state.joined = parsed.joined_to(domain)
			state.other_domains = [name for name in parsed.joined_domains() if name != domain.lower()]
		elif realms.exit_code != NOT_FOUND:
			raise StepFailedError(f"`realm list` failed (exit {realms.exit_code}): {Output.tail(realms.output)}")
		ctx.progress(None, "Reading the files the join manages")
		state.drop_in = Files.read(ctx, DROP_IN)
		state.sudoers = Files.read(ctx, SUDOERS)
		if ctx.facts.family is DistroFamily.RHEL:
			self.__authselect(ctx, state)
		self.__state = state
		joined = f"joined to {domain}" if state.joined else f"not joined to {domain}"
		others = f"; also joined to {', '.join(state.other_domains)}" if state.other_domains else ""
		ctx.out(f"Membership: {joined}{others}")

	def build_plan(self, ctx: TaskContext) -> Plan:
		state = self.__require()
		domain = self.__domain
		steps: list[Step] = [LeaveStep(domain, ctx.params.flag("remove_account"), Validators.username(ctx.params.require_text("join_user")), state)]
		notes = list(state.notes)
		self.__left_alone = []
		section = f"[domain/{domain.lower()}]"
		if Files.managed(state.drop_in) and section in (state.drop_in or "").splitlines():
			steps.append(RemoveManagedFileStep(DROP_IN, "Remove the SSSD drop-in", [Command.argv("systemctl", "try-restart", "sssd.service", mutates=True, needs_root=True)]))
		elif state.drop_in is not None:
			self.__left_alone.append(f"{DROP_IN} is left alone: it is not the transitus drop-in of {domain}")
			notes.append(self.__left_alone[-1])
		if Files.managed(state.sudoers):
			steps.append(RemoveManagedFileStep(SUDOERS, "Remove the sudoers drop-in", []))
		elif state.sudoers is not None:
			self.__left_alone.append(f"{SUDOERS} is left alone: it is not managed by transitus")
			notes.append(self.__left_alone[-1])
		if state.record is not None and state.record.restorable:
			steps.append(RestoreAuthselectStep(state, state.record))
		elif state.record is not None and state.record.profile is not None:
			self.__left_alone.append(f"the authselect profile recorded before the join ({TerminalText.preview(state.record.describe())}) is a custom one: restore it by hand")
			notes.append(self.__left_alone[-1])
		if ctx.facts.family in MANUAL_PAM:
			notes.append(f"home directory creation stays on; to turn it off run `{MANUAL_PAM[ctx.facts.family]}` as root")
		return Plan(steps, notes=notes)

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		if self.__state is None or report.outcome not in ("applied", "nothing to do"):
			return
		removed = [result.title for result in report.results if result.status is StepStatus.APPLIED and result.title.startswith("Remove")]
		if removed:
			report.notes.append("Removed: " + ", ".join(removed))
		left = any(result.title == LeaveStep.title and result.status is StepStatus.APPLIED for result in report.results)
		report.add_summary(f"Left the domain {self.__domain}" if left else f"The host was not joined to {self.__domain}")
		report.add_row("Removed", len(removed))
		lines = [*(f"removed: {title}" for title in removed), *(f"left alone: {note}" for note in self.__left_alone)]
		if lines:
			report.add_section("Removed and left alone", "\n".join(lines))
		report.notes.append("Reboot: not required")
		if ctx.facts.family in MANUAL_PAM:
			report.next_actions.append(f"if domain users no longer log in here, turn off home directory creation: `{MANUAL_PAM[ctx.facts.family]}`")
		report.next_actions.append("log in with a local account in a second SSH session before you close this one")

	def __require(self) -> LeaveState:
		if self.__state is None:
			raise StepFailedError("the plan was built before the probe")
		return self.__state

	@staticmethod
	def __authselect(ctx: TaskContext, state: LeaveState) -> None:
		current = ctx.run(Command.argv("authselect", "current", mutates=False))
		if current.exit_code == NOT_FOUND:
			return
		state.current = AuthselectState.parse(current.output)
		records = ctx.run(Command.sh('for f in /root/transitus-backup-*/authselect-before-join.txt; do if [ -f "$f" ]; then echo "$f"; fi; done', mutates=False, needs_root=True))
		paths = sorted(path.strip() for path in records.output.splitlines() if records.ok and Validators.is_valid(ValidatorKind.ABS_PATH, path.strip()))
		if not paths:
			state.notes.append("no transitus backup records the authselect profile from before the join, so it is not restored")
			return
		state.record_path = paths[-1]
		text = Files.read(ctx, paths[-1])
		state.record = AuthselectState.parse(text or "")
		if state.record.profile is None:
			state.notes.append(f"authselect managed no profile before the join ({state.record_path}), so none is restored")


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(AdLeaveTask()))


# endregion

if __name__ == "__main__":
	main()
