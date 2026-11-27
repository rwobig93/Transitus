# Changes one existing local user: locks or unlocks the password, or adds the user to a group.
# It never creates or deletes users, never sets or reads passwords and never touches keys.
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Locks or unlocks an existing local user, or adds the user to a group"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "action"
# type = "choice"
# label = "Action"
# description = "lock and unlock change the password lock of the user; add_to_group appends the user to a group. Required: pick one"
# choices = ["lock", "unlock", "add_to_group"]
# [[parameter]]
# name = "user"
# type = "string"
# label = "User"
# description = "An existing local login name"
# required = true
# pattern = "^[A-Za-z_][A-Za-z0-9_.-]{0,31}$"
# [[parameter]]
# name = "group"
# type = "string"
# label = "Group"
# description = "Required for add_to_group: an existing group, for example wheel or sudo. The user is appended, never replaced"
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# default = false

"""User account changes (14-user-account). Built on `transitus_sysadmin`: every value that reaches a command is validated, every command is an
argument vector, and nothing that changes the host runs before the plan is confirmed.

Safety rules: `root` and the login user of the tab are never locked; locking changes the password only, so key logins continue; adding a user to a
group appends and never replaces, and a group that grants administrative rights or the container daemon gets the danger confirmation."""

# region Imports

# Python native packages
import sys

# Local packages
from transitus_sysadmin import (
	Choice,
	Command,
	Outcome,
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
	require_api,
)
from transitus_sysadmin.accounts import ROOT, AccountState, HostReader, KeysPlan
from transitus_sysadmin.pick import ListPicker

# endregion

# region Globals

SLUG = "user-account"
LOCK = "lock"
UNLOCK = "unlock"
ADD_TO_GROUP = "add_to_group"
ACTIONS = (LOCK, UNLOCK, ADD_TO_GROUP)
# Groups that give root or the container daemon; adding a user there gets the danger confirmation.
PRIVILEGED_GROUPS = frozenset({"wheel", "sudo", "root", "admin", "docker", "lxd"})
LOCK_NOTE = "usermod -L locks the password only; key logins can continue until the keys are removed or the account is expired (`chage -E 0`)"

# endregion


# region Classes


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


class UserAccountTask(SysadminTask):
	"""Lock or unlock one existing account, or add it to a group."""

	slug = SLUG
	title = "User: lock state and groups"
	mutating = True
	probe_needs_root = True

	def __init__(self) -> None:
		self.__action = ""
		self.__reader: HostReader | None = None
		self.__state: AccountState | None = None
		self.__group = ""

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("action", ParamType.CHOICE, choices=ACTIONS),
			ParamSpec("user", required=True, kind=ValidatorKind.USERNAME),
			ParamSpec("group", kind=ValidatorKind.GROUP, required_when=("action", ADD_TO_GROUP)),
		]

	def probe(self, ctx: TaskContext) -> None:
		params = ctx.params
		self.__action = self.__pick_action(ctx, params.text("action"))
		user = params.require_text("user")
		# An action picked in the dialog has not been through the parameter check yet.
		if self.__action == ADD_TO_GROUP and params.text("group") is None:
			raise ValidationError(f"parameter `group` is required when `action` is `{ADD_TO_GROUP}`")
		if self.__action == LOCK:
			self.__refuse_lock(user, ctx.facts.user)
		reader = HostReader(ctx)
		self.__reader = reader
		self.__state = reader.state(reader.target(user), files=False)
		if self.__action == ADD_TO_GROUP:
			self.__group = params.require_text("group")
			if not reader.group_exists(self.__group):
				raise RefusedError(f"the group `{self.__group}` does not exist on this host")

	def build_plan(self, ctx: TaskContext) -> Plan:
		reader, state = self.__require_probe()
		ctx.out(state.summary)
		if self.__action != ADD_TO_GROUP:
			lock = LockStep(state, reader, lock=self.__action == LOCK)
			notes = ["Command: " + command.display() for command in lock.commands()]
			return KeysPlan([lock], notes=[*notes, LOCK_NOTE] if lock.lock else notes, danger=lock.lock)
		group = GroupStep(state, self.__group, reader)
		privileged = self.__group in PRIVILEGED_GROUPS
		notes = ["Command: " + command.display() for command in group.commands()]
		return KeysPlan([group], notes=[*notes, f"the group {self.__group} grants administrative rights"] if privileged else notes, danger=privileged)

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		if report.outcome != Outcome.APPLIED or self.__reader is None or self.__state is None:
			return
		ctx.progress(None, "Reading the account after the change")
		after = self.__reader.state(self.__state.account, files=False)
		table = Table(["User", "Password", "Groups", "Keys"])
		table.add(after.account.name, after.lock_text, " ".join(after.groups), "-")
		report.add_row("Action", self.__action)
		report.add_row("Users", 1)
		report.add_section("After the change", table.render(), monospace=True)
		report.notes.append(f"After the change:\n{table.render()}")
		if self.__action == LOCK:
			report.result_note(LOCK_NOTE)

	@staticmethod
	def __pick_action(ctx: TaskContext, given: str | None) -> str:
		"""The given action, else the one picked in the dialog; a run nobody can answer is refused naming the allowed values."""
		options = [Choice(LOCK, "Lock the password"), Choice(UNLOCK, "Unlock the password"), Choice(ADD_TO_GROUP, "Add the user to a group")]
		try:
			return ListPicker.one(ctx, "action", given, options, question="What should change on the account?", title="User: lock state and groups")
		except RefusedError as error:
			raise RefusedError(f"parameter `action` is required: pass one of {', '.join(ACTIONS)} (`action=...`); {error}") from None

	@staticmethod
	def __refuse_lock(user: str, login: str) -> None:
		if user == ROOT:
			raise RefusedError("refused: `root` is never locked by this script")
		if not login or user == login:
			raise RefusedError("refused: the account this tab is logged in with is never locked (that would lock you out)")

	def __require_probe(self) -> tuple[HostReader, AccountState]:
		if self.__reader is None or self.__state is None:
			raise StepFailedError("the plan was built before the probe")
		return self.__reader, self.__state


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(UserAccountTask()))


# endregion

if __name__ == "__main__":
	main()
