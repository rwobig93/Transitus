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
import sys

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
	tail,
)
from transitus_sysadmin.accounts import (
	KEY_FILE,
	READ_TIMEOUT_S,
	ROOT,
	SHOWN_KEYS,
	SSH_DIR,
	Account,
	AccountState,
	Fingerprint,
	HostReader,
	KeyFileSetting,
	KeyLine,
	KeysPlan,
	PublicKeyLine,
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
# Groups that give root or the container daemon; adding a user there gets the danger confirmation.
PRIVILEGED_GROUPS = frozenset({"wheel", "sudo", "root", "admin", "docker", "lxd"})
BACKUP_INFIX = ".transitus-bak-"
NEW_SUFFIX = ".transitus-new"
LOCK_NOTE = "usermod -L locks the password only; key logins can continue until the keys are removed or the account is expired (`chage -E 0`)"

# endregion


# region Classes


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
			raise StepFailedError(f"`grep` on {self.state.account.key_file} failed (exit {result.exit_code}): {tail(result.output, 2, 300)}")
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
