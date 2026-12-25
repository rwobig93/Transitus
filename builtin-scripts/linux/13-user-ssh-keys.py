# Adds or removes one public key in the authorized_keys file of an existing local user.
# It never creates or deletes users, never sets or reads passwords and never touches private keys; authorized_keys gets an exact-line idempotent append only.
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt", "tabs:write"]
# transitus:parameters
# description = "Adds or removes one SSH public key of an existing local user"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "action"
# type = "choice"
# label = "Action"
# description = "Add appends the public key to the user's authorized_keys; remove lists the keys of the user by fingerprint and deletes the ones you pick"
# choices = ["add", "remove"]
# default = "add"
# [[parameter]]
# name = "user"
# type = "string"
# label = "User"
# description = "An existing local login name"
# required = true
# pattern = "^[A-Za-z_][A-Za-z0-9_.-]{0,31}$"
# [[parameter]]
# name = "public_key"
# type = "string"
# label = "Public key (one line)"
# description = "Required for add: a .pub line (ssh-ed25519, ssh-rsa, ecdsa-sha2-*, sk-*). For remove: optional, the key to delete; empty lists the keys by fingerprint to pick. Never paste a private key."
# [[parameter]]
# name = "dry_run_only"
# type = "boolean"
# label = "Dry run only"
# description = "Show the plan and stop before anything is changed"
# default = false

"""User SSH keys (13-user-ssh-keys). Built on `transitus_sysadmin`: every value that reaches a command is validated, every command is an argument
vector, and nothing that changes the host runs before the plan is confirmed.

Safety rules: a key is one well-formed line that starts with its key type (no options, no line breaks, never a private key); the login user of
the tab never loses the last key; removing a key of the login user needs a typed confirmation because it may be the key in use. The user controls
everything below the home directory, so every command there runs as that user (`runuser`), never as root; only `restorecon`, which labels by
policy without recursing, runs as root. An existing `.ssh` folder and `authorized_keys` keep their mode and SELinux context (only missing ones are
created); files the user cannot write are left alone, and a `.ssh` folder or key file that is a symlink is refused."""

# region Imports

# Python native packages
import shlex
import sys
from collections.abc import Sequence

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
	ValidatorKind,
	require_api,
	tail,
)
from transitus_sysadmin.accounts import (
	KEY_FILE,
	MAX_KEY_CHARS,
	MAX_NAMED_KEY_CHARS,
	SSH_DIR,
	UNREADABLE_NOTE,
	Account,
	AccountState,
	Fingerprint,
	HostReader,
	KeyFileSetting,
	KeyLine,
	KeysPlan,
	PublicKeyLine,
)
from transitus_sysadmin.command import READ_TIMEOUT_S
from transitus_sysadmin.pick import ListPicker

# endregion

# region Globals

SLUG = "user-ssh-keys"
ADD = "add"
REMOVE = "remove"
ACTIONS = (ADD, REMOVE)
BACKUP_INFIX = ".transitus-bak-"

# endregion


# region Classes


class UserKeyStep(Step):
	"""A step that changes files below a home directory, always as their user."""

	@staticmethod
	def require_writable(ctx: TaskContext, account: Account, *paths: str) -> None:
		"""Fails the step with what to do when the user cannot write a path; root is never used instead."""
		for path in paths:
			result = ctx.run(Command.argv("test", "-w", path, mutates=False, timeout_s=READ_TIMEOUT_S).as_user(account.name))
			if result.exit_code == 1:
				raise StepFailedError(f"{path} is not writable by {account.name}; edit it by hand")
			if not result.ok:
				raise StepFailedError(f"`test -w` on {path} failed (exit {result.exit_code}): {tail(result.output, 2, 300)}")


class AddKeyStep(UserKeyStep):
	"""Appends one public key line. A missing `.ssh` folder (700) and key file (600) are created by the user; existing ones are only appended to,
	so their owner, mode and SELinux context stay."""

	title = "Add the public key to authorized_keys"
	undo_hint = "run this script with action remove"

	def __init__(self, state: AccountState, key: PublicKeyLine, fingerprint: Fingerprint, reader: HostReader, *, selinux: bool) -> None:
		self.state = state
		self.key = key
		self.fingerprint = fingerprint
		self.selinux = selinux
		self.__reader = reader

	def check(self, ctx: TaskContext) -> bool:
		if not self.state.key_file:
			return False
		account = self.state.account
		result = ctx.run(Command.argv("grep", "-qxF", "--", self.key.text, account.key_file, mutates=False, timeout_s=READ_TIMEOUT_S).as_user(account.name))
		if result.exit_code == 1:
			return False
		if not result.ok:
			raise StepFailedError(f"`grep` on {self.state.account.key_file} failed (exit {result.exit_code}): {tail(result.output, 2, 300)}")
		return True

	def commands(self) -> list[Command]:
		account = self.state.account
		commands: list[Command] = []
		if not self.state.ssh_dir:
			commands.append(Command.argv("install", "-d", "-m", "700", account.ssh_dir, mutates=True).as_user(account.name))
		if not self.state.key_file:
			commands.append(Command.argv("install", "-m", "600", "/dev/null", account.key_file, mutates=True).as_user(account.name))
		# Appends one line; a last line without a line break first gets one, so two keys never end up on one line.
		commands.append(
			Command.sh(
				'if [ -s "$2" ] && [ -n "$(tail -c 1 "$2")" ]; then printf "\\n" >> "$2"; fi; printf "%s\\n" "$1" >> "$2"',
				self.key.text,
				account.key_file,
				mutates=True,
			).as_user(account.name)
		)
		if not self.state.key_file:
			commands.append(Command.argv("chmod", "600", account.key_file, mutates=True).as_user(account.name))
		if self.selinux:
			commands.append(Command.argv("restorecon", "--", account.ssh_dir, account.key_file, mutates=True, needs_root=True))
		return commands

	def apply(self, ctx: TaskContext) -> list[Command]:
		account = self.state.account
		# The deepest of these that exists is what the first command writes.
		target = account.key_file if self.state.key_file else (account.ssh_dir if self.state.ssh_dir else account.home)
		self.require_writable(ctx, account, target)
		return self.commands()

	def verify(self, ctx: TaskContext) -> bool:
		found, _ = self.__reader.fingerprints(self.state.account, self.state.account.key_file)
		return any(fingerprint.digest == self.fingerprint.digest for fingerprint in found)

	def expected(self, ctx: TaskContext) -> str:
		return f"{self.state.account.name} accepts {self.fingerprint.digest}"


class RemoveKeyStep(UserKeyStep):
	"""Removes the exact chosen lines (and any identical duplicate) after one backup. The login user's own keys need a typed confirmation, because the
	key in use may be among them."""

	def __init__(self, state: AccountState, chosen: Sequence[KeyLine], stamp: str, reader: HostReader, *, own: bool) -> None:
		self.state = state
		self.chosen = tuple(chosen)
		self.title = "Remove the public keys from authorized_keys" if len(self.chosen) > 1 else "Remove the public key from authorized_keys"
		self.stamp = stamp
		self.own = own
		self.destructive = own
		self.backup = f"{state.account.key_file}{BACKUP_INFIX}{stamp}"
		# The user can change the backup, so copying it back with plain root rights would follow what they put there.
		self.undo_hint = shlex.join(["sudo", "runuser", "-u", state.account.name, "--", "cp", "-p", self.backup, state.account.key_file])
		self.__reader = reader

	def commands(self) -> list[Command]:
		account = self.state.account
		file = account.key_file
		commands = [
			Command.sh(
				'if [ -e "$2" ] || [ -L "$2" ]; then echo "$2 already exists"; exit 1; fi; cp -p -- "$1" "$2"',
				file,
				self.backup,
				mutates=True,
			).as_user(account.name)
		]
		# Finds the line of "$2" with the SHA-256 "$1" and removes every line equal to it: the new file starts as a full copy (mode, SELinux context)
		# under a fresh name, is rewritten in place and renamed over. One such command per distinct chosen line, after the single backup of the
		# untouched file.
		for digest in dict.fromkeys(line.digest for line in self.chosen):
			commands.append(
				Command.sh(
					'umask 077; while IFS= read -r l || [ -n "$l" ]; do h=$(printf "%s" "$l" | sha256sum); [ "${h%% *}" = "$1" ] && break; done < "$2"; '
					'[ -n "$l" ] || { echo "the key is no longer in $2"; exit 1; }; '
					't=$(mktemp "$2.transitus-new.XXXXXX") || exit 1; cp --preserve=all "$2" "$t" || { rm -f "$t"; exit 1; }; '
					'grep -vxF -- "$l" "$2" > "$t"; s=$?; if [ "$s" -gt 1 ] || ! mv -f "$t" "$2"; then rm -f "$t"; exit 1; fi',
					digest,
					file,
					mutates=True,
				).as_user(account.name)
			)
		return commands

	def apply(self, ctx: TaskContext) -> list[Command]:
		account = self.state.account
		self.require_writable(ctx, account, account.ssh_dir, account.key_file)
		return self.commands()

	def verify(self, ctx: TaskContext) -> bool:
		found, _ = self.__reader.fingerprints(self.state.account, self.state.account.key_file)
		gone = {line.fingerprint.digest for line in self.chosen}
		return all(fingerprint.digest not in gone for fingerprint in found)

	def expected(self, ctx: TaskContext) -> str:
		digests = ", ".join(dict.fromkeys(line.fingerprint.digest for line in self.chosen))
		return f"{self.state.account.name} no longer accepts {digests} (backup {self.backup})"

	def confirm_phrase(self, ctx: TaskContext) -> str:
		return f"REMOVE MY OWN KEY {self.state.account.name}" if self.own else ""


class UserSshKeysTask(SysadminTask):
	"""Add one public key to, or remove one from, the `authorized_keys` of an existing user."""

	slug = SLUG
	title = "User: add or remove an SSH key"
	mutating = True
	probe_needs_root = True

	def __init__(self) -> None:
		self.__action = ADD
		self.__reader: HostReader | None = None
		self.__states: list[AccountState] = []
		self.__key: PublicKeyLine | None = None
		self.__fingerprint: Fingerprint | None = None
		self.__selinux = False
		self.__lines: list[KeyLine] = []
		self.__stamp = ""
		self.__key_setting: KeyFileSetting | None = None

	def parameter_spec(self) -> list[ParamSpec]:
		return [
			ParamSpec("action", ParamType.CHOICE, default=ADD, choices=ACTIONS),
			ParamSpec("user", required=True, kind=ValidatorKind.USERNAME),
			ParamSpec("public_key", required_when=("action", ADD)),
		]

	def probe(self, ctx: TaskContext) -> None:
		params = ctx.params
		self.__action = params.require_text("action")
		user = params.require_text("user")
		text = params.text("public_key")
		if text is not None:
			self.__key = PublicKeyLine.parse(text, MAX_KEY_CHARS if self.__action == ADD else MAX_NAMED_KEY_CHARS)
		reader = HostReader(ctx)
		self.__reader = reader
		self.__probe_account(ctx, reader, reader.target(user), ctx.facts.user)

	def build_plan(self, ctx: TaskContext) -> Plan:
		reader = self.__require_reader()
		state = self.__states[0]
		ctx.out(state.summary)
		if self.__action == ADD:
			return self.__plan_add(ctx, reader, state)
		return self.__plan_remove(ctx, reader, state)

	def post_summary(self, ctx: TaskContext, report: RunReport) -> None:
		if report.outcome != Outcome.APPLIED or self.__reader is None or not self.__states:
			return
		ctx.progress(None, "Reading the account after the change")
		table = Table(["User", "Password", "Groups", "Keys"])
		for before in self.__states:
			after = self.__reader.state(before.account, files=True)
			table.add(after.account.name, after.lock_text, " ".join(after.groups), len(after.fingerprints) if after.readable else UNREADABLE_NOTE)
		report.add_row("Action", self.__action)
		report.add_row("Users", len(self.__states))
		report.add_section("After the change", table.render(), monospace=True)
		report.notes.append(f"After the change:\n{table.render()}")
		if self.__action == REMOVE:
			report.next_actions.append("log in as the user in a second SSH session to check that the remaining keys work")
		else:
			unread = "" if self.__key_setting is not None else "; sshd_config (AuthorizedKeysFile) was not read, the standard ~/.ssh/authorized_keys was used"
			report.next_actions.append(f"check the login with the new key{unread}")

	def __probe_account(self, ctx: TaskContext, reader: HostReader, account: Account, login: str) -> None:
		problem = account.home_problem
		if problem is not None:
			raise RefusedError(f"cannot manage keys of `{account.name}`: {problem}")
		if not reader.runs_as(account):
			raise RefusedError(f"cannot run commands as `{account.name}` on this host (runuser and setsid from util-linux and timeout from coreutils are needed)")
		state = reader.state(account, files=True, sshd=True)
		if not state.readable:
			raise StepFailedError(f"the files of `{account.name}` could not be read: a command run as that user was stopped or did not finish")
		if not state.home_exists:
			raise RefusedError(f"the home directory {account.home} of `{account.name}` does not exist")
		problem = reader.stays_inside_home(account, state)
		if problem is not None:
			raise RefusedError(f"refused: {problem}; it is not a plain path inside the home")
		setting = state.key_setting
		if setting is not None and not setting.uses_default_files:
			raise RefusedError(f"sshd reads {setting.shown()} for `{account.name}`, not ~/{SSH_DIR}/{KEY_FILE}; edit that file by hand")
		self.__key_setting = setting
		if not account.interactive:
			ctx.out(f"Note: `{account.name}` has the shell {account.shell}, so it cannot log in with a key")
		self.__states = [state]
		if self.__action == ADD:
			assert self.__key is not None
			self.__fingerprint = reader.fingerprint_of(self.__key)
			self.__selinux = reader.selinux_enforcing()
			return
		if not state.key_file:
			raise RefusedError(f"`{account.name}` has no {account.key_file}; there is no key to remove")
		if not state.fingerprints:
			raise RefusedError(f"{account.key_file} holds no key that ssh-keygen can read ({state.key_note or 'no keys'}); there is no key to remove")
		if account.name == login and len(state.fingerprints) <= 1:
			raise RefusedError(f"refused: this is the last key of `{login}`, the account this tab is logged in with; removing it could lock you out")
		self.__lines = reader.key_lines(account, state)
		self.__stamp = reader.stamp()

	def __plan_add(self, ctx: TaskContext, reader: HostReader, state: AccountState) -> Plan:
		assert self.__key is not None and self.__fingerprint is not None
		fingerprint = self.__fingerprint
		ctx.out(f"Key to add: {fingerprint.describe()}")
		ctx.out(Fingerprint.list_text("Keys now in " + state.account.key_file, state.fingerprints))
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
			notes.append("SELinux enforces: restorecon relabels the .ssh folder and authorized_keys afterwards")
		for command in step.commands():
			ctx.out("Command: " + self.__shown(command, {self.__key.text: fingerprint}))
		return KeysPlan([step], notes=notes, danger=False)

	def __plan_remove(self, ctx: TaskContext, reader: HostReader, state: AccountState) -> Plan:
		account = state.account
		ctx.out(Fingerprint.list_text("Keys now in " + account.key_file, state.fingerprints))
		chosen = self.__chosen_lines(ctx, reader, account)
		own = account.name == ctx.facts.user
		if own and {line.fingerprint.digest for line in chosen} >= {line.fingerprint.digest for line in self.__lines}:
			raise RefusedError(f"refused: that removes every key of `{account.name}`, the account this tab is logged in with; keep at least one")
		for line in chosen:
			ctx.out(f"Key to remove: line {line.number}, {line.fingerprint.describe()}")
		step = RemoveKeyStep(state, chosen, self.__stamp, reader, own=own)
		for command in step.commands():
			ctx.out("Command: " + command.display())
		notes = ["Every line equal to a chosen one is removed; a backup of the file is kept", f"To undo: {step.undo_hint}"]
		if step.own:
			notes.append(f"{account.name} is this tab's login: the key in use may be removed")
		return KeysPlan([step], notes=notes, danger=True)

	def __chosen_lines(self, ctx: TaskContext, reader: HostReader, account: Account) -> list[KeyLine]:
		"""The lines of the given `public_key` (matched by fingerprint), else the ones picked from the keys of the user listed by fingerprint."""
		if self.__key is not None:
			digest = reader.fingerprint_of(self.__key).digest
			matching = [line for line in self.__lines if line.fingerprint.digest == digest]
			if not matching:
				raise RefusedError(f"the given public key is not in {account.key_file}; leave `public_key` empty to pick from the keys of `{account.name}`")
			return matching
		options = [Choice(str(index), f"line {line.number}: {line.fingerprint.describe()}") for index, line in enumerate(self.__lines)]
		if len(options) == 1:
			picked: tuple[str, ...] = (ListPicker.one(ctx, "public_key", None, options, question=f"Remove the only key of {account.name}?", title=self.title),)
		else:
			picked = ListPicker.many(ctx, "public_key", (), options, question=f"Remove which keys of {account.name}?", title=self.title, minimum=1)
		return [self.__lines[int(index)] for index in picked]

	@staticmethod
	def __shown(command: Command, lines: dict[str, Fingerprint]) -> str:
		"""The command as text with every key line replaced by its fingerprint."""
		text = command.display()
		for line, fingerprint in lines.items():
			text = text.replace(line, f"<key {fingerprint.digest}>")
		return text

	def __require_reader(self) -> HostReader:
		if self.__reader is None:
			raise StepFailedError("the plan was built before the probe")
		return self.__reader


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(UserSshKeysTask()))


# endregion

if __name__ == "__main__":
	main()
