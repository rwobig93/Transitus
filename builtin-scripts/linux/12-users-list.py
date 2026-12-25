# Lists the human accounts of the host with their lock state, groups and SSH key fingerprints.
# Read-only: nothing is changed, key bodies are never printed and passwords are never read.
# transitus:capabilities
# api = ["sessions:read", "tabs:read", "tabs:exec", "ui:prompt"]
# transitus:parameters
# description = "Read-only list of the human accounts with lock state, groups and key fingerprints"
# ask = "missing"
# result_window = "auto"
# [[parameter]]
# name = "user"
# type = "string"
# label = "User"
# description = "An existing local login name; leave it empty to list all human accounts"
# pattern = "^[A-Za-z_][A-Za-z0-9_.-]{0,31}$"

"""Users list (12-users-list). Built on `transitus_sysadmin`: root and every account with uid 1000 or more and a login shell, with the lock state of
the password, the groups, the number of keys in `authorized_keys` and their fingerprints. Only fingerprints are printed, never a key body, and the
files under a home directory are read as its user."""

# region Imports

# Python native packages
import sys

# Local packages
from transitus_sysadmin import ParamSpec, Plan, SysadminRunner, SysadminTask, Table, TaskContext, ValidatorKind, require_api
from transitus_sysadmin.accounts import KEY_FILE, SSH_DIR, UNREADABLE_NOTE, AccountState, Fingerprint, HostReader, KeyFileSetting

# endregion

# region Globals

SLUG = "users-list"

# endregion


# region Classes


class UsersListTask(SysadminTask):
	"""List the human accounts, or one of them."""

	slug = SLUG
	title = "Users: list accounts and SSH keys"
	probe_needs_root = True

	def __init__(self) -> None:
		self.__states: list[AccountState] = []
		self.__listed_settings: dict[str, KeyFileSetting] = {}

	def parameter_spec(self) -> list[ParamSpec]:
		return [ParamSpec("user", kind=ValidatorKind.USERNAME)]

	def probe(self, ctx: TaskContext) -> None:
		user = ctx.params.text("user")
		reader = HostReader(ctx)
		accounts = [reader.target(user)] if user is not None else reader.accounts()
		self.__states = reader.states(accounts, files=True, sshd=True)
		self.__listed_settings = {state.account.name: state.key_setting for state in self.__states if state.key_setting is not None and not state.key_setting.uses_default_files}

	def build_plan(self, ctx: TaskContext) -> Plan:
		table = Table(["User", "UID", "Home", "Shell", "Password", "Groups", "Keys"])
		for state in self.__states:
			account = state.account
			if not state.readable:
				keys = UNREADABLE_NOTE
			else:
				keys = str(len(state.fingerprints)) if state.key_file else ("no file" if account.home_problem is None else "n/a")
			table.add(account.name, account.uid, account.home, account.shell, state.lock_text, " ".join(state.groups), keys)
		ctx.out(f"Human accounts ({len(self.__states)}):\n{table.render()}")
		for state in self.__states:
			if state.fingerprints:
				ctx.out(Fingerprint.list_text(f"Keys of {state.account.name}", state.fingerprints))
			if state.key_note:
				ctx.out(f"Note: {state.account.name}: {state.key_note}")
			setting = self.__listed_settings.get(state.account.name)
			if setting is not None:
				ctx.out(f"Note: {state.account.name}: sshd reads {setting.shown()}, not ~/{SSH_DIR}/{KEY_FILE}; the keys above are in the standard file")
		ctx.out("Nothing was changed: key bodies are never printed, only fingerprints")
		return Plan([])


# endregion


# region Functions


def main() -> None:
	require_api(1)
	sys.exit(SysadminRunner().run(UsersListTask()))


# endregion

if __name__ == "__main__":
	main()
