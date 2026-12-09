"""Root on the host: already root, cached `sudo`, or `sudo` with a password the user types once into a Transitus dialog.
The password stays in Transitus; the helper only holds a `SecretRef` and Transitus types it at sudo's own prompt."""

# region Imports

# Python native packages
import time
from collections.abc import Callable
from typing import TYPE_CHECKING

# Local packages
from .command import Command, PrivilegeMode
from .errors import RefusedError, SysadminError, TimeLimitError
from .validators import TerminalText

if TYPE_CHECKING:
	from .facts import HostFacts
	from .protocols import Remote, SecretRef, Ui

# endregion

# region Globals

SUDO_PROMPT = "[transitus-sudo] password: "
# Anchored at both ends: the echo of the command line also holds the prompt text, and only sudo's own line may match.
SUDO_PROMPT_REGEX = r"^\[transitus-sudo\] password: $"
SUDO_TIMEOUT_S = 45
# sudo refreshes its timestamp whenever it runs a command, so the cache is checked again only before a root command that follows a gap
# this long since the last root command that worked (5 minutes is the shortest common `timestamp_timeout`).
REVALIDATE_AFTER_S = 300.0

# endregion

__all__ = ["REVALIDATE_AFTER_S", "SUDO_PROMPT", "SUDO_PROMPT_REGEX", "Privilege", "PrivilegeMode"]


# region Classes


class Privilege:
	"""Gets and keeps root for one run. `ensure` asks for the sudo password at most once per run; `release` drops sudo's
	cached credentials only when this run created them, and the runner calls it in `finally`."""

	def __init__(self, facts: "HostFacts", clock: Callable[[], float] = time.monotonic) -> None:
		self.__user = facts.user
		self.__uid = facts.uid
		self.__has_sudo = facts.has("sudo")
		self.__clock = clock
		self.__mode = PrivilegeMode.NONE
		self.__secret: SecretRef | None = None
		self.__created_cache = False
		self.__last_ok = 0.0
		self.__prompts = 0

	@property
	def mode(self) -> PrivilegeMode:
		return self.__mode

	@property
	def created_cache(self) -> bool:
		"""Whether this run typed the password, so sudo's cached credentials are this run's to drop."""
		return self.__created_cache

	@property
	def prompts(self) -> int:
		"""How often the user was asked for the password (0 or 1)."""
		return self.__prompts

	def ensure(self, remote: "Remote", ui: "Ui") -> PrivilegeMode:
		"""Root for the rest of the run: ROOT when uid is 0, SUDO_CACHED when `sudo -n true` works, else the password once."""
		if self.__mode is not PrivilegeMode.NONE:
			return self.__mode
		if self.__uid == 0:
			self.__mode = PrivilegeMode.ROOT
			return self.__mode
		if not self.__has_sudo:
			raise RefusedError(f"this task needs root, but {self.__shown_user} is not root and sudo is not installed")
		if self.__run(remote, Command.argv("sudo", "-n", "true", mutates=False, timeout_s=SUDO_TIMEOUT_S)):
			self.__mode = PrivilegeMode.SUDO_CACHED
			self.__last_ok = self.__clock()
			return self.__mode
		self.__authenticate(remote, ui)
		return self.__mode

	def before_root_command(self, remote: "Remote", ui: "Ui") -> None:
		"""Makes sure sudo still works before a root command. Only after a gap of `REVALIDATE_AFTER_S` is it checked again, with one
		`sudo -n true`; after a timestamp expiry the kept password is typed again, without asking the user a second time."""
		if self.__mode is PrivilegeMode.NONE:
			self.ensure(remote, ui)
			return
		if self.__mode is PrivilegeMode.ROOT or self.__clock() - self.__last_ok < REVALIDATE_AFTER_S:
			return
		# Not `sudo -n -v`: it wants a password unless every sudoers entry is NOPASSWD (verifypw=all), while `sudo -n true` also works on a
		# host with a NOPASSWD drop-in next to a password rule and refreshes the timestamp all the same.
		if self.__run(remote, Command.argv("sudo", "-n", "true", mutates=False, timeout_s=SUDO_TIMEOUT_S)):
			self.__last_ok = self.__clock()
			return
		self.__authenticate(remote, ui)

	def root_command_worked(self, started: float) -> None:
		"""Records a root command that succeeded: sudo refreshed its timestamp when the command `started` (a reading of the run's clock)."""
		if self.__mode is not PrivilegeMode.ROOT and started > self.__last_ok:
			self.__last_ok = started

	def release(self, remote: "Remote") -> bool:
		"""Runs `sudo -k` when this run created sudo's cached credentials; True when they were dropped."""
		if not self.__created_cache:
			return False
		try:
			dropped = self.__run(remote, Command.argv("sudo", "-k", mutates=False, timeout_s=SUDO_TIMEOUT_S))
		except SysadminError:
			return False
		if dropped:
			self.__created_cache = False
		return dropped

	@property
	def __shown_user(self) -> str:
		return TerminalText.preview(self.__user) if self.__user else "the login user"

	def __authenticate(self, remote: "Remote", ui: "Ui") -> None:
		if self.__secret is None:
			self.__prompts += 1
			secret = ui.secret(f"sudo password for {self.__shown_user}", title="sudo")
			if secret is None:
				raise RefusedError("no sudo password was given, so nothing that needs root was run")
			self.__secret = secret
		command = Command.argv("sudo", "-v", "-p", SUDO_PROMPT, mutates=False, timeout_s=SUDO_TIMEOUT_S)
		try:
			accepted = self.__run(remote, command, self.__secret)
		except TimeLimitError as error:
			raise RefusedError(f"sudo did not accept the password for {self.__shown_user} (it asked again or did not answer)") from error
		if not accepted:
			raise RefusedError(f"sudo did not accept the password for {self.__shown_user}, or {self.__shown_user} may not use sudo")
		self.__created_cache = True
		self.__mode = PrivilegeMode.SUDO_PASSWORD
		self.__last_ok = self.__clock()

	@staticmethod
	def __run(remote: "Remote", command: Command, secret: "SecretRef | None" = None) -> bool:
		if secret is None:
			result = remote.run(command)
		else:
			result = remote.run(command, secret=secret, secret_prompt=SUDO_PROMPT_REGEX)
		if result.timed_out:
			raise TimeLimitError(f"`{command.head}` did not finish within {command.timeout_s} s")
		return result.ok


# endregion
