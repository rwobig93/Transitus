# region Imports

# Python native packages
import copy
import json
import pickle
import unittest

# Local packages
from transitus_sysadmin import CommandResult, HostFacts, Privilege, PrivilegeMode, RefusedError, SecretRef
from transitus_sysadmin.privilege import REVALIDATE_AFTER_S, SUDO_PROMPT_REGEX

from ._stubs import SENTINEL, Call, StubRemote, StubUi, probe_output

# endregion

# region Globals

OK = CommandResult(0, "")
DENIED = CommandResult(1, "sudo: a password is required")

# endregion


# region Classes


class Clock:
	def __init__(self) -> None:
		self.now = 1000.0

	def __call__(self) -> float:
		return self.now


class PrivilegeTests(unittest.TestCase):
	def facts(self, *, uid: int = 1000, sudo: bool = True) -> HostFacts:
		return HostFacts.parse(probe_output(uid=uid, tools=("sudo",) if sudo else ()))

	def assert_no_sentinel(self, *texts: str) -> None:
		for text in texts:
			self.assertNotIn(SENTINEL, text)

	def test_root_never_runs_sudo_or_prompts(self) -> None:
		remote, ui = StubRemote(), StubUi()
		privilege = Privilege(self.facts(uid=0))
		self.assertIs(privilege.ensure(remote, ui), PrivilegeMode.ROOT)
		privilege.before_root_command(remote, ui)
		self.assertEqual(remote.calls, [])
		self.assertEqual(ui.prompts, [])
		self.assertFalse(privilege.release(remote))

	def test_cached_sudo_never_prompts_and_is_not_dropped(self) -> None:
		remote, ui = StubRemote([(r"^sudo -n true$", OK)]), StubUi()
		privilege = Privilege(self.facts())
		self.assertIs(privilege.ensure(remote, ui), PrivilegeMode.SUDO_CACHED)
		self.assertEqual(ui.prompts, [])
		self.assertFalse(privilege.release(remote))
		self.assertEqual([call.command.display() for call in remote.calls], ["sudo -n true"])

	def test_password_is_asked_once_and_typed_only_at_sudos_prompt(self) -> None:
		clock = Clock()
		remote = StubRemote([(r"^sudo -n true$", DENIED), (r"^sudo -v -p", OK), (r"^sudo -k$", OK)])
		ui = StubUi(secrets=[True])
		privilege = Privilege(self.facts(), clock)
		self.assertIs(privilege.ensure(remote, ui), PrivilegeMode.SUDO_PASSWORD)
		self.assertIs(privilege.ensure(remote, ui), PrivilegeMode.SUDO_PASSWORD)
		clock.now += REVALIDATE_AFTER_S + 1
		privilege.before_root_command(remote, ui)
		self.assertEqual(privilege.prompts, 1)
		self.assertEqual([kind for kind, _, _ in ui.prompts], ["secret"])
		self.assertIn("alice", ui.prompts[0][1])
		typed = [call for call in remote.calls if call.secret is not None]
		self.assertEqual(len(typed), 2)
		for call in typed:
			self.assertEqual(call.prompt, SUDO_PROMPT_REGEX)
			self.assertEqual(call.command.display(), "sudo -v -p '[transitus-sudo] password: '")
			self.assertEqual(ui.vault.get(call.secret) if call.secret else None, SENTINEL)
		self.assertTrue(privilege.release(remote))
		self.assertEqual(remote.calls[-1].command.display(), "sudo -k")
		self.assert_no_sentinel(*remote.lines(), *(repr(call) for call in remote.calls), *(text for _, text, _ in ui.prompts))

	def test_a_recent_check_is_not_repeated(self) -> None:
		clock = Clock()
		remote = StubRemote([(r"^sudo -n true$", OK)])
		privilege = Privilege(self.facts(), clock)
		privilege.ensure(remote, StubUi())
		privilege.before_root_command(remote, StubUi())
		self.assertEqual(len(remote.calls), 1)
		clock.now += REVALIDATE_AFTER_S + 1
		privilege.before_root_command(remote, StubUi())
		self.assertEqual([call.command.display() for call in remote.calls], ["sudo -n true", "sudo -n true"])

	def test_the_gap_counts_from_the_last_root_command_that_worked(self) -> None:
		clock = Clock()
		remote = StubRemote([(r"^sudo -n true$", OK)])
		privilege = Privilege(self.facts(), clock)
		self.assertGreaterEqual(REVALIDATE_AFTER_S, 300)
		privilege.ensure(remote, StubUi())
		for _ in range(5):
			clock.now += REVALIDATE_AFTER_S - 10
			privilege.before_root_command(remote, StubUi())
			privilege.root_command_worked(clock.now)
		self.assertEqual(len(remote.calls), 1, "sudo refreshes its timestamp with every root command, so no check is due")
		clock.now += REVALIDATE_AFTER_S
		privilege.before_root_command(remote, StubUi())
		self.assertEqual(len(remote.calls), 2)
		privilege.root_command_worked(clock.now - REVALIDATE_AFTER_S)
		clock.now += 1
		privilege.before_root_command(remote, StubUi())
		self.assertEqual(len(remote.calls), 2, "an older start never moves the last check back")

	def test_an_expired_cache_asks_once_and_is_then_this_runs_to_drop(self) -> None:
		clock = Clock()
		answers = iter([OK, DENIED])
		remote = StubRemote([(r"^sudo -n true$", lambda call: next(answers)), (r"^sudo -v -p", OK), (r"^sudo -k$", OK)])
		ui = StubUi(secrets=[True])
		privilege = Privilege(self.facts(), clock)
		privilege.ensure(remote, ui)
		clock.now += REVALIDATE_AFTER_S + 1
		privilege.before_root_command(remote, ui)
		self.assertIs(privilege.mode, PrivilegeMode.SUDO_PASSWORD)
		self.assertTrue(privilege.created_cache)
		self.assertEqual(privilege.prompts, 1)

	def test_a_host_that_denies_sudo_v_but_allows_nopasswd_is_never_asked(self) -> None:
		clock = Clock()
		remote = StubRemote([(r"^sudo -n true$", OK), (r"^sudo -n -v$", DENIED)])
		ui = StubUi()
		privilege = Privilege(self.facts(), clock)
		privilege.ensure(remote, ui)
		clock.now += REVALIDATE_AFTER_S + 1
		privilege.before_root_command(remote, ui)
		self.assertIs(privilege.mode, PrivilegeMode.SUDO_CACHED)
		self.assertEqual(ui.prompts, [])
		self.assertEqual([call.command.display() for call in remote.calls], ["sudo -n true", "sudo -n true"])
		clock.now += 1
		privilege.before_root_command(remote, ui)
		self.assertEqual(len(remote.calls), 2)

	def test_root_never_tracks_a_gap(self) -> None:
		clock = Clock()
		remote = StubRemote()
		privilege = Privilege(self.facts(uid=0), clock)
		privilege.ensure(remote, StubUi())
		privilege.root_command_worked(clock.now)
		clock.now += REVALIDATE_AFTER_S * 10
		privilege.before_root_command(remote, StubUi())
		self.assertEqual(remote.calls, [])

	def test_declined_password_is_refused(self) -> None:
		remote = StubRemote([(r"^sudo -n true$", DENIED)])
		with self.assertRaises(RefusedError):
			Privilege(self.facts()).ensure(remote, StubUi(secrets=[False]))
		self.assertEqual(len(remote.calls), 1)

	def test_a_wrong_password_is_refused_without_a_second_prompt(self) -> None:
		remote = StubRemote([(r"^sudo -n true$", DENIED), (r"^sudo -v -p", CommandResult(1, "Sorry, try again."))])
		ui = StubUi(secrets=[True])
		privilege = Privilege(self.facts())
		with self.assertRaises(RefusedError) as caught:
			privilege.ensure(remote, ui)
		self.assertFalse(privilege.created_cache)
		self.assert_no_sentinel(str(caught.exception), repr(caught.exception))

	def test_a_password_question_that_never_ends_is_refused(self) -> None:
		remote = StubRemote([(r"^sudo -n true$", DENIED), (r"^sudo -v -p", CommandResult(None, "", timed_out=True))])
		with self.assertRaises(RefusedError):
			Privilege(self.facts()).ensure(remote, StubUi(secrets=[True]))

	def test_no_sudo_is_refused(self) -> None:
		with self.assertRaises(RefusedError):
			Privilege(self.facts(sudo=False)).ensure(StubRemote(), StubUi())

	def test_release_failure_is_reported_not_raised(self) -> None:
		def broken(call: Call) -> CommandResult:
			raise RefusedError("tab gone")

		remote = StubRemote([(r"^sudo -n true$", DENIED), (r"^sudo -v -p", OK), (r"^sudo -k$", broken)])
		privilege = Privilege(self.facts())
		privilege.ensure(remote, StubUi(secrets=[True]))
		self.assertFalse(privilege.release(remote))
		self.assertTrue(privilege.created_cache)


class SecretRefTests(unittest.TestCase):
	def test_a_secret_reference_reveals_nothing(self) -> None:
		ref = SecretRef()
		self.assertEqual(repr(ref), "<secret>")
		self.assertEqual(str(ref), "<secret>")
		self.assertEqual(f"{ref}|{ref!r}|{ref:>10}", "<secret>|<secret>|  <secret>")
		self.assertFalse(hasattr(ref, "__dict__"))
		self.assertFalse([name for name in dir(ref) if not name.startswith("__")])
		with self.assertRaises(TypeError):
			pickle.dumps(ref)
		with self.assertRaises(TypeError):
			json.dumps({"secret": ref})
		self.assertIs(copy.deepcopy(ref), ref)
		self.assertIs(copy.copy(ref), ref)


# endregion
