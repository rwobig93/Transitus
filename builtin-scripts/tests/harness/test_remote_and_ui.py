# region Imports

# Python native packages
import dataclasses
import unittest

# Local packages
from transitus_sysadmin import Choice, Command, CommandResult, ExitCode, RefusedError, ResultStatus, SecretRef
from transitus_sysadmin.privilege import SUDO_PROMPT_REGEX
from transitus_sysadmin.testing import (
	SENTINEL,
	SSH_TAB,
	SUDO_PROMPT_TEXT,
	CommandTable,
	DialogLimitError,
	FakeRemote,
	FakeUi,
	Harness,
	InvalidAnswer,
	SecretLeak,
	UnscriptedPrompt,
)

from ._samples import WriteFileTask

# endregion

# region Globals

SUDO_V = Command.argv("sudo", "-v", "-p", SUDO_PROMPT_TEXT, mutates=False)

# endregion


# region Classes


class FakeRemoteTests(unittest.TestCase):
	def test_only_the_bound_tab_is_in_scope(self) -> None:
		remote = FakeRemote(CommandTable().add("^uptime", CommandResult(0, "up")))
		command = Command.argv("uptime", mutates=False)
		self.assertTrue(remote.run_on(SSH_TAB.tab, command).ok)
		with self.assertRaises(RefusedError) as caught:
			remote.run_on(SSH_TAB.tab + 1, command)
		self.assertIn("tab_out_of_scope", str(caught.exception))
		self.assertEqual(remote.refused, ["uptime"])
		self.assertEqual(len(remote.calls), 1)

	def test_the_tab_facts_are_fixed_and_can_be_swapped(self) -> None:
		remote = FakeRemote()
		self.assertEqual(remote.tab_facts(), SSH_TAB)
		remote.tab = dataclasses.replace(SSH_TAB, protocol="Telnet")
		self.assertEqual(remote.tab_facts().protocol, "Telnet")

	def test_an_interrupt_is_recorded_in_the_log(self) -> None:
		remote = FakeRemote()
		self.assertTrue(remote.interrupt())
		self.assertEqual((remote.interrupts, [event.kind for event in remote.log.events]), (1, ["interrupt"]))


class SecretTests(unittest.TestCase):
	def setUp(self) -> None:
		self.ui = FakeUi()
		self.table = CommandTable().with_sudo_password().add("^echo", CommandResult(0, ""))
		self.remote = FakeRemote(self.table, vault=self.ui.vault)

	def secret(self) -> SecretRef:
		self.ui.answer("secret", True)
		reference = self.ui.secret("sudo password")
		assert reference is not None
		return reference

	def test_a_secret_is_fed_once_to_the_prompt_it_answers(self) -> None:
		result = self.remote.run(SUDO_V, secret=self.secret(), secret_prompt=SUDO_PROMPT_REGEX)
		self.assertTrue(result.ok)
		self.assertEqual(self.remote.secret_feeds, 1)
		self.assertNotIn(SENTINEL, self.remote.calls[0].line)

	def test_a_prompt_the_pattern_does_not_match_is_never_answered(self) -> None:
		result = self.remote.run(SUDO_V, secret=self.secret(), secret_prompt=r"^Password: $")
		self.assertTrue(result.timed_out)
		self.assertEqual(self.remote.secret_feeds, 0)

	def test_a_command_that_asks_without_a_secret_waits_forever(self) -> None:
		self.assertTrue(self.remote.run(SUDO_V).timed_out)

	def test_a_secret_nobody_typed_is_refused(self) -> None:
		with self.assertRaises(RefusedError):
			self.remote.run(SUDO_V, secret=SecretRef(), secret_prompt=SUDO_PROMPT_REGEX)

	def test_the_sentinel_in_a_command_line_fails_the_test(self) -> None:
		self.secret()
		with self.assertRaises(SecretLeak):
			self.remote.run(Command.argv("echo", SENTINEL, mutates=False))
		self.assertEqual(self.remote.calls, [])

	def test_the_sentinel_in_a_dialog_text_or_the_run_log_fails_the_test(self) -> None:
		self.secret()
		self.ui.answer("confirm", True)
		with self.assertRaises(SecretLeak):
			self.ui.confirm(f"the password is {SENTINEL}")
		with self.assertRaises(SecretLeak):
			self.ui.vault.assert_absent(f"line {SENTINEL}", "the run log")

	def test_a_wrong_sudo_password_ends_the_run_refused_after_one_typing(self) -> None:
		harness = Harness()
		harness.table.add_exact("sudo -n true", CommandResult(1, "a password is required"), mutates=False)
		harness.table.add_exact(f"sudo -v -p '{SUDO_PROMPT_TEXT}'", CommandResult(None, "", timed_out=True), mutates=False, prompt=SUDO_PROMPT_TEXT)
		harness.table.add("^cat /etc/", CommandResult(0, ""), mutates=False)
		harness.ui.answer("confirm", True).answer("secret", True)
		self.assertEqual(harness.run(WriteFileTask("a")), ExitCode.REFUSED)
		self.assertEqual(harness.remote.secret_feeds, 1)
		self.assertEqual(harness.remote.interrupts, 1)
		self.assertEqual([prompt.dialog for prompt in harness.ui.prompts], ["confirm", "secret"])
		self.assertEqual([event.text for event in harness.log.runs() if event.mutates], [])
		harness.assert_no_secret_leaks()

	def test_the_harness_records_progress_and_the_result_and_scans_them_for_secrets(self) -> None:
		harness = Harness()
		harness.table.add("^cat /etc/", CommandResult(0, ""), mutates=False).add("^sh -c 'umask", CommandResult(0, ""), mutates=True).with_sudo_cached()
		harness.ui.answer("confirm", True)
		self.assertEqual(harness.run(WriteFileTask("a")), ExitCode.OK)
		self.assertEqual(harness.progress[0], (None, "Checking the tab"))
		self.assertEqual(harness.progress[-1], (None, "Checking the result"))
		self.assertIn((1.0, "Step 1 of 1: write a"), harness.progress)
		assert harness.result is not None
		self.assertEqual((harness.result.status, harness.result.summary), (ResultStatus.SUCCESS, "Write files: applied"))
		harness.assert_no_secret_leaks()
		harness.vault.issue()
		harness.reporter.progress(None, f"password {SENTINEL}")
		with self.assertRaises(SecretLeak):
			harness.assert_no_secret_leaks()


class FakeUiTests(unittest.TestCase):
	def test_answers_come_first_in_first_out_per_kind(self) -> None:
		ui = FakeUi().answer("confirm", True, False).answer("select", "b")
		self.assertEqual([ui.confirm("one"), ui.select("pick", [Choice("a"), Choice("b")]), ui.confirm("two")], [True, "b", False])
		ui.assert_all_used()
		self.assertEqual(ui.texts("confirm"), ["one", "two"])

	def test_an_answer_with_matching_only_serves_a_prompt_it_matches(self) -> None:
		ui = FakeUi().answer("confirm", False, matching="dangerous").answer("confirm", True)
		self.assertTrue(ui.confirm("a safe change"))
		self.assertFalse(ui.confirm("a dangerous change"))

	def test_an_unscripted_dialog_raises_and_names_the_text(self) -> None:
		ui = FakeUi().answer("confirm", True)
		with self.assertRaises(UnscriptedPrompt) as caught:
			ui.select("which disk?", [Choice("sda")])
		self.assertIn("which disk?", str(caught.exception))
		self.assertEqual(ui.unused, [("confirm", True)])

	def test_every_prompt_is_recorded_with_its_details(self) -> None:
		ui = FakeUi().answer("confirm", True).answer("text", "sda")
		ui.confirm("wipe?", title="T", danger=True)
		ui.text("type sda", pattern="^sda$", default="x")
		self.assertEqual([(prompt.dialog, prompt.title, prompt.danger, prompt.pattern) for prompt in ui.prompts], [("confirm", "T", True, None), ("text", None, False, "^sda$")])

	def test_a_typed_confirmation_is_checked_against_its_pattern(self) -> None:
		ui = FakeUi().answer("text", "sdb", "sda")
		with self.assertRaises(InvalidAnswer):
			ui.text("type sda", pattern="^sda$")
		self.assertEqual(ui.text("type sda", pattern="^sda$"), "sda")

	def test_a_select_answer_must_be_an_option_and_none_is_a_dismissal(self) -> None:
		ui = FakeUi().answer("select", "zzz", None).answer("checklist", ["a", "q"])
		with self.assertRaises(InvalidAnswer):
			ui.select("pick", [Choice("a")])
		self.assertIsNone(ui.select("pick", [Choice("a")]))
		with self.assertRaises(InvalidAnswer):
			ui.checklist("pick", [Choice("a")])

	def test_a_disabled_option_cannot_be_the_answer(self) -> None:
		options = [Choice("a"), Choice("b", description="not here", disabled=True)]
		ui = FakeUi().answer("select", "b", "a").answer("checklist", ["a", "b"], ["a"])
		with self.assertRaises(InvalidAnswer):
			ui.select("pick", options)
		self.assertEqual(ui.select("pick", options), "a")
		with self.assertRaises(InvalidAnswer):
			ui.checklist("pick", options)
		self.assertEqual(ui.checklist("pick", options), ["a"])
		self.assertEqual([option.disabled for option in ui.prompts[0].options], [False, True])

	def test_a_confirm_answer_must_be_a_bool(self) -> None:
		with self.assertRaises(InvalidAnswer):
			FakeUi().answer("confirm", "yes").confirm("go?")

	def test_a_secret_is_an_opaque_reference_to_the_sentinel_in_the_vault(self) -> None:
		ui = FakeUi().answer("secret", True, None)
		reference = ui.secret("password")
		assert reference is not None
		self.assertEqual((repr(reference), str(reference)), ("<secret>", "<secret>"))
		self.assertTrue(ui.vault.knows(reference))
		self.assertEqual(ui.vault.sentinels, frozenset({SENTINEL}))
		self.assertIsNone(ui.secret("again"))

	def test_text_over_a_host_limit_is_refused(self) -> None:
		ui = FakeUi().answer("confirm", True).answer("select", "a")
		self.assertTrue(ui.confirm("m" * 4000, title="t" * 120))
		with self.assertRaises(DialogLimitError):
			ui.confirm("m" * 4001)
		with self.assertRaises(DialogLimitError):
			ui.confirm("go?", title="t" * 121)
		self.assertEqual(ui.select("pick", [Choice("a", "l" * 200, "d" * 200)]), "a")
		for choice in (Choice("v" * 201), Choice("a", "l" * 201), Choice("a", description="d" * 201)):
			with self.assertRaises(DialogLimitError):
				ui.select("pick", [choice])
			with self.assertRaises(DialogLimitError):
				ui.checklist("pick", [choice])

	def test_the_number_of_options_must_be_1_to_200(self) -> None:
		ui = FakeUi().answer("select", "o0").answer("checklist", [])
		with self.assertRaises(DialogLimitError):
			ui.select("pick", [])
		with self.assertRaises(DialogLimitError):
			ui.checklist("pick", [Choice(f"o{number}") for number in range(201)])
		self.assertEqual(ui.select("pick", [Choice(f"o{number}") for number in range(200)]), "o0")


# endregion
