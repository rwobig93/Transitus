# region Imports

# Python native packages
import unittest

# Local packages
from transitus_sysadmin import CommandResult, StepFailedError
from transitus_sysadmin.active_directory import (
	ABSENT,
	AUTHSELECT_RECORD,
	DROP_IN,
	MANAGED_HEADER,
	REALM_PASSWORD_PROMPT_REGEX,
	SUDOERS,
	AuthselectState,
	ManagedFiles,
	RealmList,
)

# endregion


# region Classes


class ManagedFilesTests(unittest.TestCase):
	def test_the_text_a_joined_host_carries_is_pinned(self) -> None:
		self.assertEqual(MANAGED_HEADER, "# managed by transitus")
		self.assertEqual(DROP_IN, "/etc/sssd/conf.d/50-transitus.conf")
		self.assertEqual(SUDOERS, "/etc/sudoers.d/transitus-ad")
		self.assertEqual(AUTHSELECT_RECORD, "authselect-before-join.txt")
		self.assertEqual(ABSENT, "@@absent")
		self.assertEqual(REALM_PASSWORD_PROMPT_REGEX, r"^Password for [^\s:]+: ?$")

	def test_the_read_command_is_pinned(self) -> None:
		command = ManagedFiles.read_command("/etc/x")
		self.assertEqual(command.words, ("sh", "-c", 'if [ -e "$1" ]; then cat "$1"; else echo @@absent; fi', "transitus-sh", "/etc/x"))
		self.assertTrue(command.needs_root)
		self.assertFalse(command.mutates)

	def test_text_is_none_for_an_absent_file_and_trims_the_final_newline(self) -> None:
		self.assertIsNone(ManagedFiles.text(CommandResult(0, "@@absent\n")))
		self.assertEqual(ManagedFiles.text(CommandResult(0, "a\nb\n")), "a\nb")
		self.assertEqual(ManagedFiles.text(CommandResult(0, "")), "")

	def test_a_failed_read_names_the_path_when_given(self) -> None:
		with self.assertRaisesRegex(StepFailedError, r"^reading a file as root failed \(exit 1\): denied$"):
			ManagedFiles.text(CommandResult(1, "denied"))
		with self.assertRaisesRegex(StepFailedError, r"^reading /etc/x as root failed \(exit 1\): denied$"):
			ManagedFiles.text(CommandResult(1, "denied"), "/etc/x")

	def test_a_file_is_managed_only_with_the_header_on_its_first_line(self) -> None:
		self.assertTrue(ManagedFiles.is_managed(f"{MANAGED_HEADER}\n[domain/x]"))
		self.assertTrue(ManagedFiles.is_managed(MANAGED_HEADER))
		self.assertFalse(ManagedFiles.is_managed("[domain/x]\n# managed by transitus"))
		self.assertFalse(ManagedFiles.is_managed(f" {MANAGED_HEADER}"))
		self.assertFalse(ManagedFiles.is_managed(""))

	def test_an_absent_file_is_not_managed_but_may_be_written(self) -> None:
		self.assertFalse(ManagedFiles.is_managed(None))
		self.assertTrue(ManagedFiles.may_write(None))
		self.assertTrue(ManagedFiles.may_write(f"{MANAGED_HEADER}\nx"))
		self.assertFalse(ManagedFiles.may_write("[domain/x]"))
		self.assertFalse(ManagedFiles.may_write(""))


class RealmListTests(unittest.TestCase):
	LISTING = "corp.example.com\n  type: kerberos\n  realm-name: CORP.EXAMPLE.COM\n  domain-name: corp.example.com\n  configured: kerberos-member\n  permitted-logins: alice\n  permitted-logins: bob\n"

	def test_a_repeated_key_is_merged(self) -> None:
		entry = RealmList.parse(self.LISTING).entries[0]
		self.assertEqual(entry.fields["permitted-logins"], "alice, bob")
		self.assertEqual(entry.names("permitted-logins"), frozenset({"alice", "bob"}))

	def test_membership_questions(self) -> None:
		realms = RealmList.parse(self.LISTING)
		self.assertTrue(realms.joined_to("CORP.example.com"))
		self.assertFalse(realms.joined_to("other.example.org"))
		self.assertEqual(realms.joined_domains(), ["corp.example.com"])
		self.assertEqual(realms.other_joined("other.example.org"), "corp.example.com")
		self.assertIsNone(realms.other_joined("corp.example.com"))

	def test_an_empty_listing_has_no_realms(self) -> None:
		self.assertEqual(RealmList.parse("").entries, [])


class AuthselectStateTests(unittest.TestCase):
	def test_parse_reads_the_profile_and_features(self) -> None:
		state = AuthselectState.parse("Profile ID: sssd\nEnabled features:\n- with-mkhomedir\n- with-sudo\n")
		self.assertEqual(state, AuthselectState("sssd", ("with-mkhomedir", "with-sudo")))
		self.assertTrue(state.managed)
		self.assertTrue(state.mkhomedir)
		self.assertTrue(state.restorable)
		self.assertEqual(state.describe(), "sssd with-mkhomedir with-sudo")

	def test_no_profile_is_unmanaged_and_not_restorable(self) -> None:
		state = AuthselectState.parse("No existing configuration detected.")
		self.assertFalse(state.managed)
		self.assertFalse(state.restorable)
		self.assertEqual(state.describe(), "none")

	def test_same_as_ignores_the_feature_order(self) -> None:
		self.assertTrue(AuthselectState("sssd", ("a", "b")).same_as(AuthselectState("sssd", ("b", "a"))))
		self.assertFalse(AuthselectState("sssd", ("a",)).same_as(AuthselectState("minimal", ("a",))))


# endregion
