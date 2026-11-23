# region Imports

# Python native packages
import unittest

# Local packages
from transitus_sysadmin import ValidationError
from transitus_sysadmin.accounts import FIRST_HUMAN_UID, NOBODY_UID, Account, Fingerprint, KeyFileSetting, PublicKeyLine

# endregion

# region Globals

ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL8ECyXGXZ3IhenJX/vD6a8kbgI15Mw18opfmeQTDMDP alice@laptop"

# endregion


# region Classes


class PublicKeyLineTests(unittest.TestCase):
	def test_a_well_formed_line_keeps_its_text_and_type(self) -> None:
		key = PublicKeyLine.parse(ED25519)
		self.assertEqual(key.text, ED25519)
		self.assertEqual(key.key_type, "ssh-ed25519")

	def test_a_private_key_is_refused_without_echoing_it(self) -> None:
		with self.assertRaises(ValidationError) as caught:
			PublicKeyLine.parse("-----BEGIN OPENSSH PRIVATE KEY-----")
		self.assertIn("private key", str(caught.exception))
		self.assertNotIn("OPENSSH", str(caught.exception))

	def test_options_a_line_break_and_a_type_that_differs_from_the_blob_are_refused(self) -> None:
		for text in (f'command="id" {ED25519}', ED25519 + "\nssh-rsa AAAA", ED25519.replace("ssh-ed25519 ", "ssh-rsa ", 1)):
			with self.subTest(text=text), self.assertRaises(ValidationError):
				PublicKeyLine.parse(text)


class FingerprintTests(unittest.TestCase):
	def test_ssh_keygen_lines_are_parsed_and_other_lines_are_dropped(self) -> None:
		found = Fingerprint.parse_all("256 SHA256:abc/DEF+123= alice@laptop (ED25519)\nnot a fingerprint\n3072 SHA256:xyz bob@host (RSA)\n")
		self.assertEqual([fingerprint.kind for fingerprint in found], ["ED25519", "RSA"])
		self.assertEqual(found[0].describe(), "SHA256:abc/DEF+123= ED25519 256 bits alice@laptop")


class AccountTests(unittest.TestCase):
	def account(self, uid: int, home: str = "/home/u", shell: str = "/bin/bash") -> Account:
		parsed = Account.parse(f"u:x:{uid}:{uid}::{home}:{shell}")
		assert parsed is not None
		return parsed

	def test_root_and_the_uid_range_from_the_floor_up_to_nobody_are_human(self) -> None:
		self.assertTrue(self.account(0).human)
		self.assertTrue(self.account(FIRST_HUMAN_UID).human)
		self.assertTrue(self.account(NOBODY_UID - 1).human)
		self.assertFalse(self.account(FIRST_HUMAN_UID - 1).human)
		self.assertFalse(self.account(NOBODY_UID).human)

	def test_a_login_shell_makes_an_account_interactive(self) -> None:
		self.assertTrue(self.account(1000).interactive)
		self.assertFalse(self.account(1000, shell="/usr/sbin/nologin").interactive)
		self.assertFalse(self.account(1000, shell="/bin/false").interactive)

	def test_only_homes_under_home_or_at_root_hold_managed_files(self) -> None:
		self.assertIsNone(self.account(1000, "/home/alice").home_problem)
		self.assertIsNone(self.account(0, "/root").home_problem)
		self.assertIn("not under /home or /root", self.account(1000, "/var/backups").home_problem or "")
		self.assertIn("not a plain absolute path", self.account(1000, "/home/../etc").home_problem or "")

	def test_a_malformed_line_or_user_name_is_not_an_account(self) -> None:
		self.assertIsNone(Account.parse("alice:x:1000"))
		self.assertIsNone(Account.parse("bad name:x:1000:1000::/home/x:/bin/sh"))


class KeyFileSettingTests(unittest.TestCase):
	def test_the_two_default_file_sets_are_recognised(self) -> None:
		for line in ("authorizedkeysfile .ssh/authorized_keys", "authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2"):
			setting = KeyFileSetting.parse(line)
			assert setting is not None
			self.assertTrue(setting.uses_default_files)

	def test_another_file_is_not_the_default(self) -> None:
		setting = KeyFileSetting.parse("port 22\nauthorizedkeysfile /etc/ssh/keys/%u")
		assert setting is not None
		self.assertFalse(setting.uses_default_files)


# endregion
