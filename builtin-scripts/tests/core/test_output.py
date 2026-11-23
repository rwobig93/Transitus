# region Imports

# Python native packages
import unittest

# Local packages
from transitus_sysadmin import Command, tail

# endregion


# region Classes


class TailTests(unittest.TestCase):
	def test_empty_or_blank_output_says_no_output(self) -> None:
		self.assertEqual(tail(""), "no output")
		self.assertEqual(tail("\n  \n"), "no output")

	def test_the_last_lines_are_joined(self) -> None:
		self.assertEqual(tail("a\nb\nc\nd\n", 3), "b | c | d")
		self.assertEqual(tail("a\nb\nc\nd\n", 2), "c | d")
		self.assertEqual(tail("a\n\nb\n", 3), "a | b")

	def test_a_line_is_kept_as_is_unless_strip_is_set(self) -> None:
		self.assertEqual(tail("  a  \nb", 2), "  a   | b")
		self.assertEqual(tail("  a  \nb", 2, strip=True), "a | b")

	def test_the_limit_counts_the_cleaned_text(self) -> None:
		self.assertEqual(tail("x" * 200, 1, 200), "x" * 200)
		self.assertEqual(tail("x" * 201, 1, 200), "x" * 197 + "...")

	def test_control_characters_become_spaces(self) -> None:
		self.assertEqual(tail("a\x1b[0mb", 1), "a [0mb")


class ToolProbeTests(unittest.TestCase):
	def test_the_probe_quotes_the_name_as_an_argument(self) -> None:
		command = Command.tool_probe("ufw; reboot")
		self.assertEqual(command.words[:4], ("sh", "-c", 'command -v "$1"', "transitus-sh"))
		self.assertEqual(command.words[4], "ufw; reboot")
		self.assertFalse(command.mutates)
		self.assertFalse(command.needs_root)

	def test_the_probe_can_run_as_root(self) -> None:
		self.assertTrue(Command.tool_probe("lvs", needs_root=True).needs_root)


# endregion
