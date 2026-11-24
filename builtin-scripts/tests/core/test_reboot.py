# region Imports

# Python native packages
import unittest

# Local packages
from transitus_sysadmin import CommandResult, ExitCode, Plan, SysadminRunner, SysadminTask, TaskContext
from transitus_sysadmin.reboot import ZYPPER_REBOOT_NEEDED, RebootCheck, RebootProbe, RebootState

from ._stubs import ROCKY_9, StubBinding, StubRemote, StubUi, probe_output

# endregion

# region Globals

DEBIAN_12 = 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian'
SLES_15 = 'NAME="SLES"\nVERSION_ID="15.6"\nPRETTY_NAME="SUSE Linux Enterprise Server 15 SP6"\nID="sles"\nID_LIKE="suse"'
ARCH = 'NAME="Arch Linux"\nID=arch'
REQUIRED = "Reboot is required to fully utilize these updates.\nMore information: https://access.redhat.com/solutions/27943\n"

# endregion


# region Classes


class ProbingTask(SysadminTask):
	"""Runs the reboot check as the login user or as root and keeps the answer."""

	slug = "rebooting"
	title = "Rebooting"

	def __init__(self, *, as_root: bool) -> None:
		self.__as_root = as_root
		self.check: RebootCheck | None = None

	def probe(self, ctx: TaskContext) -> None:
		self.check = RebootProbe(ctx, as_root=self.__as_root).check()

	def build_plan(self, ctx: TaskContext) -> Plan:
		return Plan([])


class RebootProbeTests(unittest.TestCase):
	def check(
		self, os_release: str, rules: list[tuple[str, CommandResult]], *, tools: tuple[str, ...] = ("sudo",), as_root: bool = False, uid: int = 1000
	) -> tuple[RebootCheck, list[str]]:
		task = ProbingTask(as_root=as_root)
		remote = StubRemote([*rules, (r"^sudo -n true$", CommandResult(0, ""))], probe=probe_output(os_release, uid=uid, tools=tools))
		self.assertEqual(SysadminRunner(StubBinding(remote, StubUi()), argv=[], out=lambda line: None).run(task), ExitCode.OK)
		assert task.check is not None
		return task.check, [call.command.display() for call in remote.calls if "@@os-release" not in call.command.display()]

	def test_dnf4_exit_one_requires_a_reboot_and_zero_does_not(self) -> None:
		required, shown = self.check(ROCKY_9, [(r"^needs-restarting -r$", CommandResult(1, REQUIRED))], tools=("dnf",))
		self.assertEqual(
			required, RebootCheck(RebootState.REQUIRED, "Reboot is required to fully utilize these updates. | More information: https://access.redhat.com/solutions/27943")
		)
		self.assertEqual(shown, ["needs-restarting -r"])
		clean, _ = self.check(ROCKY_9, [(r"^needs-restarting -r$", CommandResult(0, "No core libraries\n"))], tools=("dnf",))
		self.assertEqual(clean, RebootCheck(RebootState.NOT_NEEDED))

	def test_dnf5_asks_the_dnf_subcommand(self) -> None:
		_, shown = self.check(ROCKY_9, [(r"^dnf needs-restarting -r$", CommandResult(0, ""))], tools=("dnf5", "dnf"))
		self.assertEqual(shown, ["dnf needs-restarting -r"])

	def test_a_missing_needs_restarting_and_an_odd_exit_are_unknown(self) -> None:
		missing, _ = self.check(ROCKY_9, [(r"^needs-restarting -r$", CommandResult(127, "not found"))], tools=("dnf",))
		self.assertEqual(missing.state, RebootState.UNKNOWN)
		self.assertIn("needs-restarting is not installed", missing.detail)
		odd, _ = self.check(ROCKY_9, [(r"^needs-restarting -r$", CommandResult(2, "Unknown argument"))], tools=("dnf",))
		self.assertEqual((odd.state, odd.detail), (RebootState.UNKNOWN, "`needs-restarting -r` ended with exit 2"))

	def test_debian_lists_the_packages_that_ask_for_the_reboot(self) -> None:
		rules = [(r"^test -f /var/run/reboot-required$", CommandResult(0, "")), (r"^cat /var/run/reboot-required.pkgs$", CommandResult(0, "linux-image-6.1\nlibc6\nlibc6\n"))]
		required, _ = self.check(DEBIAN_12, rules)
		self.assertEqual(required, RebootCheck(RebootState.REQUIRED, "packages: libc6, linux-image-6.1"))
		bare, _ = self.check(DEBIAN_12, [rules[0], (r"^cat ", CommandResult(1, "No such file"))])
		self.assertEqual(bare, RebootCheck(RebootState.REQUIRED, "/var/run/reboot-required exists"))

	def test_debian_without_the_marker_needs_none_and_a_failing_test_is_unknown(self) -> None:
		clean, shown = self.check(DEBIAN_12, [(r"^test -f ", CommandResult(1, ""))])
		self.assertEqual((clean, shown), (RebootCheck(RebootState.NOT_NEEDED), ["test -f /var/run/reboot-required"]))
		odd, _ = self.check(DEBIAN_12, [(r"^test -f ", CommandResult(2, ""))])
		self.assertEqual(odd.state, RebootState.UNKNOWN)

	def test_zypper_exit_102_requires_a_reboot_and_zero_does_not(self) -> None:
		required, _ = self.check(SLES_15, [(r"^zypper -n needs-rebooting$", CommandResult(ZYPPER_REBOOT_NEEDED, "Reboot is suggested.\n"))])
		self.assertEqual(required, RebootCheck(RebootState.REQUIRED, "Reboot is suggested."))
		clean, _ = self.check(SLES_15, [(r"^zypper -n needs-rebooting$", CommandResult(0, ""))])
		self.assertEqual(clean, RebootCheck(RebootState.NOT_NEEDED))

	def test_zypper_that_says_unknown_command_with_exit_zero_is_unknown_not_clean(self) -> None:
		rules = [
			(r"^zypper -n needs-rebooting$", CommandResult(0, "zypper: Unknown command 'needs-rebooting'\n")),
			(r"^zypper -n ps -s$", CommandResult(0, "PID | PPID\n----+-----\n12 | 1\n13 | 1\n")),
		]
		unknown, _ = self.check(SLES_15, rules)
		self.assertEqual(unknown.state, RebootState.UNKNOWN)
		self.assertIn("2 processes use deleted files", unknown.detail)

	def test_zypper_without_either_command_is_unknown(self) -> None:
		rules = [(r"^zypper -n needs-rebooting$", CommandResult(1, "unknown")), (r"^zypper -n ps -s$", CommandResult(1, "lsof is needed"))]
		unknown, _ = self.check(SLES_15, rules)
		self.assertEqual((unknown.state, unknown.detail), (RebootState.UNKNOWN, "zypper needs-rebooting is not available and zypper ps needs the package lsof"))

	def test_root_is_used_only_when_asked_for(self) -> None:
		rules = [(r"^needs-restarting -r$", CommandResult(0, ""))]
		for as_root in (False, True):
			task = ProbingTask(as_root=as_root)
			remote = StubRemote([*rules, (r"^sudo -n true$", CommandResult(0, ""))], probe=probe_output(ROCKY_9, tools=("sudo", "dnf")))
			SysadminRunner(StubBinding(remote, StubUi()), argv=[], out=lambda line: None).run(task)
			call = next(call for call in remote.calls if call.command.display() == "needs-restarting -r")
			self.assertEqual(call.command.needs_root, as_root)

	def test_an_unknown_family_has_no_check(self) -> None:
		unknown, shown = self.check(ARCH, [])
		self.assertEqual(unknown.state, RebootState.UNKNOWN)
		self.assertEqual(shown, [])

	def test_an_unrecognised_state_text_reads_as_unknown(self) -> None:
		self.assertIs(RebootState("whatever"), RebootState.UNKNOWN)
		self.assertEqual(str(RebootState.NOT_NEEDED), "not needed")


# endregion
