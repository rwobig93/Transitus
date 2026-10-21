# region Imports

# Python native packages
import shutil
import subprocess
import unittest

# Local packages
from transitus_sysadmin import CommandResult, DistroFamily, HostFacts, HostProbe, PackageManager, PrivilegeMode, RefusedError, TabFacts

from ._stubs import StubRemote, probe_output

# endregion

# region Globals

OS_RELEASES = {
	"rocky9": (
		'NAME="Rocky Linux"\nVERSION="9.4 (Blue Onyx)"\nID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.4"\nPRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"',
		DistroFamily.RHEL,
		"9.4",
	),
	"fedora41": ('NAME="Fedora Linux"\nVERSION="41 (Server Edition)"\nID=fedora\nVERSION_ID=41\nPRETTY_NAME="Fedora Linux 41 (Server Edition)"', DistroFamily.RHEL, "41"),
	"debian12": ('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\nID=debian', DistroFamily.DEBIAN, "12"),
	"ubuntu2404": ('PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian', DistroFamily.DEBIAN, "24.04"),
	"sles156": ('NAME="SLES"\nVERSION="15-SP6"\nVERSION_ID="15.6"\nPRETTY_NAME="SUSE Linux Enterprise Server 15 SP6"\nID="sles"\nID_LIKE="suse"', DistroFamily.SUSE, "15.6"),
	"leap156": (
		'NAME="openSUSE Leap"\nVERSION="15.6"\nID="opensuse-leap"\nID_LIKE="suse opensuse"\nVERSION_ID="15.6"\nPRETTY_NAME="openSUSE Leap 15.6"',
		DistroFamily.SUSE,
		"15.6",
	),
	"pop_like_ubuntu": ('NAME="Pop!_OS"\nID=pop\nID_LIKE="ubuntu debian"\nVERSION_ID="22.04"', DistroFamily.DEBIAN, "22.04"),
	"arch": ('NAME="Arch Linux"\nID=arch\nBUILD_ID=rolling', DistroFamily.UNKNOWN, ""),
}

# endregion


# region Classes


class DistroTests(unittest.TestCase):
	def test_os_release_families(self) -> None:
		for name, (text, family, version) in OS_RELEASES.items():
			with self.subTest(name=name):
				facts = HostFacts.parse(probe_output(text))
				self.assertIs(facts.family, family)
				self.assertEqual(facts.version_id, version)

	def test_family_ids(self) -> None:
		for distro_id in ("rhel", "centos", "rocky", "almalinux", "ol", "fedora", "amzn"):
			self.assertIs(DistroFamily(distro_id), DistroFamily.RHEL)
		for distro_id in ("debian", "ubuntu", "linuxmint"):
			self.assertIs(DistroFamily(distro_id), DistroFamily.DEBIAN)
		for distro_id in ("sles", "opensuse-leap", "opensuse-tumbleweed"):
			self.assertIs(DistroFamily(distro_id), DistroFamily.SUSE)
		self.assertIs(DistroFamily("gentoo"), DistroFamily.UNKNOWN)
		self.assertEqual(str(DistroFamily.SUSE), "suse")

	def test_package_manager_detection(self) -> None:
		cases = [
			(("dnf5", "dnf"), "dnf5 version 5.2.6.2", PackageManager.DNF5),
			(("dnf",), "dnf5 version 5.2.6.2", PackageManager.DNF5),
			(("dnf", "yum"), "4.14.0", PackageManager.DNF),
			(("yum",), "", PackageManager.YUM),
			(("apt-get",), "", PackageManager.APT),
			(("zypper",), "", PackageManager.ZYPPER),
			((), "", None),
		]
		for tools, dnf_version, expected in cases:
			with self.subTest(tools=tools, dnf_version=dnf_version):
				self.assertIs(HostFacts.parse(probe_output(tools=tools, dnf=dnf_version)).package_manager, expected)

	def test_user_tools_kernel_and_shell(self) -> None:
		facts = HostFacts.parse(probe_output(uid=0, user="root", tools=("sudo", "systemctl", "docker"), shell="-bash"))
		self.assertTrue(facts.is_root)
		self.assertEqual(facts.user, "root")
		self.assertTrue(facts.has("docker"))
		self.assertFalse(facts.has("podman"))
		self.assertEqual(facts.shell, "bash")
		self.assertEqual(facts.arch, "x86_64")
		self.assertTrue(facts.kernel.startswith("5.14"))

	def test_non_posix_shells_are_refused(self) -> None:
		for shell in ("fish", "tcsh", "csh", "pwsh", "nu", "rbash"):
			with self.subTest(shell=shell):
				problem = HostFacts.parse(probe_output(shell=shell)).shell_problem(mutating=False)
				self.assertIsNotNone(problem)
				self.assertIn("POSIX", problem or "")
		for shell in ("bash", "-zsh", "/bin/dash", "sh", "busybox"):
			with self.subTest(shell=shell):
				self.assertIsNone(HostFacts.parse(probe_output(shell=shell)).shell_problem(mutating=True))
		unknown = HostFacts.parse(probe_output(shell=""))
		self.assertIsNone(unknown.shell_problem(mutating=False))
		self.assertIsNotNone(unknown.shell_problem(mutating=True))

	def test_the_probe_is_one_read_only_batch(self) -> None:
		remote = StubRemote()
		facts = HostProbe.run(remote)
		self.assertEqual(len(remote.calls), 1)
		call = remote.calls[0]
		self.assertFalse(call.command.mutates)
		self.assertFalse(call.command.needs_root)
		self.assertIs(call.mode, PrivilegeMode.NONE)
		self.assertIs(facts.family, DistroFamily.RHEL)

	def test_a_shell_that_never_answers_is_refused(self) -> None:
		remote = StubRemote(probe="")
		remote.probe_reply = CommandResult(None, "", timed_out=True)
		with self.assertRaises(RefusedError) as caught:
			HostProbe.run(remote)
		self.assertIn("POSIX shell", str(caught.exception))

	def test_output_without_the_end_section_is_refused(self) -> None:
		with self.assertRaises(RefusedError):
			HostProbe.run(StubRemote(probe="fish: Unknown command\n"))


class TabFactsTests(unittest.TestCase):
	def test_only_a_connected_ssh_terminal_tab_passes(self) -> None:
		good = TabFacts(3, True, "terminal", "connected", "s-1", "Ssh")
		self.assertIsNone(good.problem(mutating=True))
		refused = [
			TabFacts(3, False),
			TabFacts(3, True, "remote_display", "connected", "s-1", "Rdp"),
			TabFacts(3, True, "files", "connected", "s-1", "Sftp"),
			TabFacts(3, True, "terminal", "reconnecting", "s-1", "Ssh"),
			TabFacts(3, True, "terminal", "connected", "s-1", "Telnet"),
			TabFacts(3, True, "terminal", "connected", "s-1", "Serial"),
		]
		for tab in refused:
			with self.subTest(tab=tab):
				self.assertIsNotNone(tab.problem(mutating=False))

	def test_a_tab_without_a_saved_session_is_only_refused_for_changes(self) -> None:
		quick = TabFacts(3, True, "terminal", "connected", None, None)
		self.assertIsNone(quick.problem(mutating=False))
		self.assertIsNotNone(quick.problem(mutating=True))

	def test_same_target(self) -> None:
		tab = TabFacts(3, True, "terminal", "connected", "s-1", "Ssh")
		self.assertTrue(tab.same_target(TabFacts(3, True, "terminal", "connected", "s-1", "Ssh")))
		self.assertFalse(tab.same_target(TabFacts(3, True, "terminal", "connected", "s-2", "Ssh")))


@unittest.skipUnless(shutil.which("sh"), "no POSIX shell on this machine")
class RealProbeTests(unittest.TestCase):
	def test_the_probe_script_runs_in_a_real_shell(self) -> None:
		line = HostProbe.command().render(PrivilegeMode.NONE)
		done = subprocess.run(["sh", "-c", line], capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)
		facts = HostFacts.parse(done.stdout)
		self.assertIn("@@end", done.stdout)
		self.assertIsNotNone(facts.uid)
		self.assertTrue(facts.user)
		self.assertTrue(facts.kernel)
		self.assertTrue(facts.shell)


# endregion
