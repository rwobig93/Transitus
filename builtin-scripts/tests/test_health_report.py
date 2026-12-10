"""Tests of `linux/30-health-report.py`: a read-only report, section by section and end to end, over the fixtures of every distribution
(`tests/fixtures/<distro>/health-report`; the output of `free`, `df`, `ss`, `chronyc` and the zypper checks was captured on the e2e images)."""

# region Imports

# Python native packages
import os
import re
import shlex
import stat
import tempfile
import unittest
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from types import ModuleType
from typing import Any, cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import BatchRead, Command, CommandResult, ExitCode, HostProbe, ResultStatus, SysadminRunner, TaskContext
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.sections import RootText, SectionReport
from transitus_sysadmin.testing import DISTROS, SENTINEL, SSH_TAB, CommandTable, FakeTransitusClient, FakeUi, FixtureSet, Harness, ProbeOutput, ResultReview, ScriptLoader

# endregion

# region Globals

SLUG = "health-report"
STAMP = datetime(2025, 10, 21, 10, 15, 32)
HOSTS = {"rhel9": "rocky9-web01", "fedora41": "fedora41-dev", "debian12": "debian12-app", "ubuntu2404": "ubuntu2404-db", "sles15": "sles15-sap"}
DF = "df -hT -x tmpfs -x devtmpfs"
DF_INODES = "df -i -x tmpfs -x devtmpfs"
DU = "du -xh --max-depth=1 /"
FIND = "find / -xdev -type f -size +500M -printf '%s %p\\n'"
SUDO_DIALOG = "Use sudo"
SCAN_DIALOG = "Scan /"
MISSING = "env: '{}': No such file or directory"
# What the reboot checks print when a reboot is needed (exit 1 for dnf, 102 for zypper), recorded on Rocky Linux 9.8 (dnf 4,
# quay.io/rockylinux/rockylinux:9@sha256:8101994123cf3d0a8fee517bee7f39e555c7d92bd2d9eb3303cc988a0eeed00f), Fedora 44 (dnf5,
# public.ecr.aws/docker/library/fedora:44@sha256:43b29f65a41eb9c35e1cd5323e3bdf3b655c2357a9f4f1ff2f9c2798e5045d80) and openSUSE Leap 15.6
# (registry.opensuse.org/opensuse/leap:15.6@sha256:e4d84bbc5e0fa0df64381e95ad7ea8e3867cc34f3b1d174e9948d0f559d223e2); dnf5 starts with its progress lines.
DNF4_REBOOT = (
	"Core libraries or services have been updated since boot-up:\n  * dbus\n  * dbus-broker\n  * systemd\n\n"
	"Reboot is required to fully utilize these updates.\nMore information: https://access.redhat.com/solutions/27943\n"
)
DNF5_REBOOT = (
	"Updating and loading repositories:\n Fedora 44 openh264 (From Cisco) - x86_ 100% |   2.0 KiB/s |   7.3 KiB |  00m04s\n"
	" Fedora 44 - x86_64 - Updates           100% |   1.7 MiB/s |  27.3 MiB |  00m16s\n Fedora 44 - x86_64                     100% |   1.2 MiB/s |  57.3 MiB |  00m46s\n"
	"Repositories loaded.\n" + DNF4_REBOOT
)
ZYPPER_REBOOT = "Since the last system boot core libraries or services have been updated.\nReboot is suggested to ensure that your system benefits from these updates.\n"

# endregion


# region Classes


class HealthCase(unittest.TestCase):
	"""A harness over the fixtures of one distribution; `overrides` answer first (the table takes the first rule that matches)."""

	script: ModuleType

	@classmethod
	def setUpClass(cls) -> None:
		cls.script = ScriptLoader.load(SLUG)

	def task(self, **keywords: Any) -> Any:
		return self.script.HealthReportTask(now=lambda: STAMP, **keywords)

	def prepare(self, distro: str = "rhel9", *, uid: int = 1000, sudo: str = "cached", overrides: Mapping[str, CommandResult] | None = None) -> Harness:
		harness = Harness(distro=distro, uid=uid)
		for display, result in (overrides or {}).items():
			harness.table.add_exact(display, result, mutates=False)
		FixtureSet.load(distro, SLUG).install(harness.table)
		if sudo == "cached":
			harness.table.with_sudo_cached()
		elif sudo == "password":
			harness.table.with_sudo_password()
		return harness

	def answer_root_dialogs(self, harness: Harness, *, sudo: bool = True, scan: bool = True) -> Harness:
		harness.ui.answer("confirm", sudo, matching=SUDO_DIALOG).answer("confirm", scan, matching=SCAN_DIALOG)
		return harness

	def report(self, harness: Harness, *arguments: str, task: Any = None) -> tuple[ExitCode, Any]:
		task = task or self.task()
		return harness.run(task, arguments), task

	def displays(self, harness: Harness) -> list[str]:
		"""The commands that ran, each part of a batched read as its own line."""
		shown: list[str] = []
		for call in harness.remote.calls:
			parts = BatchRead.split(tuple(shlex.split(call.display)))
			shown += [shlex.join(words) for _, words in parts] if parts is not None else [call.display]
		return shown

	@staticmethod
	def displays_of(call: Any) -> list[str]:
		parts = BatchRead.split(tuple(shlex.split(call.display)))
		return [shlex.join(words) for _, words in parts or []]

	def batch_calls(self, harness: Harness) -> list[Any]:
		return [call for call in harness.remote.calls if BatchRead.split(tuple(shlex.split(call.display))) is not None]

	def text(self, harness: Harness) -> str:
		return "\n".join(harness.output)


class ReadOnlyTests(HealthCase):
	def test_every_distro_reports_all_sections_without_a_mutating_command(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				harness = self.answer_root_dialogs(self.prepare(distro))
				code, task = self.report(harness)
				self.assertEqual(code, ExitCode.OK, harness.output)
				self.assertGreater(len(self.displays(harness)), 15)
				self.assertEqual([call.display for call in harness.remote.calls if call.mutates is not False], [])
				self.assertEqual([event.text for event in harness.log.runs() if event.mutates is not False], [])
				text = self.text(harness)
				self.assertIn(f"Host {HOSTS[distro]}:", text)
				for title in (
					"Load and uptime",
					"Memory",
					"Disks and inodes",
					"Failed units",
					"Network sockets",
					"Recent errors",
					"Logins",
					"Reboot needed",
					"Time and",
					"Biggest disk consumers",
				):
					self.assertIn(f"== {title}", text)
				harness.ui.assert_all_used()
				harness.assert_no_secret_leaks()
				self.assertIsNone(task.saved_path)

	def test_the_script_declares_no_mutating_command(self) -> None:
		source = ScriptLoader.path_of(SLUG).read_text(encoding="utf-8")
		self.assertNotIn("mutates=True", source)
		self.assertNotIn("write_file", source)
		self.assertGreater(source.count("mutates=False"), 15)
		self.assertIn("mutating = False", source)
		self.assertNotIn("tabs:write", source.split('"""', 1)[0])

	def test_a_section_that_issues_a_mutating_command_is_stopped_before_it_runs(self) -> None:
		script = self.script

		class Touching(script.LoadSection):  # type: ignore[name-defined,misc]
			def collect(self, ctx: TaskContext, scan: Any) -> Any:
				ctx.run(Command.argv("touch", "/tmp/health-report-marker", mutates=True))
				return self.start()

		harness = self.prepare()
		code, _ = self.report(harness, "sections=load", task=self.task(sections=[Touching()]))
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertNotIn("touch /tmp/health-report-marker", self.displays(harness))
		self.assertIn("changes the host, but the plan is not confirmed", self.text(harness))

	def test_the_run_ends_with_a_summary_and_exit_zero(self) -> None:
		harness = self.prepare()
		code, _ = self.report(harness, "sections=load,memory")
		self.assertEqual(code, ExitCode.OK)
		self.assertIn("== Summary: Host health report ==", harness.output[-1])
		self.assertIn("Findings: none", harness.output[-1])

	def test_the_headline_is_the_first_line_before_the_host_and_the_sections(self) -> None:
		harness = self.prepare(overrides={DF: CommandResult(0, ResultTests.DF_TABLE)})
		self.assertEqual(self.report(harness, "sections=disks,load")[0], ExitCode.OK)
		index = harness.output.index("1 critical, 2 warnings")
		self.assertTrue(harness.output[index + 1].startswith("Host "), harness.output[index + 1])
		self.assertTrue(harness.output[index + 2].startswith("== Load and uptime =="), harness.output[index + 2])
		self.assertFalse(any(line.startswith("== Load") for line in harness.output[:index]))

	def test_a_clean_report_leads_with_the_all_clear_headline(self) -> None:
		harness = self.prepare()
		self.report(harness, "sections=load")
		index = harness.output.index(SectionReport.ALL_CLEAR)
		self.assertTrue(harness.output[index + 1].startswith("Host "), harness.output[index + 1])


class CommandCountTests(HealthCase):
	"""How many commands a full report types into the tab: the quick reads are two batches (one without root, one with), not one command each."""

	def test_a_full_report_reads_in_two_batches_and_runs_only_the_slow_and_branching_commands_alone(self) -> None:
		harness = self.answer_root_dialogs(self.prepare())
		self.assertEqual(self.report(harness)[0], ExitCode.OK, harness.output)
		batches = self.batch_calls(harness)
		self.assertEqual(len(batches), 2, "\n".join(call.display for call in harness.remote.calls))
		alone = [call.display for call in harness.remote.calls if call not in batches]
		self.assertEqual(alone[0], HostProbe.command().display())
		self.assertEqual(alone[1:], ["sudo -n true", "needs-restarting -r", DU, FIND])
		self.assertEqual(len(harness.remote.calls), 7)
		self.assertGreater(len(self.displays(harness)), 18, "the batches still read everything")

	def test_without_root_the_quick_reads_are_one_batch(self) -> None:
		harness = self.answer_root_dialogs(self.prepare(), sudo=False)
		self.assertEqual(self.report(harness, "sections=load,memory,disks,services,network,logs,logins,time")[0], ExitCode.OK, harness.output)
		self.assertEqual(len(self.batch_calls(harness)), 1)
		self.assertEqual(len(harness.remote.calls), 2)


class SectionTests(HealthCase):
	def test_load_shows_the_load_per_cpu(self) -> None:
		harness = self.prepare()
		self.assertEqual(self.report(harness, "sections=load")[0], ExitCode.OK)
		text = self.text(harness)
		self.assertIn("Load average (1, 5, 15 min)  0.52 0.58 0.59", text)
		self.assertIn("Load per CPU (1 min)         0.13", text)
		self.assertIn("up 12 days", text)

	def test_memory_shows_use_and_pressure_and_leaves_pressure_out_when_absent(self) -> None:
		harness = self.prepare()
		self.assertEqual(self.report(harness, "sections=memory")[0], ExitCode.OK)
		text = self.text(harness)
		self.assertRegex(text, r"Mem\s+15\.6 GiB\s+1\.5 GiB\s+14\.1 GiB\s+9%")
		self.assertIn("Swap", text)
		self.assertIn("Memory pressure some avg10=0.00 avg60=0.12 avg300=0.08", text)
		bare = self.prepare(overrides={"cat /proc/pressure/memory": CommandResult(1, "cat: /proc/pressure/memory: No such file or directory")})
		self.assertEqual(self.report(bare, "sections=memory")[0], ExitCode.OK)
		self.assertNotIn("Memory pressure", self.text(bare))

	def test_df_flags_86_percent_as_warn_and_96_as_fail(self) -> None:
		df = (
			"Filesystem          Type  Size  Used Avail Use% Mounted on\n"
			"/dev/mapper/rl-root xfs    17G   14G  2.4G  85% /\n"
			"/dev/mapper/rl-var  xfs    20G   17G  2.8G  86% /var\n"
			"/dev/mapper/rl-home xfs    20G   19G  0.8G  95% /home\n"
			"/dev/mapper/rl-data xfs   100G   96G  4.0G  96% /data\n"
		)
		harness = self.prepare(overrides={DF: CommandResult(0, df)})
		code, task = self.report(harness, "sections=disks")
		self.assertEqual(code, ExitCode.OK)
		lines = [finding.line() for finding in task.findings]
		self.assertEqual(
			[line for line in lines if "full" in line],
			["WARN [disks] /var is 86% full (17G of 20G)", "WARN [disks] /home is 95% full (19G of 20G)", "FAIL [disks] /data is 96% full (96G of 100G)"],
		)
		self.assertRegex(self.text(harness), r"/var\s+WARN")
		self.assertRegex(self.text(harness), r"/data\s+FAIL")
		self.assertRegex(self.text(harness), r"/\s+ok")
		self.assertIn("FAIL [disks] /data is 96% full", harness.output[-1])

	def test_inodes_over_the_threshold_are_reported_and_images_are_ignored(self) -> None:
		inodes = "Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/mapper/rl-root 1000 910 90 91% /\n/dev/sda1 1000 100 900 10% /boot\n"
		harness = self.prepare(overrides={DF_INODES: CommandResult(0, inodes)})
		_, task = self.report(harness, "sections=disks")
		self.assertEqual([finding.line() for finding in task.findings], ["WARN [disks] / has 91% of its inodes used"])
		snaps = self.prepare("ubuntu2404")
		_, snap_task = self.report(snaps, "sections=disks")
		self.assertEqual(snap_task.findings, [])

	def test_a_wrapped_filesystem_name_is_joined_to_its_row(self) -> None:
		rows = self.script.DisksSection.parse_df("Filesystem Type Size Used Avail Use% Mounted on\n/dev/mapper/a-very-long-name\n xfs 10G 9G 1G 90% /data disk\n", typed=True)
		self.assertEqual([(row.filesystem, row.mount, row.percent) for row in rows], [("/dev/mapper/a-very-long-name", "/data disk", 90)])

	def test_failed_units_appear_in_the_summary(self) -> None:
		harness = self.prepare("fedora41")
		_, task = self.report(harness, "sections=services")
		self.assertEqual([finding.line() for finding in task.findings], ["WARN [services] failed unit NetworkManager-wait-online.service"])
		self.assertIn("WARN [services] failed unit NetworkManager-wait-online.service", harness.output[-1])
		self.assertRegex(self.text(harness), r"NetworkManager-wait-online\.service\s+failed\s+Network Manager Wait Online")

	def test_no_failed_units_is_said_plainly(self) -> None:
		harness = self.prepare("debian12")
		self.assertEqual(self.report(harness, "sections=services")[1].findings, [])
		self.assertIn("No failed units", self.text(harness))

	def test_logins_and_time_sections(self) -> None:
		harness = self.prepare()
		_, task = self.report(harness, "sections=logins,time")
		text = self.text(harness)
		self.assertIn("alice    pts/0        192.168.1.20     Tue Oct 21 09:58   still logged in", text)
		self.assertNotIn("wtmp begins", text)
		self.assertRegex(text, r"Time zone\s+Europe/Berlin")
		self.assertIn("Stratum : 3", text)
		self.assertEqual(task.findings, [])

	def test_an_unsynchronised_clock_is_a_warning(self) -> None:
		harness = self.prepare("debian12", overrides={"timedatectl show -p NTPSynchronized -p Timezone": CommandResult(0, "Timezone=UTC\nNTPSynchronized=no\n")})
		_, task = self.report(harness, "sections=time")
		self.assertEqual([finding.line() for finding in task.findings], ["WARN [time] the clock is not synchronised"])
		self.assertNotIn("Stratum", self.text(harness))

	def test_the_journal_degrades_to_a_note_without_permission(self) -> None:
		hint = "Hint: You are currently not seeing messages from other users and the system.\nNo journal files were opened due to insufficient permissions.\n"
		harness = self.answer_root_dialogs(self.prepare(overrides={"journalctl -p err -b -n 50 --no-pager": CommandResult(1, hint)}), sudo=False)
		self.assertEqual(self.report(harness, "sections=logs")[0], ExitCode.OK)
		self.assertIn("the journal is not readable by this user", self.text(harness))
		self.assertEqual(self.script.LogsSection.entries("-- No entries --\n"), [])

	def test_the_journal_entries_are_listed(self) -> None:
		harness = self.answer_root_dialogs(self.prepare(), sudo=False)
		self.assertEqual(self.report(harness, "sections=logs")[0], ExitCode.OK)
		self.assertIn("3 error entries since boot", self.text(harness))
		self.assertIn("Failed to start Some Optional Service.", self.text(harness))


class RebootTests(HealthCase):
	def reboot(self, distro: str, overrides: Mapping[str, CommandResult] | None = None) -> tuple[Harness, Any]:
		harness = self.prepare(distro, overrides=overrides)
		code, task = self.report(harness, "sections=reboot")
		self.assertEqual(code, ExitCode.OK, harness.output)
		return harness, task

	def required(self, task: Any) -> bool:
		return any(finding.section == "reboot" for finding in task.findings)

	def test_dnf4_exit_one_means_a_reboot_is_required_and_zero_means_none(self) -> None:
		harness, task = self.reboot("rhel9", {"needs-restarting -r": CommandResult(1, DNF4_REBOOT)})
		self.assertTrue(self.required(task))
		self.assertIn("Reboot needed: yes", harness.output[-1])
		self.assertIn(
			"WARN [reboot] a reboot is required (Reboot is required to fully utilize these updates. | More information: https://access.redhat.com/solutions/27943)",
			harness.output[-1],
		)
		self.assertIn("needs-restarting -r", self.displays(harness))
		harness, task = self.reboot("rhel9")
		self.assertFalse(self.required(task))
		self.assertNotIn("Reboot needed: yes", harness.output[-1])
		self.assertRegex(self.text(harness), r"not needed")

	def test_dnf5_uses_dnf_needs_restarting_and_anything_unexpected_is_unknown(self) -> None:
		harness, task = self.reboot("fedora41", {"dnf needs-restarting -r": CommandResult(1, DNF5_REBOOT)})
		self.assertTrue(self.required(task))
		self.assertEqual([display for display in self.displays(harness) if "needs-restarting" in display], ["dnf needs-restarting -r"])
		harness, task = self.reboot("fedora41")
		self.assertFalse(self.required(task))
		harness, task = self.reboot("fedora41", {"dnf needs-restarting -r": CommandResult(2, "Unknown argument")})
		self.assertFalse(self.required(task))
		self.assertRegex(self.text(harness), r"unknown\s+`dnf needs-restarting -r` ended with exit 2")

	def test_a_rhel_host_without_dnf_utils_is_unknown_not_guessed(self) -> None:
		harness, task = self.reboot("rhel9", {"needs-restarting -r": CommandResult(127, MISSING.format("needs-restarting"))})
		self.assertFalse(self.required(task))
		self.assertRegex(self.text(harness), r"unknown\s+needs-restarting is not installed \(package dnf-utils or yum-utils\)")

	def test_debian_reboot_required_file_present_and_absent(self) -> None:
		harness, task = self.reboot("ubuntu2404")
		self.assertTrue(self.required(task))
		self.assertIn("packages: linux-base, linux-image-6.8.0-48-generic", self.text(harness))
		self.assertEqual([display for display in self.displays(harness) if "reboot-required" in display], ["test -f /var/run/reboot-required", "cat /var/run/reboot-required.pkgs"])
		harness, task = self.reboot("debian12")
		self.assertFalse(self.required(task))
		self.assertEqual([display for display in self.displays(harness) if "reboot-required" in display], ["test -f /var/run/reboot-required"])
		self.assertRegex(self.text(harness), r"not needed")

	def test_suse_uses_needs_rebooting_and_reads_exit_102_as_a_reboot(self) -> None:
		harness, task = self.reboot("sles15", {"zypper -n needs-rebooting": CommandResult(102, ZYPPER_REBOOT)})
		self.assertTrue(self.required(task))
		self.assertIn(
			"a reboot is required (Since the last system boot core libraries or services have been updated. | Reboot is suggested to ensure that your system benefits from these updates.)",
			self.text(harness),
		)
		_, task = self.reboot("sles15")
		self.assertFalse(self.required(task))

	def test_suse_without_needs_rebooting_lists_services_with_deleted_files_and_says_unknown(self) -> None:
		harness, task = self.reboot("sles15", {"zypper -n needs-rebooting": CommandResult(1, "zypper: unknown command 'needs-rebooting'")})
		self.assertFalse(self.required(task))
		self.assertRegex(self.text(harness), r"unknown\s+zypper needs-rebooting is not available; 4 processes use deleted files")

	def test_suse_unknown_command_with_exit_zero_is_unknown_and_not_a_clean_host(self) -> None:
		harness, task = self.reboot("sles15", {"zypper -n needs-rebooting": CommandResult(0, "zypper: Unknown command 'needs-rebooting'")})
		self.assertFalse(self.required(task))
		self.assertRegex(self.text(harness), r"unknown\s+zypper needs-rebooting is not available; 4 processes use deleted files")

	def test_suse_ps_without_the_lsof_package_says_so(self) -> None:
		overrides = {
			"zypper -n needs-rebooting": CommandResult(1, "zypper: unknown command 'needs-rebooting'"),
			"zypper -n ps -s": CommandResult(4, "Please install package 'lsof' first."),
		}
		harness, task = self.reboot("sles15", overrides)
		self.assertFalse(self.required(task))
		self.assertRegex(self.text(harness), r"unknown\s+zypper needs-rebooting is not available and zypper ps needs the package lsof")

	def test_suse_with_neither_command_is_unknown(self) -> None:
		overrides = {"zypper -n needs-rebooting": CommandResult(127, MISSING.format("zypper")), "zypper -n ps -s": CommandResult(127, MISSING.format("zypper"))}
		harness, task = self.reboot("sles15", overrides)
		self.assertFalse(self.required(task))
		self.assertRegex(self.text(harness), r"unknown\s+neither zypper needs-rebooting nor zypper ps is available")


class TopUsageTests(HealthCase):
	DU_OUTPUT = "du: cannot read directory '/root': Permission denied\n4.0K\t/srv\n12M\t/etc\n1.1G\t/opt\n900M\t/var/lib dir\n2.4G\t/var\n3.8G\t/usr\n64M\t/boot\n7.4G\t/\n"
	FIND_OUTPUT = "1288490188 /var/lib/a.qcow2\n734003200 /opt/b.dump\nfind: '/root': Permission denied\n2147483648 /var/log/c.tar\n600000000 /d.bin\n"

	def top(self, *arguments: str) -> Harness:
		harness = self.answer_root_dialogs(self.prepare(overrides={DU: CommandResult(1, self.DU_OUTPUT), FIND: CommandResult(1, self.FIND_OUTPUT)}))
		code, _ = self.report(harness, "sections=top_usage", *arguments)
		self.assertEqual(code, ExitCode.OK, harness.output)
		return harness

	def test_folders_and_files_are_sorted_and_cut_to_top_n(self) -> None:
		text = self.text(self.top("top_n=3"))
		folders = re.findall(r"^(\d\S*)\s+(/\S*)$", text.split("Biggest folders", 1)[1].split("Files over", 1)[0], re.MULTILINE)
		self.assertEqual(folders, [("3.8G", "/usr"), ("2.4G", "/var"), ("1.1G", "/opt")])
		self.assertIn("(together 7.4G)", text)
		files = re.findall(r"^(\S+ \S+)\s+(/\S+)$", text.split("Files over", 1)[1], re.MULTILINE)
		self.assertEqual(files, [("2.0 GiB", "/var/log/c.tar"), ("1.2 GiB", "/var/lib/a.qcow2"), ("700.0 MiB", "/opt/b.dump")])
		self.assertIn("4 found, the 3 biggest", text)
		self.assertIn("1 entries could not be read", text)

	def test_a_folder_name_with_a_space_survives(self) -> None:
		self.assertIn("900M", self.text(self.top("top_n=50")))
		self.assertIn("/var/lib dir", self.text(self.top("top_n=50")))

	def test_the_scan_root_and_threshold_reach_the_commands(self) -> None:
		harness = self.prepare()
		harness.ui.answer("confirm", True, matching=SUDO_DIALOG).answer("confirm", True, matching="Scan /var")
		harness.table.add("^du -xh --max-depth=1 /var$", CommandResult(0, "1.0G\t/var/log\n2.0G\t/var\n"), mutates=False)
		harness.table.add(r"^find /var -xdev -type f -size \+100M -printf", CommandResult(0, ""), mutates=False)
		code, _ = self.report(harness, "sections=top_usage", "scan_root=/var", "big_file_mb=100")
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertIn("find /var -xdev -type f -size +100M -printf '%s %p\\n'", self.displays(harness))
		self.assertIn("0 found", self.text(harness))
		self.assertRegex(self.text(harness), r"1\.0G\s+/var/log")

	def test_hostile_or_relative_scan_roots_are_refused_before_any_command(self) -> None:
		for value in ("/; id", "var/log", "/var/../etc", "$(id)", "/tmp/`id`", "-rf", "/a b", "/x\n/y"):
			with self.subTest(scan_root=value):
				harness = self.prepare()
				code, _ = self.report(harness, "sections=top_usage", f"scan_root={value}")
				self.assertEqual(code, ExitCode.REFUSED)
				self.assertEqual(self.displays(harness), [])

	def test_a_declined_scan_skips_the_section_and_runs_nothing_slow(self) -> None:
		harness = self.answer_root_dialogs(self.prepare(), scan=False)
		code, _ = self.report(harness, "sections=load,top_usage")
		self.assertEqual(code, ExitCode.OK)
		self.assertEqual([display for display in self.displays(harness) if display.startswith(("du", "find"))], [])
		self.assertNotIn("Biggest disk consumers", self.text(harness))
		self.assertIn("the disk usage scan was skipped", harness.output[-1])
		assert harness.result is not None
		notes = next(section for section in harness.result.sections if section.title == "Notes")
		self.assertEqual(notes.text, "the disk usage scan was skipped", "said nowhere else in the result")

	def test_the_scan_asks_once_before_it_starts(self) -> None:
		harness = self.answer_root_dialogs(self.prepare())
		self.report(harness, "sections=top_usage")
		self.assertEqual(len(harness.ui.texts("confirm")), 2)
		self.assertIn("This can take several minutes", harness.ui.texts("confirm")[1])
		harness.ui.assert_all_used()


class PrivilegeTests(HealthCase):
	def test_with_sudo_the_root_commands_run_with_sudo_and_show_process_names(self) -> None:
		harness = self.answer_root_dialogs(self.prepare())
		self.assertEqual(self.report(harness, "sections=network,logs")[0], ExitCode.OK)
		(call,) = [call for call in self.batch_calls(harness) if "ss -tulnHp" in self.displays_of(call)]
		self.assertIn("journalctl -p err -b -n 50 --no-pager", self.displays_of(call), "the root commands share one batched read")
		self.assertTrue(call.line.startswith("command sudo -n env "), call.line)
		self.assertIn('users:(("sshd",pid=389,fd=7))', self.text(harness))
		self.assertEqual(len(harness.ui.texts("confirm")), 1)

	def test_the_root_question_is_the_shared_wording(self) -> None:
		harness = self.answer_root_dialogs(self.prepare())
		self.report(harness, "sections=network,logs")
		self.assertEqual(harness.ui.texts("confirm")[0], RootText.question("report", ["Network sockets", "Recent errors in the journal"]))

	def test_declining_sudo_runs_the_sections_as_the_login_user(self) -> None:
		harness = self.answer_root_dialogs(self.prepare(), sudo=False)
		self.assertEqual(self.report(harness, "sections=network,logs")[0], ExitCode.OK)
		self.assertNotIn("ss -tulnHp", self.displays(harness))
		self.assertIn("ss -tulnH", self.displays(harness))
		self.assertEqual([call.line for call in harness.remote.calls if call.line.startswith("command sudo")], [])
		self.assertIn(RootText.DECLINED, harness.output[-1])
		self.assertIn("process names are only shown when the report runs with root", self.text(harness))

	def test_a_host_without_sudo_degrades_instead_of_failing(self) -> None:
		harness = self.prepare(sudo="none")
		harness.table.add_exact("sudo -n true", CommandResult(1, "a password is required"), mutates=False)
		harness.ui.answer("confirm", True)
		# The user agreed to sudo but closes the password dialog.
		harness.ui.answer("secret", None)
		code, _ = self.report(harness, "sections=network")
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertIn("ss -tulnH", self.displays(harness))
		self.assertIn(f"{RootText.REFUSED}: ", harness.output[-1])

	def test_a_root_login_needs_no_sudo_and_no_dialog(self) -> None:
		harness = self.prepare(uid=0, sudo="none")
		self.assertEqual(self.report(harness, "sections=network,logs")[0], ExitCode.OK)
		self.assertEqual(harness.ui.texts(), [])
		call = next(call for call in self.batch_calls(harness) if "ss -tulnHp" in self.displays_of(call))
		self.assertFalse(call.line.startswith("command sudo"), call.line)

	def test_a_sudo_password_is_asked_once_typed_by_the_host_and_never_logged(self) -> None:
		harness = self.prepare(sudo="password", overrides={})
		harness.ui.answer("confirm", True, matching=SUDO_DIALOG).answer("secret", True)
		with tempfile.TemporaryDirectory(prefix="transitus-health-") as folder:
			code, task = self.report(harness, "sections=network,logs", f"save_dir={folder}")
			self.assertEqual(code, ExitCode.OK, harness.output)
			saved = task.saved_path
			self.assertIsNotNone(saved)
			content = Path(saved).read_text(encoding="utf-8")
		self.assertEqual(harness.remote.secret_feeds, 1)
		self.assertEqual(len(harness.ui.texts("secret")), 1)
		self.assertNotIn(SENTINEL, content)
		self.assertIn("sshd", content)
		harness.assert_no_secret_leaks()
		self.assertEqual([display for display in self.displays(harness)][-1], "sudo -k")
		self.assertEqual([call.display for call in harness.remote.calls if call.mutates is not False], [])


class DegradeTests(HealthCase):
	def test_a_missing_ss_and_last_degrade_to_notes(self) -> None:
		overrides = {display: CommandResult(127, MISSING.format(display.split()[0])) for display in ("ss -s", "ss -tulnH", "last -n 5")}
		harness = self.prepare(overrides=overrides)
		harness.ui.answer("confirm", False, matching=SUDO_DIALOG)
		code, task = self.report(harness, "sections=network,logins,load")
		self.assertEqual(code, ExitCode.OK, harness.output)
		text = self.text(harness)
		self.assertIn("the socket summary is not available on this host (ss is not installed)", text)
		self.assertIn("the listening sockets is not available on this host (ss is not installed)", text)
		self.assertIn("the login history is not available on this host (last is not installed)", text)
		self.assertIn("Logged in now", text)
		self.assertIn("Load average", text)
		self.assertEqual(task.findings, [])

	def test_a_failing_optional_command_is_a_note_with_its_exit_code(self) -> None:
		harness = self.prepare(overrides={"who": CommandResult(1, "who: cannot open /var/run/utmp")})
		self.assertEqual(self.report(harness, "sections=logins")[0], ExitCode.OK)
		self.assertIn("the list of logged-in users failed (exit 1): who: cannot open /var/run/utmp", self.text(harness))

	def test_a_core_command_that_fails_ends_the_run_with_exit_one_and_still_summarises(self) -> None:
		harness = self.prepare(overrides={"cat /proc/loadavg": CommandResult(1, "cat: /proc/loadavg: Permission denied")})
		code, _ = self.report(harness, "sections=load,memory")
		self.assertEqual(code, ExitCode.FAILED)
		self.assertIn("Outcome: failed", harness.output[-1])
		self.assertIn("`cat` failed (exit 1)", harness.output[-1])

	def test_a_timed_out_command_stops_the_report_with_a_limit_message(self) -> None:
		harness = self.prepare(overrides={DF: CommandResult(None, "", timed_out=True)})
		code, _ = self.report(harness, "sections=load,disks,services")
		self.assertEqual(code, ExitCode.FAILED)
		self.assertEqual(harness.remote.interrupts, 1)
		self.assertIn("did not finish", harness.output[-1])
		self.assertEqual(harness.remote.calls[-1], self.batch_calls(harness)[-1], "nothing is typed after the batched read that timed out")

	def test_an_empty_section_choice_is_refused(self) -> None:
		harness = self.prepare()
		self.assertEqual(self.report(harness, "sections=")[0], ExitCode.REFUSED)
		self.assertEqual(self.displays(harness), [HostProbe.command().display()])

	def test_bad_numbers_are_refused(self) -> None:
		for argument in ("top_n=0", "top_n=51", "top_n=many", "big_file_mb=0", "sections=load,nothing"):
			with self.subTest(argument=argument):
				harness = self.prepare()
				self.assertEqual(self.report(harness, argument)[0], ExitCode.REFUSED)
				self.assertEqual(self.displays(harness), [])


class SaveTests(HealthCase):
	def folder(self) -> Path:
		temp = tempfile.TemporaryDirectory(prefix="transitus-health-")
		self.addCleanup(temp.cleanup)
		return Path(temp.name)

	def test_unsafe_save_dirs_are_refused_before_any_command(self) -> None:
		folder = self.folder()
		(folder / "file.txt").write_text("not a folder", encoding="utf-8")
		values = ["reports", "./reports", f"{folder}/../elsewhere", str(folder / "missing"), str(folder / "file.txt"), f"{folder}/a\nb"]
		if hasattr(os, "symlink"):
			(folder / "real").mkdir()
			try:
				os.symlink(folder / "real", folder / "link")
				values.append(str(folder / "link"))
			except OSError:
				pass
		for value in values:
			with self.subTest(save_dir=value):
				harness = self.prepare()
				code, task = self.report(harness, "sections=load", f"save_dir={value}")
				self.assertEqual(code, ExitCode.REFUSED, harness.output)
				# A control character is refused while the parameters are read, the other shapes once the probe has run.
				self.assertEqual(self.displays(harness), [] if "\n" in value else [HostProbe.command().display()])
				self.assertIsNone(task.saved_path)
		self.assertEqual(sorted(path.name for path in folder.iterdir() if path.suffix == ".txt" and path.name != "file.txt"), [])

	def test_a_valid_folder_receives_the_report_text(self) -> None:
		folder = self.folder()
		harness = self.prepare()
		code, task = self.report(harness, "sections=load,memory,reboot", f"save_dir={folder}")
		self.assertEqual(code, ExitCode.OK, harness.output)
		expected = folder / "health-rocky9-web01-20251021T101532.txt"
		self.assertEqual(task.saved_path, expected)
		content = expected.read_text(encoding="utf-8")
		self.assertEqual(content.splitlines()[0], SectionReport.ALL_CLEAR)
		self.assertIn("Health report generated 2025-10-21 10:15:32", content)
		self.assertIn("Host rocky9-web01: Rocky Linux 9.4 (Blue Onyx)", content)
		self.assertIn("Load average (1, 5, 15 min)  0.52 0.58 0.59", content)
		self.assertIn("== Findings ==\nnone", content)
		self.assertIn(f"Report saved to {expected}", harness.output[-1])
		self.assertEqual([path.name for path in folder.iterdir()], [expected.name])
		if os.name == "posix":
			self.assertEqual(stat.S_IMODE(expected.stat().st_mode), 0o600)

	def test_an_existing_report_is_never_overwritten(self) -> None:
		folder = self.folder()
		existing = folder / "health-rocky9-web01-20251021T101532.txt"
		existing.write_text("keep me", encoding="utf-8")
		harness = self.prepare()
		code, task = self.report(harness, "sections=load", f"save_dir={folder}")
		self.assertEqual(code, ExitCode.OK, harness.output)
		self.assertEqual(existing.read_text(encoding="utf-8"), "keep me")
		self.assertIsNone(task.saved_path)
		self.assertIn("the report was not saved", harness.output[-1])
		self.assertEqual([path.name for path in folder.iterdir()], [existing.name])

	def test_nothing_is_saved_by_default(self) -> None:
		harness = self.prepare()
		code, task = self.report(harness, "sections=load")
		self.assertEqual(code, ExitCode.OK)
		self.assertIsNone(task.saved_path)
		self.assertNotIn("Report saved", harness.output[-1])

	def test_a_host_name_that_is_not_valid_never_reaches_the_file_name(self) -> None:
		name = self.script.SaveTarget.file_name
		self.assertEqual(name("web01.example.com", STAMP), "health-web01.example.com-20251021T101532.txt")
		for hostname in ("../../etc/passwd", "a b", "", "x;id", "host\n"):
			with self.subTest(hostname=hostname):
				self.assertEqual(name(hostname, STAMP), "health-host-20251021T101532.txt")

	def test_the_findings_are_part_of_the_saved_file(self) -> None:
		folder = self.folder()
		harness = self.prepare("fedora41")
		_, task = self.report(harness, "sections=services", f"save_dir={folder}")
		self.assertIn("WARN [services] failed unit NetworkManager-wait-online.service", Path(task.saved_path).read_text(encoding="utf-8"))


class ResultTests(HealthCase):
	DF_TABLE = (
		"Filesystem          Type  Size  Used Avail Use% Mounted on\n"
		"/dev/mapper/rl-root xfs    17G   14G  2.4G  85% /\n"
		"/dev/mapper/rl-var  xfs    20G   17G  2.8G  86% /var\n"
		"/dev/mapper/rl-home xfs    20G   19G  0.8G  95% /home\n"
		"/dev/mapper/rl-data xfs   100G   96G  4.0G  96% /data\n"
	)

	@staticmethod
	def rows(harness: Harness) -> dict[str, str]:
		assert harness.result is not None
		return {row.label: row.value for row in harness.result.rows}

	def titles(self, harness: Harness) -> list[str]:
		assert harness.result is not None
		return [section.title for section in harness.result.sections]

	def test_a_failure_makes_the_verdict_an_error_and_lists_the_findings(self) -> None:
		harness = self.prepare(overrides={DF: CommandResult(0, self.DF_TABLE)})
		self.assertEqual(self.report(harness, "sections=disks")[0], ExitCode.OK)
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.ERROR)
		self.assertTrue((harness.result.summary or "").endswith("\n1 critical, 2 warnings"), harness.result.summary)
		self.assertNotIn("Findings", self.rows(harness))
		findings = harness.result.sections[0]
		self.assertEqual(findings.title, "Findings", "the findings come first")
		self.assertEqual(ResultReview.repeats(harness.result), [])
		self.assertEqual(
			(findings.text or "").splitlines(),
			["WARN [disks] /var is 86% full (17G of 20G)", "WARN [disks] /home is 95% full (19G of 20G)", "FAIL [disks] /data is 96% full (96G of 100G)"],
		)

	def test_a_warning_alone_makes_the_verdict_a_warning(self) -> None:
		harness = self.prepare("fedora41")
		self.report(harness, "sections=services")
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.WARNING)
		self.assertRegex(harness.result.summary or "", r"\n1 warning$")

	def test_a_clean_report_is_a_success_with_one_section_per_report_section_in_order(self) -> None:
		harness = self.prepare()
		self.report(harness, "sections=load,memory")
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.SUCCESS)
		self.assertTrue((harness.result.summary or "").endswith("\n" + SectionReport.ALL_CLEAR), harness.result.summary)
		self.assertEqual(self.titles(harness), ["Findings", "Load and uptime", "Memory"])
		self.assertEqual(harness.result.sections[0].text, "none")
		reports = harness.result.sections[1:]
		self.assertTrue(all(section.monospace for section in reports))
		self.assertIn("Load average (1, 5, 15 min)", reports[0].text or "")
		self.assertEqual(list(self.rows(harness)), ["Host"])
		self.assertEqual(ResultReview.repeats(harness.result), [])

	def test_a_saved_report_adds_its_path_row(self) -> None:
		temp = tempfile.TemporaryDirectory(prefix="transitus-health-")
		self.addCleanup(temp.cleanup)
		harness = self.prepare()
		_, task = self.report(harness, "sections=load", f"save_dir={temp.name}")
		self.assertEqual(self.rows(harness)["Saved to"], str(task.saved_path))

	def test_each_section_reports_progress_ending_at_one(self) -> None:
		harness = self.prepare()
		self.report(harness, "sections=load,memory,time")
		steps = [(fraction, message) for fraction, message in harness.progress if message is not None and message.startswith("Section ")]
		self.assertEqual(steps, [(1 / 3, "Section 1 of 3: Load and uptime"), (2 / 3, "Section 2 of 3: Memory"), (1.0, "Section 3 of 3: Time and synchronisation")])


class SdkRunTests(HealthCase):
	def test_a_full_run_through_the_fake_sdk_client(self) -> None:
		table = FixtureSet.load("debian12", SLUG).install(CommandTable()).with_sudo_cached()
		ui = FakeUi().answer("confirm", True, True)
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("debian12", 1000))
		lines: list[str] = []
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=[], out=lines.append).run(self.task())
		self.assertEqual(code, ExitCode.OK, lines)
		self.assertLess(len(client.terminal.calls), 12)
		self.assertEqual([call.display for call in client.terminal.calls if call.mutates is not False], [])
		self.assertEqual(
			[
				method
				for method, _ in client.calls
				if method not in ("tabs.run_command", "tabs.list", "sessions.get", "run.info", "run.set_progress", "run.set_result", "ui.confirm")
			],
			[],
		)
		self.assertIn("Host debian12-app:", "\n".join(lines))
		self.assertIn("== Biggest disk consumers ==", "\n".join(lines))
		self.assertTrue(client.closed)
		client.vault.assert_absent("\n".join(lines) + repr(client.calls), "the run log or the SDK calls")
		ui.assert_all_used()


# endregion
