"""Tests of `linux/20-disk-cleanup.py`: the safety layer (allowlisted roots, symlink and `$HOME` checks), the kernel rules, the
dry run being pure, the checklist labels, the reclaimed bytes of the summary, the second run and the `find` expressions against a
real shell. The host is simulated by `HostSim` plus the authored fixtures in tests/fixtures/<distro>/disk-cleanup."""

# region Imports

# Python native packages
import ast
import os
import random
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import tomllib
import unittest
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Local packages
from transitus_sysadmin import Command, CommandResult, ExitCode, PrivilegeMode, RefusedError, ResultStatus
from transitus_sysadmin.testing import GIB, SCRIPT_ROOT, Answer, FixtureSet, Harness, InvalidAnswer, Invocation, ResultReview, ScriptLoader

from .test_script_lint import ScriptLint

# endregion

# region Globals

SLUG = "disk-cleanup"
DISTROS = ("rhel9", "fedora41", "debian12", "sles15")
LOGIN_HOME = "/home/alice"
# Roots that exist on every simulated host, and the ones that exist on one family only.
COMMON_ROOTS = frozenset({"/tmp", "/var/tmp", "/var/log", "/var/lib/systemd/coredump", f"{LOGIN_HOME}/.cache", f"{LOGIN_HOME}/.npm/_cacache", "/home/bob/.cache"})
FAMILY_ROOTS = {
	"rhel9": frozenset({"/var/cache/dnf"}),
	"fedora41": frozenset({"/var/cache/dnf", "/var/cache/libdnf5"}),
	"debian12": frozenset({"/var/cache/apt/archives", "/var/crash"}),
	"sles15": frozenset({"/var/cache/zypp"}),
}
PASSWD_ALL = "\n".join(
	[
		"root:x:0:0:root:/root:/bin/bash",
		"svc:x:999:999:service:/var/lib/svc:/sbin/nologin",
		f"alice:x:1000:1000:Alice:{LOGIN_HOME}:/bin/bash",
		"bob:x:1001:1001:Bob:/home/bob:/bin/bash",
		"carol:x:1002:1002:Carol:/home/carol:/bin/bash",
		"nobody:x:65534:65534:Kernel Overflow User:/nonexistent:/sbin/nologin",
	]
)
HOME_OWNERS = {LOGIN_HOME: "alice", "/home/bob": "bob", "/home/carol": "root"}
ALL_KEYS = ("temp", "package_caches", "journal", "rotated_logs", "kernels", "coredumps", "user_caches", "other_caches", "orphans")
# What the temp area deletes, in order, for the default ages.
TEMP_PROTECTED = (
	"!",
	"-path",
	"{r}/systemd-private-*",
	"!",
	"-path",
	"{r}/.X11-unix",
	"!",
	"-path",
	"{r}/.X11-unix/*",
	"!",
	"-path",
	"{r}/.ICE-unix",
	"!",
	"-path",
	"{r}/.ICE-unix/*",
)
FIXTURES: dict[str, FixtureSet] = {}
OFFERED: dict[str, tuple[str, ...]] = {}
GNU_FIND = bool(
	shutil.which("find")
	and shutil.which("sort")
	and shutil.which("awk")
	and shutil.which("sh")
	and subprocess.run(["find", "--version"], capture_output=True, text=True, check=False).stdout.startswith("find (GNU findutils)")
)

# endregion


# region Classes


class HostSim:
	"""The state of the simulated host: the cleaning commands flip it to `cleaned`, after which every measurement reads zero and `df`
	reports the free space after. Registered first in the command table, so it answers before the fixtures."""

	MUTATING = re.compile(
		r"^(find -P .* -delete|apt-get clean|apt-get autoclean|apt-get -y autoremove( --purge)?|(dnf5?|yum) clean all|(dnf5?|yum) -y autoremove"
		r"|(dnf5?|yum) remove -y .*|zypper -n clean --all|zypper -n purge-kernels|journalctl --vacuum-size=.*)$"
	)
	MEASURING = re.compile(r"^sh -c .* transitus-sh (find -P .* -printf '%s\\n'|/var/cache/\S+( /var/cache/\S+)*)$")
	PREVIEWS = re.compile(
		r"^(dnf5? remove --oldinstallonly .*--assumeno|dnf5? autoremove --assumeno|dnf repoquery --installonly .*|apt-get -s autoremove( --purge)?|zypper -n purge-kernels --dry-run)$"
	)

	def __init__(self, *, cleaned: bool = False, free_before: int = 10 * GIB, free_after: int | None = None) -> None:
		self.cleaned = cleaned
		self.free_before = free_before
		self.free_after = free_before if free_after is None else free_after
		self.applied: list[str] = []

	def __call__(self, invocation: Invocation) -> Answer | None:
		display = invocation.display
		if self.MUTATING.match(display):
			self.cleaned = True
			self.applied.append(display)
			return Answer(CommandResult(0, ""), mutates=True)
		if display == "df -B1 --output=avail /":
			return Answer(CommandResult(0, f"Avail\n{self.free_after if self.cleaned else self.free_before}\n"), mutates=False)
		if not self.cleaned:
			return None
		if self.MEASURING.match(display):
			return Answer(CommandResult(0, "0\n"), mutates=False)
		if display == "journalctl --disk-usage":
			return Answer(CommandResult(0, "Archived and active journals take up 0B in the file system.\n"), mutates=False)
		if self.PREVIEWS.match(display):
			return Answer(CommandResult(0, "Nothing to do.\n"), mutates=False)
		return None


class World:
	"""One simulated host: `HostSim`, which folders exist, where they really point, the passwd database and the lsof answer."""

	def __init__(self, distro: str, *, sim: HostSim | None = None) -> None:
		self.distro = distro
		self.sim = sim or HostSim()
		self.existing = set(COMMON_ROOTS | FAMILY_ROOTS[distro])
		self.links: dict[str, str] = {}
		self.passwd_login = f"alice:x:1000:1000:Alice:{LOGIN_HOME}:/bin/bash"
		self.passwd_all = PASSWD_ALL
		self.owners = dict(HOME_OWNERS)
		self.lsof_installed = True
		self.lsof_output = "nginx 912 2147483648\nmysqld 40 1048576\n"
		self.overrides: list[tuple[str, CommandResult, bool]] = []

	def install(self, harness: Harness) -> None:
		table = harness.table.with_sudo_cached()
		for pattern, result, mutates in self.overrides:
			table.add(pattern, result, mutates=mutates)
		table.add_handler(self.sim)
		table.add_exact("getent passwd alice", CommandResult(0, self.passwd_login + "\n"), mutates=False)
		table.add_exact("getent passwd", CommandResult(0, self.passwd_all + "\n"), mutates=False)
		table.add(r"^stat -c %U (/\S+)$", self.__owner, mutates=False)
		table.add(r"^stat -c '%U %n' ", self.__owners, mutates=False)
		table.add(r"^sh -c .*realpath -e", self.__realpath, mutates=False)
		table.add_exact(
			Command.sh('command -v "$1"', "lsof", mutates=False).display(),
			CommandResult(0 if self.lsof_installed else 1, "/usr/bin/lsof\n" if self.lsof_installed else ""),
			mutates=False,
		)
		table.add(r"^sh -c .*lsof -nP \+L1", CommandResult(0, self.lsof_output), mutates=False)
		table.add_exact(
			"coredumpctl list --no-pager",
			CommandResult(0, "TIME  PID UID GID SIG COREFILE EXE\nMon 2026-10-05 10:00:01 UTC 4242 1000 1000 SIGSEGV present /usr/bin/foo\n"),
			mutates=False,
		)
		table.add(r"^sh -c .*print r\[i\].* transitus-sh find", CommandResult(0, "1048576 /listed/big.bin\n4096 /listed/small\n"), mutates=False)
		if self.distro not in FIXTURES:
			FIXTURES[self.distro] = FixtureSet.load(self.distro, SLUG)
		FIXTURES[self.distro].install(table)

	def __owner(self, invocation: Invocation) -> CommandResult:
		home = invocation.words[-1]
		owner = self.owners.get(home)
		return CommandResult(0, f"{owner}\n") if owner else CommandResult(1, "stat: cannot statx: No such file or directory\n")

	def __owners(self, invocation: Invocation) -> CommandResult:
		lines = []
		for path in invocation.words[3:]:
			owner = self.owners.get(path.removesuffix("/.cache"))
			if owner:
				lines.append(f"{owner} {path}")
		return CommandResult(1 if len(lines) < len(invocation.words[3:]) else 0, "\n".join(lines) + "\n")

	def __realpath(self, invocation: Invocation) -> CommandResult:
		lines = []
		for root in invocation.words[4:]:
			target = self.links.get(root, root) if root in self.existing else ""
			lines.append(f"{root} {target}")
		return CommandResult(0, "\n".join(lines) + "\n")


@dataclass
class Result:
	code: ExitCode
	harness: Harness
	world: World

	@property
	def commands(self) -> list[str]:
		return [call.display for call in self.harness.remote.calls]

	@property
	def log(self) -> str:
		return "\n".join(self.harness.output)

	def after_checklist(self) -> list[str]:
		"""The commands that ran after the checklist dialog."""
		seen = False
		commands: list[str] = []
		for event in self.harness.log.events:
			if event.kind == "prompt" and event.dialog == "checklist":
				seen = True
			elif seen and event.kind == "run":
				commands.append(event.text)
		return commands

	def rows(self) -> tuple[Any, ...]:
		return next(prompt for prompt in self.harness.ui.prompts if prompt.dialog == "checklist").options

	def options(self) -> dict[str, str]:
		"""The areas the checklist lets the user tick."""
		return {option.value: option.label or "" for option in self.rows() if not option.disabled}

	def disabled(self) -> dict[str, str]:
		"""The greyed-out areas with the reason they show."""
		return {option.value: option.description or "" for option in self.rows() if option.disabled}


class DiskCleanupCase(unittest.TestCase):
	module: Any = None

	@classmethod
	def setUpClass(cls) -> None:
		cls.module = ScriptLoader.load(SLUG)

	def run_task(
		self,
		distro: str = "debian12",
		ticked: Sequence[str] | None = (),
		*,
		argv: Sequence[str] = (),
		confirm: bool | None = True,
		dismiss: bool = False,
		world: World | None = None,
	) -> Result:
		world = world or World(distro)
		harness = Harness(distro=distro, uid=1000)
		world.install(harness)
		if dismiss:
			harness.ui.answer("checklist", None)
		elif ticked is not None:
			harness.ui.answer("checklist", list(ticked))
		if confirm is not None:
			harness.ui.answer("confirm", confirm)
		code = harness.run(self.module.DiskCleanupTask(), argv)
		return Result(code, harness, world)

	def offered(self, distro: str) -> tuple[str, ...]:
		if distro not in OFFERED:
			options = self.run_task(distro, ()).options()
			OFFERED[distro] = tuple(key for key in ALL_KEYS if key in options)
		return OFFERED[distro]


class ChecklistTests(DiskCleanupCase):
	def test_labels_carry_the_measured_sizes_and_the_safe_defaults_are_ticked(self) -> None:
		result = self.run_task("rhel9", ())
		options = result.options()
		self.assertEqual(options["temp"], "Temp files (1.2 GiB)")
		self.assertEqual(options["package_caches"], "Package caches (700.0 MiB)")
		self.assertEqual(options["journal"], "Journal (1.2 GiB)")
		self.assertEqual(options["rotated_logs"], "Rotated logs (300.0 MiB)")
		self.assertEqual(options["coredumps"], "Core dumps (20.0 MiB)")
		self.assertEqual(options["user_caches"], "User caches (200.0 MiB)")
		self.assertEqual(options["other_caches"], "Other users' caches (100.0 MiB)")
		self.assertEqual(options["kernels"], "Old kernels (4 packages)")
		self.assertEqual(options["orphans"], "Orphan packages (2 packages)")
		checklist = next(prompt for prompt in result.harness.ui.prompts if prompt.dialog == "checklist")
		self.assertEqual({option.value for option in checklist.options if option.checked}, {"temp", "package_caches", "journal", "rotated_logs"})
		self.assertEqual(result.code, ExitCode.OK)

	def test_the_var_tmp_age_is_three_times_the_tmp_age_and_shown(self) -> None:
		result = self.run_task("rhel9", (), argv=["tmp_age_days=4"])
		checklist = next(prompt for prompt in result.harness.ui.prompts if prompt.dialog == "checklist")
		temp = next(option for option in checklist.options if option.value == "temp")
		self.assertIn("/tmp: unused for 4 days", temp.description or "")
		self.assertIn("/var/tmp: unused for 12 days", temp.description or "")

	def test_areas_that_do_not_apply_are_not_offered_and_the_dialog_says_why(self) -> None:
		result = self.run_task("sles15", ())
		self.assertNotIn("orphans", result.options())
		self.assertIn("zypper has no autoremove", result.disabled()["orphans"])
		self.assertIn("Old kernels", result.options().get("kernels", "Old kernels"))

	def test_a_greyed_out_area_cannot_be_ticked(self) -> None:
		with self.assertRaises(InvalidAnswer):
			self.run_task("sles15", ["temp", "orphans"])

	def test_suse_kernels_without_multiversion_are_not_offered(self) -> None:
		world = World("sles15")
		world.overrides.append((r"^grep -E .*multiversion", CommandResult(1, ""), False))
		result = self.run_task("sles15", (), world=world)
		self.assertNotIn("kernels", result.options())
		self.assertIn("multiversion kernels are not enabled in /etc/zypp/zypp.conf", result.disabled()["kernels"])
		self.assertFalse(any("purge-kernels" in command for command in result.commands))

	def test_a_closed_checklist_cancels_without_changes(self) -> None:
		result = self.run_task("debian12", dismiss=True, confirm=None)
		self.assertEqual(result.code, ExitCode.OK)
		self.assertEqual(result.world.sim.applied, [])

	def test_every_distro_offers_the_same_core_areas(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				offered = self.offered(distro)
				self.assertTrue({"temp", "package_caches", "journal", "rotated_logs", "coredumps", "user_caches", "other_caches", "kernels"} <= set(offered), offered)
				self.assertEqual("orphans" in offered, distro != "sles15")


class DryRunTests(DiskCleanupCase):
	def test_the_preview_issues_no_mutating_command_and_dry_run_only_stops_there(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				ticked = [key for key in ALL_KEYS if key in self.offered(distro)]
				result = self.run_task(distro, ticked, argv=["dry_run_only=true"], confirm=None)
				self.assertEqual(result.code, ExitCode.OK, result.log)
				result.harness.log.assert_pure_before_confirm()
				self.assertEqual(result.harness.log.prompts("confirm"), [])
				self.assertEqual(result.world.sim.applied, [])
				self.assertTrue(all(call.mutates is False for call in result.harness.remote.calls), [call.display for call in result.harness.remote.calls if call.mutates])
				self.assertIn("dry run only, nothing was changed", result.log)

	def test_the_plan_names_the_exact_deletions_and_lists_the_candidates(self) -> None:
		result = self.run_task("rhel9", ["temp", "rotated_logs"], argv=["dry_run_only=true"], confirm=None)
		self.assertIn("Temp files: find -P /tmp -xdev -mindepth 1 -type f -atime +10 -mtime +10", result.log)
		self.assertIn("-delete", result.log)
		self.assertIn("Rotated logs: find -P /var/log -xdev -type f", result.log)
		self.assertIn("-- dry run of Temp files:", result.log)
		self.assertIn("1048576 /listed/big.bin", result.log)

	def test_declining_the_confirmation_applies_nothing(self) -> None:
		result = self.run_task("debian12", ["temp", "package_caches", "kernels"], confirm=False)
		self.assertEqual(result.code, ExitCode.DECLINED)
		result.harness.log.assert_nothing_applied_after_decline()
		self.assertEqual(result.world.sim.applied, [])
		self.assertIn("declined, nothing was changed", result.log)

	def test_the_confirmation_carries_the_danger_flag(self) -> None:
		result = self.run_task("debian12", ["temp"])
		confirm = next(prompt for prompt in result.harness.ui.prompts if prompt.dialog == "confirm")
		self.assertTrue(confirm.danger)

	def test_unticked_areas_never_appear_in_a_later_command(self) -> None:
		result = self.run_task("debian12", ["journal"])
		later = " | ".join(result.after_checklist())
		for word in ("find", "/tmp", "/var/log", "apt-get", "du ", "/home", "dpkg"):
			self.assertNotIn(word, later)
		self.assertIn("journalctl --vacuum-size=200M --vacuum-time=2weeks", result.world.sim.applied)

	def test_an_empty_selection_changes_nothing_and_asks_nothing_more(self) -> None:
		result = self.run_task("rhel9", [], confirm=None)
		self.assertEqual(result.code, ExitCode.OK)
		self.assertEqual(result.harness.log.prompts("confirm"), [])
		self.assertEqual(result.world.sim.applied, [])
		self.assertIn("nothing to do", result.log)

	def test_the_packages_a_removal_would_take_are_listed_in_the_plan(self) -> None:
		result = self.run_task("debian12", ["kernels"], argv=["dry_run_only=true"], confirm=None)
		self.assertIn("Old kernels would remove 2 packages: linux-headers-6.1.0-16-amd64, linux-image-6.1.0-16-amd64", result.log)


class CommandCountTests(DiskCleanupCase):
	"""The commands typed before the checklist: the host is read in two batches, the allowlisted folders are resolved once, and the
	dialog carries the steps, not the commands."""

	def before_checklist(self, distro: str) -> list[str]:
		result = self.run_task(distro, ())
		commands: list[str] = []
		for event in result.harness.log.events:
			if event.kind == "prompt" and event.dialog == "checklist":
				break
			if event.kind == "run":
				commands.append(event.text)
		return commands

	def test_the_reads_before_the_checklist_are_batched(self) -> None:
		commands = self.before_checklist("rhel9")
		self.assertEqual(len([command for command in commands if "transitus-batch" in command]), 2, "\n".join(commands))
		self.assertEqual(len([command for command in commands if "/tmp /var/tmp /var/cache/dnf" in command]), 1, "the fixed folders are resolved once")
		self.assertLessEqual(len(commands), 20, "\n".join(commands))

	def test_the_confirmation_dialog_holds_steps_only(self) -> None:
		result = self.run_task("rhel9", ["temp", "rotated_logs"])
		(dialog,) = [prompt.text for prompt in result.harness.ui.prompts if prompt.dialog == "confirm"]
		self.assertNotIn("find -P", dialog)
		self.assertEqual(dialog.splitlines()[0], "Planned changes:")
		self.assertLessEqual(len(dialog.splitlines()), 4, dialog)


class ApplyTests(DiskCleanupCase):
	def test_the_temp_area_deletes_files_first_then_empty_folders_per_root(self) -> None:
		result = self.run_task("rhel9", ["temp"])
		self.assertEqual(result.code, ExitCode.OK)
		expected = []
		for root, days in (("/tmp", 10), ("/var/tmp", 30)):
			protected = [word.format(r=root) for word in TEMP_PROTECTED]
			age = ["-mtime", f"+{days}"]
			expected.append(["find", "-P", root, "-xdev", "-mindepth", "1", "-type", "f", "-atime", f"+{days}", *age, *protected, "-delete"])
			expected.append(["find", "-P", root, "-xdev", "-mindepth", "1", "-type", "d", "-empty", *age, *protected, "-delete"])
		self.assertEqual([shlex.split(command) for command in result.world.sim.applied], expected)

	def test_every_cleaning_command_of_every_distro(self) -> None:
		expected = {
			"rhel9": [
				"dnf clean all",
				"dnf remove -y kernel-0:5.14.0-284.el9.x86_64 kernel-core-0:5.14.0-284.el9.x86_64 kernel-modules-0:5.14.0-284.el9.x86_64 kernel-modules-core-0:5.14.0-284.el9.x86_64",
				"dnf -y autoremove",
			],
			"fedora41": ["dnf5 clean all", "dnf5 remove -y --oldinstallonly --limit=2", "dnf5 -y autoremove"],
			"debian12": ["apt-get clean", "apt-get autoclean", "apt-get -y autoremove --purge"],
			"sles15": ["zypper -n clean --all", "zypper -n purge-kernels"],
		}
		for distro, packages in expected.items():
			with self.subTest(distro=distro):
				ticked = [key for key in ALL_KEYS if key in self.offered(distro)]
				result = self.run_task(distro, ticked)
				self.assertEqual(result.code, ExitCode.OK, result.log)
				applied = result.world.sim.applied
				self.assertEqual([command for command in applied if not command.startswith(("find", "journalctl"))], packages)
				self.assertEqual([command for command in applied if command.startswith("journalctl")], ["journalctl --vacuum-size=200M --vacuum-time=2weeks"])
				self.assertTrue(any(command.startswith("find -P /var/log ") for command in applied))
				self.assertTrue(any(command.startswith("find -P /var/lib/systemd/coredump") for command in applied))

	def test_debian_kernels_and_orphans_together_run_one_autoremove_purge(self) -> None:
		result = self.run_task("debian12", ["kernels", "orphans"])
		self.assertEqual(result.code, ExitCode.OK, result.log)
		self.assertEqual(result.world.sim.applied, ["apt-get -y autoremove --purge"])
		self.assertIn("same `apt-get autoremove --purge`", result.log)

	def test_debian_orphans_alone_run_autoremove_without_purge(self) -> None:
		result = self.run_task("debian12", ["orphans"])
		self.assertEqual(result.world.sim.applied, ["apt-get -y autoremove"])

	def test_the_user_caches_run_as_the_login_user_and_the_rest_as_root(self) -> None:
		result = self.run_task("rhel9", ["user_caches", "other_caches", "rotated_logs"])
		modes = {call.display.split(" -xdev")[0]: call.mode for call in result.harness.remote.calls if call.display.startswith("find -P") and call.mutates}
		self.assertEqual(modes[f"find -P {LOGIN_HOME}/.cache {LOGIN_HOME}/.npm/_cacache"], PrivilegeMode.NONE)
		self.assertEqual(modes["find -P /home/bob/.cache"], PrivilegeMode.SUDO_CACHED)
		self.assertEqual(modes["find -P /var/log"], PrivilegeMode.SUDO_CACHED)

	def test_user_cache_deletions_cover_files_links_and_empty_folders(self) -> None:
		result = self.run_task("rhel9", ["user_caches"])
		self.assertEqual(
			[shlex.split(command) for command in result.world.sim.applied],
			[
				[
					"find",
					"-P",
					f"{LOGIN_HOME}/.cache",
					f"{LOGIN_HOME}/.npm/_cacache",
					"-xdev",
					"-mindepth",
					"1",
					"(",
					"-type",
					"f",
					"-o",
					"-type",
					"l",
					")",
					"-mtime",
					"+30",
					"-delete",
				],
				["find", "-P", f"{LOGIN_HOME}/.cache", f"{LOGIN_HOME}/.npm/_cacache", "-xdev", "-mindepth", "1", "-type", "d", "-empty", "-mtime", "+30", "-delete"],
			],
		)

	def test_other_users_caches_only_cover_users_with_their_own_cache_folder(self) -> None:
		result = self.run_task("rhel9", ["other_caches"])
		deletes = [command for command in result.world.sim.applied if command.endswith("-delete")]
		self.assertTrue(all("/home/bob/.cache" in command for command in deletes))
		touching = " ".join(command for command in result.commands if "find" in shlex.split(command) or "realpath" in command)
		for name in ("carol", "svc", "nobody", "/root"):
			self.assertNotIn(name, touching)
		self.assertNotIn("/home/alice/.cache /home/bob", touching)

	def test_a_failing_command_stops_the_run_at_that_area(self) -> None:
		world = World("rhel9")
		world.overrides.append((r"^dnf clean all$", CommandResult(1, "Error: repository metadata is locked"), True))
		world.sim.cleaned = False
		result = self.run_task("rhel9", ["temp", "package_caches", "journal"], world=world)
		self.assertEqual(result.code, ExitCode.FAILED)
		self.assertFalse(any(command.startswith("journalctl --vacuum") for command in result.commands))
		self.assertIn("Error: repository metadata is locked", result.log)

	def test_the_journal_limits_reach_the_command(self) -> None:
		result = self.run_task("debian12", ["journal"], argv=["journal_keep=500M", "journal_time=3days"])
		self.assertEqual(result.world.sim.applied, ["journalctl --vacuum-size=500M --vacuum-time=3days"])

	def test_a_journal_already_within_the_limit_is_skipped(self) -> None:
		result = self.run_task("debian12", ["journal"], argv=["journal_keep=2G"], confirm=None)
		self.assertEqual(result.code, ExitCode.OK)
		self.assertEqual(result.world.sim.applied, [])
		self.assertIn("nothing to do", result.log)


class SummaryTests(DiskCleanupCase):
	def test_the_reclaimed_bytes_equal_the_df_delta(self) -> None:
		world = World("debian12", sim=HostSim(free_before=10 * GIB, free_after=10 * GIB + 1_610_612_736))
		result = self.run_task("debian12", ["temp", "journal", "package_caches"], world=world)
		self.assertEqual(result.code, ExitCode.OK, result.log)
		self.assertIn("Free space on /: 10.0 GiB before, 11.5 GiB after, 1.5 GiB reclaimed", result.log)
		self.assertRegex(result.log, r"Temp files\s+1\.2 GiB\s+0 B\s+1\.2 GiB")
		self.assertRegex(result.log, r"Package caches\s+700\.0 MiB\s+0 B\s+700\.0 MiB")

	def test_deleted_but_open_files_are_reported_with_their_holders(self) -> None:
		result = self.run_task("debian12", ["temp"])
		self.assertIn("held by deleted files that processes still have open", result.log)
		self.assertIn("nginx (pid 912) holds 2.0 GiB", result.log)
		self.assertIn("Next: restart the process: nginx (pid 912)", result.log)

	def test_a_host_without_lsof_skips_the_report(self) -> None:
		world = World("debian12")
		world.lsof_installed = False
		result = self.run_task("debian12", ["temp"], world=world)
		self.assertEqual(result.code, ExitCode.OK)
		self.assertFalse(any("lsof -nP" in command for command in result.commands))
		self.assertNotIn("held by deleted files", result.log)

	def test_the_second_run_on_the_post_state_is_all_skipped(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				ticked = [key for key in ALL_KEYS if key in self.offered(distro)]
				result = self.run_task(distro, ticked, confirm=None, world=World(distro, sim=HostSim(cleaned=True)))
				self.assertEqual(result.code, ExitCode.OK, result.log)
				self.assertIn("Outcome: nothing to do", result.log)
				self.assertEqual(result.world.sim.applied, [])
				self.assertEqual(len(re.findall(r"\bskipped\b", result.log)), len(ticked) - (1 if distro == "debian12" else 0), result.log)
				self.assertNotIn("applied", result.log.split("== Summary")[1])


class ResultTests(DiskCleanupCase):
	def test_an_applied_run_reports_the_free_space_and_the_per_area_table(self) -> None:
		world = World("debian12", sim=HostSim(free_before=10 * GIB, free_after=10 * GIB + 1_610_612_736))
		result = self.run_task("debian12", ["temp", "journal", "package_caches"], world=world)
		self.assertEqual(result.code, ExitCode.OK, result.log)
		assert result.harness.result is not None
		rows = {row.label: row.value for row in result.harness.result.rows}
		self.assertEqual(list(rows), ["Host", "Changes applied", "Reclaimed", "Free space on /"])
		self.assertEqual((rows["Reclaimed"], rows["Free space on /"], rows["Changes applied"]), ("1.5 GiB", "10.0 GiB -> 11.5 GiB", "3 of 3"))
		self.assertEqual(result.harness.result.sections[0].title, "Reclaimed per area", "the table comes first")
		self.assertEqual(ResultReview.repeats(result.harness.result), [])
		section = result.harness.result.sections[0]
		self.assertTrue(section.monospace)
		lines = (section.text or "").splitlines()
		self.assertRegex(lines[0], r"Area\s+Before\s+After\s+Reclaimed")
		self.assertRegex(section.text or "", r"Temp files\s+1\.2 GiB\s+0 B\s+1\.2 GiB")
		result.harness.assert_no_secret_leaks()

	def test_a_declined_run_reports_information_and_no_reclaimed_row(self) -> None:
		result = self.run_task("debian12", ["temp"], confirm=False)
		assert result.harness.result is not None
		self.assertEqual(result.harness.result.status, ResultStatus.INFO)
		self.assertNotIn("Reclaimed", {row.label for row in result.harness.result.rows})

	def test_measuring_reports_each_area_with_a_rising_fraction_that_ends_at_one(self) -> None:
		result = self.run_task("debian12", ["temp"])
		measuring = [(fraction, message) for fraction, message in result.harness.progress if message is not None and message.startswith("Measuring ")]
		total = len(measuring)
		self.assertGreater(total, 1)
		self.assertEqual([fraction for fraction, _ in measuring], [(index + 1) / total for index in range(total)])
		self.assertTrue(all(message.endswith(f"({index + 1} of {total})") for index, (_, message) in enumerate(measuring) if message is not None))
		self.assertEqual(measuring[-1][0], 1.0)
		messages = [message for _, message in result.harness.progress]
		self.assertLess(messages.index(measuring[-1][1] or ""), messages.index("Re-measuring the cleaned areas"))


class SafetyTests(DiskCleanupCase):
	def test_roots_outside_the_allowlist_are_refused_before_any_command(self) -> None:
		policy = self.module.RootPolicy()
		for root in ("/", "/usr", "/etc", "/home", "/boot", "/var", "/root", "/home/alice", "/home/alice/.cache", "/var/log/..", "/tmp/../etc", "/tmp/", "/var/lib", "relative"):
			with self.subTest(root=root), self.assertRaises(RefusedError):
				policy.check(root)
		for root in ("/tmp", "/var/tmp", "/var/log", "/var/cache/dnf", "/var/crash"):
			self.assertEqual(policy.check(root), root)

	def test_home_cache_roots_become_cleanable_only_for_a_valid_home(self) -> None:
		policy = self.module.RootPolicy()
		roots = policy.allow_home(LOGIN_HOME, "alice")
		self.assertEqual(roots, [f"{LOGIN_HOME}/.cache", f"{LOGIN_HOME}/.npm/_cacache", f"{LOGIN_HOME}/.local/share/Trash"])
		self.assertEqual(policy.check(f"{LOGIN_HOME}/.cache"), f"{LOGIN_HOME}/.cache")
		with self.assertRaises(RefusedError):
			policy.check(f"{LOGIN_HOME}/.ssh")
		for home in ("/", "/usr", "/etc", "/home", "/boot", "/var/lib/svc", "home/alice", "/home/../etc", "/home/a b", "/home/alice/x/y"):
			with self.subTest(home=home), self.assertRaises(RefusedError):
				self.module.RootPolicy().allow_home(home, "alice")
		self.assertEqual(self.module.RootPolicy().allow_home("/root", "root")[0], "/root/.cache")

	def test_a_root_that_resolves_through_a_symlink_is_left_alone(self) -> None:
		world = World("debian12")
		world.links["/var/tmp"] = "/etc"
		result = self.run_task("debian12", ["temp"], world=world)
		self.assertEqual(result.code, ExitCode.OK, result.log)
		touching = [command for command in result.commands if "/var/tmp" in command and "realpath" not in command]
		self.assertEqual(touching, [])
		self.assertIn("/var/tmp resolves to /etc, so it is left alone", result.log)
		self.assertTrue(any(command.startswith("find -P /tmp ") for command in result.world.sim.applied))

	def test_when_every_temp_root_is_a_symlink_the_area_is_not_offered(self) -> None:
		world = World("debian12")
		world.links.update({"/tmp": "/", "/var/tmp": "/var"})
		result = self.run_task("debian12", ["journal"], world=world)
		self.assertNotIn("temp", result.options())
		self.assertFalse(any(command.startswith(("find -P /tmp", "find -P /var/tmp")) for command in result.commands))

	def test_a_hostile_home_folder_is_refused(self) -> None:
		for entry in (
			"alice:x:1000:1000:Alice:home/alice:/bin/bash",
			"alice:x:1000:1000:Alice:/:/bin/bash",
			"alice:x:1000:1000:Alice:/etc:/bin/bash",
			"alice:x:1000:1000:Alice:/home:/bin/bash",
			"alice:x:1000:1000:Alice:/home/../etc:/bin/bash",
			"alice:x:1000:1000:Alice:/var/lib/alice:/bin/bash",
			"alice:x:1000:1000:Alice:/home/al ice:/bin/bash",
		):
			with self.subTest(entry=entry):
				world = World("debian12")
				world.passwd_login = entry
				result = self.run_task("debian12", ["temp"], world=world)
				self.assertNotIn("user_caches", result.options())
				self.assertIn("User caches is not offered", result.log)
				self.assertFalse(any(command.startswith("find -P") and "alice" in command or command.startswith("stat -c %U") for command in result.commands), result.commands)

	def test_a_home_folder_owned_by_another_user_is_refused(self) -> None:
		world = World("debian12")
		world.owners[LOGIN_HOME] = "mallory"
		result = self.run_task("debian12", ["temp"], world=world)
		self.assertNotIn("user_caches", result.options())
		self.assertIn(f"refused: {LOGIN_HOME} is not owned by alice", result.log)
		self.assertFalse(any(command.startswith("find -P") and LOGIN_HOME in command for command in result.commands))

	def test_hostile_journal_limits_are_refused_before_anything_is_measured(self) -> None:
		for argument in ("journal_keep=200M;reboot", "journal_keep=$(reboot)", "journal_keep=-1", "journal_keep=1 G", "journal_keep=../etc"):
			with self.subTest(argument=argument):
				result = self.run_task("debian12", None, argv=[argument], confirm=None)
				self.assertEqual(result.code, ExitCode.REFUSED)
				self.assertFalse(any(command.startswith(("find", "journalctl", "du")) for command in result.commands))
		for argument in (
			"journal_time=2weeks;reboot",
			"journal_time=-1days",
			"journal_time=2 weeks",
			"journal_time=weeks",
			"journal_time=2fortnights",
			"journal_time=$(reboot)",
			"journal_time=2weeks&&reboot",
		):
			with self.subTest(argument=argument):
				result = self.run_task("debian12", None, argv=[argument], confirm=None)
				self.assertEqual(result.code, ExitCode.REFUSED)
				self.assertIn("journal_time", result.log)
				self.assertFalse(any(command.startswith(("find", "journalctl", "du", "df")) for command in result.commands))

	def test_the_journal_limit_errors_quote_the_accepted_forms(self) -> None:
		for argument, expected in (
			("journal_keep=1 G", "parameter `journal_keep`: expected a number with an optional unit (B, K"),
			("journal_keep=5X", "kB, MB, GB, TB, PB), such as 500M or 1.5G"),
			("journal_time=2fortnights", "parameter `journal_time`: expected a number and one of s, m, h, days, weeks, months, years, such as 2weeks"),
		):
			with self.subTest(argument=argument):
				result = self.run_task("debian12", None, argv=[argument], confirm=None)
				self.assertEqual(result.code, ExitCode.REFUSED)
				self.assertIn(expected, result.log)

	def test_out_of_range_numbers_are_refused(self) -> None:
		for argument in ("kernels_keep=1", "kernels_keep=0", "tmp_age_days=0", "log_age_days=-3", "tmp_age_days=ten"):
			with self.subTest(argument=argument):
				self.assertEqual(self.run_task("debian12", None, argv=[argument], confirm=None).code, ExitCode.REFUSED)

	def test_no_command_uses_rm_or_exec_and_every_find_is_confined(self) -> None:
		for distro in DISTROS:
			ticked = [key for key in ALL_KEYS if key in self.offered(distro)]
			result = self.run_task(distro, ticked)
			for command in result.commands:
				words = shlex.split(command)
				self.assertNotIn("rm", words, command)
				self.assertNotIn("-exec", words, command)
				self.assertNotIn("-execdir", words, command)
				self.assertIsNone(re.search(r"(^|[\s;|&])rm(\s|$)", command), command)
				if "find" in words:
					position = words.index("find")
					self.assertEqual(words[position + 1], "-P", command)
					self.assertIn("-xdev", words[position:], command)


class KernelTests(DiskCleanupCase):
	def test_the_running_kernel_is_never_in_a_removal_list(self) -> None:
		cases = {
			"rhel9": (r"^dnf repoquery --installonly", "kernel-core-0:5.14.0-284.el9.x86_64\nkernel-core-0:5.14.0-427.el9.x86_64\nkernel-modules-0:5.14.0-427.el9.x86_64\n"),
			"fedora41": (
				r"^dnf5 remove --oldinstallonly",
				"Removing:\n kernel-core x86_64 6.10.12-200.fc40 <unknown> 71.0 MiB\n kernel-core x86_64 6.11.4-301.fc41 <unknown> 71.0 MiB\n\nTransaction Summary:\n",
			),
			"debian12": (r"^apt-get -s autoremove --purge$", "Purg linux-image-6.1.0-16-amd64 [6.1.67-1]\nPurg linux-image-6.1.0-18-amd64 [6.1.76-1]\n"),
			"sles15": (
				r"^zypper -n purge-kernels --dry-run$",
				"The following 2 packages are going to be REMOVED:\n  kernel-default-6.4.0-150600.23.14.1 kernel-default-6.4.0-150600.23.25.1\n\n",
			),
		}
		for distro, (pattern, output) in cases.items():
			with self.subTest(distro=distro):
				world = World(distro)
				world.overrides.append((pattern, CommandResult(0, output), False))
				result = self.run_task(distro, ["kernels"] if distro == "rhel9" and "repoquery" in pattern else [], world=world)
				if distro == "rhel9":
					# dnf 4 removes by name, so the running kernel is filtered out of the list and the rest goes.
					self.assertEqual(result.world.sim.applied, ["dnf remove -y kernel-core-0:5.14.0-284.el9.x86_64"])
				else:
					# The other managers decide themselves; a list that names the running kernel is refused.
					self.assertNotIn("kernels", result.options())
					self.assertIn("it would remove the running kernel", result.log)
					self.assertEqual(result.world.sim.applied, [])

	def test_a_result_that_leaves_fewer_than_two_kernels_is_refused(self) -> None:
		cases = {
			"rhel9": (r"^rpm -q --qf", "5.14.0-284.el9.x86_64\n5.14.0-427.el9.x86_64\n"),
			"fedora41": (r"^rpm -q --qf", "6.10.12-200.fc40.x86_64\n6.11.4-301.fc41.x86_64\n"),
			"debian12": (r"^dpkg-query -W", "ii  linux-image-6.1.0-16-amd64\nii  linux-image-6.1.0-18-amd64\n"),
			"sles15": (r"^rpm -q --qf", "6.4.0-150600.23.14.1\n6.4.0-150600.23.25.1\n"),
		}
		for distro, (pattern, installed) in cases.items():
			with self.subTest(distro=distro):
				world = World(distro)
				world.overrides.append((pattern, CommandResult(0, installed), False))
				result = self.run_task(distro, ["kernels"] if distro == "rhel9" and "repoquery" in pattern else [], world=world)
				self.assertNotIn("kernels", result.options())
				self.assertIn("fewer than the 2 to keep", result.log)
				self.assertEqual(result.world.sim.applied, [])

	def test_kernels_keep_raises_the_number_that_must_stay(self) -> None:
		result = self.run_task("debian12", [], argv=["kernels_keep=3"])
		self.assertNotIn("kernels", result.options())
		self.assertIn("fewer than the 3 to keep", result.log)

	def test_a_package_name_that_reads_as_an_option_is_refused(self) -> None:
		world = World("rhel9")
		world.overrides.append((r"^dnf repoquery --installonly", CommandResult(0, "-y-0:1.0-1.el9.x86_64\n"), False))
		result = self.run_task("rhel9", [], world=world)
		self.assertNotIn("kernels", result.options())
		self.assertIn("failed the name check", result.log)

	def test_an_orphan_list_that_removes_the_running_kernel_is_refused(self) -> None:
		world = World("debian12")
		world.overrides.append((r"^apt-get -s autoremove$", CommandResult(0, "Remv linux-image-6.1.0-18-amd64 [6.1.76-1]\n"), False))
		result = self.run_task("debian12", [], world=world)
		self.assertNotIn("orphans", result.options())
		self.assertIn("it would remove the running kernel", result.log)

	def test_long_package_names_keep_every_checklist_row_within_the_host_limit(self) -> None:
		ids = [f"6.1.0-{number}-" + "long" * 8 + "-amd64" for number in range(10, 16)]
		installed = "".join(f"ii  linux-image-{kernel}\n" for kernel in [*ids, "6.1.0-18-amd64", "6.1.0-17-amd64"])
		kernel_names = [f"linux-image-{kernel}" for kernel in ids]
		orphan_names = ["lib" + "orphan" * 6 + f"-{number}" for number in range(8)]
		world = World("debian12")
		world.overrides.append((r"^dpkg-query -W", CommandResult(0, installed), False))
		world.overrides.append((r"^apt-get -s autoremove --purge$", CommandResult(0, "".join(f"Purg {name} [1.0-1]\n" for name in kernel_names)), False))
		world.overrides.append((r"^apt-get -s autoremove$", CommandResult(0, "".join(f"Remv {name} [1.0-1]\n" for name in orphan_names)), False))
		result = self.run_task("debian12", ["kernels"], world=world)
		self.assertEqual(result.code, ExitCode.OK, result.log)
		by_key = {row.value: row for row in result.rows()}
		self.assertIn("kernels", result.options())
		self.assertIn("orphans", result.options())
		self.assertIn("6 packages: ", by_key["kernels"].description)
		self.assertIn(" more", by_key["kernels"].description)
		self.assertIn("8 packages: ", by_key["orphans"].description)
		for row in result.rows():
			for text in (row.value, row.label, row.description):
				self.assertLessEqual(len(text or ""), 200, row.value)
		dialog = "\n".join(prompt.text for prompt in result.harness.ui.prompts if prompt.dialog == "confirm")
		for name in kernel_names:
			self.assertIn(name, dialog)
		self.assertIn("apt-get autoremove --purge removes every unused package", dialog)

	def test_the_kernel_guard_rules(self) -> None:
		guard = self.module.KernelGuard("6.1-c", ["6.1-a", "6.1-b", "6.1-c"], 2)
		self.assertIsNone(guard.problem([]))
		self.assertIsNone(guard.problem(["6.1-a"]))
		self.assertIn("running kernel", guard.problem(["6.1-c"]))
		self.assertIn("fewer than the 2", guard.problem(["6.1-a", "6.1-b"]))
		self.assertIsNone(self.module.KernelGuard("x", ["y"], 2).problem([]))

	def test_the_output_parsers(self) -> None:
		removal_class = self.module.Removal
		dnf = removal_class.from_dnf(
			"Removing:\n kernel-core x86_64 5.14.0-1.el9 @baseos 1 M\nRemoving dependent packages:\n foo noarch 1-1 @x 1 k\n\nTransaction Summary\n bar x86_64 1-1 @x 1 k\n"
		)
		self.assertEqual((dnf.packages, dnf.kernels), (("kernel-core-5.14.0-1.el9.x86_64", "foo-1-1.noarch"), ("5.14.0-1.el9.x86_64",)))
		apt = removal_class.from_apt(
			"The following packages will be REMOVED:\nPurg linux-image-6.1.0-16-amd64 [x]\nRemv linux-image-unsigned-6.8.0-1-generic [y]\nRemv libfoo [z]\n"
		)
		self.assertEqual((apt.packages, apt.kernels), (("linux-image-6.1.0-16-amd64", "linux-image-unsigned-6.8.0-1-generic", "libfoo"), ("6.1.0-16-amd64", "6.8.0-1-generic")))
		suse = removal_class.from_zypper("The following 2 packages are going to be REMOVED:\n  kernel-default-6.4.0-150600.23.14.1 kernel-default-extra-6.4.0-150600.23.14.1\n\nx")
		self.assertEqual(suse.kernels, ("6.4.0-150600.23.14-default",))
		self.assertEqual(removal_class.from_repoquery("kernel-core-0:1.0-1.el9.x86_64\nnot a package\n", "1.0-1.el9.x86_64"), removal_class((), (), ()))


class StaticChecksTests(unittest.TestCase):
	SCRIPT = SCRIPT_ROOT / "20-disk-cleanup.py"

	def test_the_script_passes_the_lint(self) -> None:
		self.assertEqual(ScriptLint().check_path(self.SCRIPT), [])

	def test_no_string_in_the_script_builds_an_rm_or_an_exec(self) -> None:
		tree = ast.parse(self.SCRIPT.read_text(encoding="utf-8"))
		for node in ast.walk(tree):
			if isinstance(node, ast.Constant) and isinstance(node.value, str):
				self.assertIsNone(re.search(r"(^|[\s;|&])rm(\s|$)|-exec|-execdir", node.value), node.value)

	def test_the_declared_parameters_match_the_parser_specs(self) -> None:
		source = self.SCRIPT.read_text(encoding="utf-8")
		block = ScriptLint.block(source, "transitus:parameters")
		self.assertIsNotNone(block)
		declared = tomllib.loads(block or "")
		self.assertEqual(declared["ask"], "missing")
		names = {parameter["name"] for parameter in declared["parameter"]}
		module = ScriptLoader.load(SLUG)
		specs = {spec.name for spec in module.DiskCleanupTask().parameter_spec()}
		self.assertEqual(names, specs | {"dry_run_only"})
		self.assertTrue(all("default" in parameter for parameter in declared["parameter"]))

	def test_the_description_names_every_area_of_the_docs_and_the_journal_labels_carry_an_example(self) -> None:
		block = ScriptLint.block(self.SCRIPT.read_text(encoding="utf-8"), "transitus:parameters")
		declared = tomllib.loads(block or "")
		for area in ("temp files", "package caches", "the journal", "rotated logs", "old kernels", "core dumps", "caches", "orphan packages"):
			self.assertIn(area, declared["description"])
		labels = {parameter["name"]: parameter["label"] for parameter in declared["parameter"]}
		self.assertIn("500M", labels["journal_keep"])
		self.assertIn("2weeks", labels["journal_time"])

	def test_the_script_declares_a_mutating_task_that_needs_root_to_probe(self) -> None:
		task = ScriptLoader.load(SLUG).DiskCleanupTask()
		self.assertTrue(task.mutating)
		self.assertTrue(task.probe_needs_root)

	def test_every_distro_has_authored_fixtures(self) -> None:
		for distro in DISTROS:
			fixtures = FixtureSet.load(distro, SLUG)
			self.assertGreaterEqual(len(fixtures.fixtures), 10, distro)
			self.assertEqual({fixture.source for fixture in fixtures.fixtures}, {"authored"})


@unittest.skipUnless(GNU_FIND, "needs GNU find, sort, awk and a POSIX shell")
class FindShellTests(unittest.TestCase):
	"""The `find` expressions of the script run by a real shell on a throwaway tree: the preview lists what the apply step deletes."""

	DAY = 86400

	def setUp(self) -> None:
		self.module = ScriptLoader.load(SLUG)
		self.work = Path(tempfile.mkdtemp(prefix="tc-"))
		self.addCleanup(shutil.rmtree, self.work, True)
		self.now = time.time()

	def make(self, relative: str, *, age: int = 0, size: int = 0, folder: bool = False) -> Path:
		path = self.work / relative
		if folder:
			path.mkdir(parents=True, exist_ok=True)
		else:
			path.parent.mkdir(parents=True, exist_ok=True)
			path.write_bytes(b"x" * size)
		stamp = self.now - age * self.DAY
		os.utime(path, (stamp, stamp))
		return path

	def run_command(self, command: Command) -> str:
		done = subprocess.run(["sh", "-c", command.render(PrivilegeMode.ROOT)], capture_output=True, text=True, encoding="utf-8", timeout=30, check=False)
		return done.stdout

	def listed(self, command: Command) -> set[str]:
		return {line.split(" ", 1)[1] for line in self.run_command(command).splitlines() if " " in line and line.split(" ", 1)[0].isdigit()}

	def remaining(self) -> set[str]:
		return {str(path.relative_to(self.work)) for path in self.work.rglob("*")}

	def test_the_temp_expressions_delete_old_files_and_empty_folders_but_not_the_protected_ones(self) -> None:
		self.make("old.txt", age=20, size=100)
		self.make("fresh.txt", age=0, size=50)
		recent_read = self.make("read-recently.txt", age=20, size=30)
		os.utime(recent_read, (self.now, self.now - 20 * self.DAY))
		self.make("systemd-private-abc/tmp/old.txt", age=20, size=10)
		self.make(".X11-unix", age=20, folder=True)
		self.make(".ICE-unix", age=20, folder=True)
		self.make("empty-old", age=20, folder=True)
		self.make("empty-new", age=0, folder=True)
		self.make("nested/old.bin", age=20, size=7)
		sock = socket.socket(socket.AF_UNIX)
		self.addCleanup(sock.close)
		sock.bind(str(self.work / "old.sock"))
		os.utime(self.work / "old.sock", (self.now - 20 * self.DAY, self.now - 20 * self.DAY))
		fifo = self.work / "old.fifo"
		os.mkfifo(fifo)
		os.utime(fifo, (self.now - 20 * self.DAY, self.now - 20 * self.DAY))
		for path in (self.work / "systemd-private-abc/tmp", self.work / "systemd-private-abc", self.work / "nested"):
			os.utime(path, (self.now - 20 * self.DAY, self.now - 20 * self.DAY))
		cleaning = self.module.TempFiles.cleaning(str(self.work), 10)
		self.assertEqual(self.run_command(cleaning.files.sum_bytes(as_root=True)).strip(), "107")
		self.assertEqual(self.listed(cleaning.files.listing(as_root=True)), {str(self.work / "old.txt"), str(self.work / "nested/old.bin")})
		self.run_command(cleaning.files.delete(as_root=True))
		self.run_command(cleaning.dirs.delete(as_root=True))
		self.assertEqual(
			self.remaining(),
			{
				"fresh.txt",
				"read-recently.txt",
				"systemd-private-abc",
				"systemd-private-abc/tmp",
				"systemd-private-abc/tmp/old.txt",
				".X11-unix",
				".ICE-unix",
				"empty-new",
				"old.sock",
				"old.fifo",
				"nested",
			},
		)

	def test_the_preview_lists_exactly_what_the_apply_step_deletes(self) -> None:
		for index in range(5):
			self.make(f"cache/old{index}.bin", age=40, size=index + 1)
		self.make("cache/fresh.bin", age=1, size=9)
		self.make("cache/gone", age=40, folder=True)
		cleaning = self.module.UserCacheSets.build([str(self.work / "cache")], 30)
		files, dirs = self.listed(cleaning.files.listing(as_root=False)), self.listed(cleaning.dirs.listing(as_root=False))
		before = self.remaining()
		self.run_command(cleaning.files.delete(as_root=False))
		self.run_command(cleaning.dirs.delete(as_root=False))
		deleted = before - self.remaining()
		self.assertEqual({str(self.work / name) for name in deleted}, files | dirs)
		self.assertEqual(len(files | dirs), 6)

	def test_user_cache_expressions_remove_old_links_and_keep_fresh_files(self) -> None:
		self.make("cache/old.bin", age=40, size=3)
		self.make("cache/fresh.bin", age=1, size=3)
		link = self.work / "cache/old-link"
		os.symlink("/nonexistent-target", link)
		os.utime(link, (self.now - 40 * self.DAY, self.now - 40 * self.DAY), follow_symlinks=False)
		cleaning = self.module.UserCacheSets.build([str(self.work / "cache")], 30)
		self.run_command(cleaning.files.delete(as_root=False))
		self.assertEqual(self.remaining(), {"cache", "cache/fresh.bin"})

	def test_a_root_that_became_a_symlink_is_not_followed(self) -> None:
		self.make("real/old.txt", age=20, size=5)
		link = self.work / "link"
		os.symlink(self.work / "real", link)
		cleaning = self.module.TempFiles.cleaning(str(link), 10)
		self.run_command(cleaning.files.delete(as_root=True))
		self.run_command(cleaning.dirs.delete(as_root=True))
		self.assertTrue((self.work / "real/old.txt").exists())
		self.assertEqual(self.run_command(cleaning.files.sum_bytes(as_root=True)).strip(), "0")

	def test_the_log_expression_matches_rotated_files_only(self) -> None:
		for name in ("syslog.1.gz", "messages-20240101", "dnf.log.old", "boot.log.2", "plain.gz", "dnf.log-20240101", "btmp-20240101", "syslog.1", "wtmp.1"):
			self.make(f"log/{name}", age=40, size=2)
		for name in ("syslog", "app.log", "postgresql/postgresql-16-main.log", "journal/system@abc-0000000000000001-0005.journal", "journal/user-1000.journal", "fresh.log.1"):
			self.make(f"log/{name}", age=40 if name != "fresh.log.1" else 1, size=2)
		cleaning = self.module.RotatedLogs.cleaning(str(self.work / "log"), 30)
		self.run_command(cleaning.files.delete(as_root=True))
		self.assertEqual(
			{name for name in self.remaining() if (self.work / name).is_file()},
			{
				"log/syslog",
				"log/app.log",
				"log/postgresql/postgresql-16-main.log",
				"log/journal/system@abc-0000000000000001-0005.journal",
				"log/journal/user-1000.journal",
				"log/fresh.log.1",
			},
		)


class RotatedLogWordsTests(unittest.TestCase):
	def test_the_dated_name_alternative_leaves_out_names_ending_in_log(self) -> None:
		words = ScriptLoader.load(SLUG).RotatedLogs.cleaning("/var/log", 30).files.words
		self.assertEqual(
			words[3:],
			(
				"-xdev",
				"-type",
				"f",
				"(",
				"-name",
				"*.gz",
				"-o",
				"-name",
				"*.[0-9]",
				"-o",
				"-name",
				"*.old",
				"-o",
				"(",
				"-name",
				"*-[0-9]*",
				"!",
				"-name",
				"*.log",
				")",
				")",
				"-mtime",
				"+30",
				"!",
				"-path",
				"/var/log/journal",
				"!",
				"-path",
				"/var/log/journal/*",
			),
		)


@unittest.skipUnless(GNU_FIND, "needs GNU find, sort, awk and a POSIX shell")
class ListingBoundTests(unittest.TestCase):
	"""The awk program of `FindExpression.listing` keeps the 15 biggest lines while streaming and prints what `sort -rn | head -n 15` prints."""

	LIMIT = 15

	def setUp(self) -> None:
		self.script = ScriptLoader.load(SLUG).FindExpression((), ()).listing(as_root=False).words[2]
		self.env = {**os.environ, "LC_ALL": "C"}

	def piped(self, script: str, *args: str, text: str) -> list[str]:
		done = subprocess.run(["sh", "-c", script, "transitus-sh", *args], input=text, capture_output=True, text=True, encoding="utf-8", env=self.env, timeout=60, check=False)
		self.assertEqual(done.returncode, 0, done.stderr)
		return done.stdout.splitlines()

	def expected(self, lines: list[str]) -> list[str]:
		top = self.piped('sort -rn | head -n "$1"', str(self.LIMIT), text="".join(f"{line}\n" for line in lines))
		return [*top, f"... and {len(lines) - self.LIMIT} more"] if len(lines) > self.LIMIT else top

	def check(self, lines: list[str]) -> None:
		self.assertEqual(self.piped(self.script, "cat", text="".join(f"{line}\n" for line in lines)), self.expected(lines))

	def test_fewer_than_fifteen_lines_are_all_listed_largest_first(self) -> None:
		self.check(["10 /a", "300 /b c", "20 /d"])

	def test_no_lines_print_nothing(self) -> None:
		self.assertEqual(self.piped(self.script, "cat", text=""), [])

	def test_exactly_fifteen_and_sixteen_lines(self) -> None:
		for count in (self.LIMIT, self.LIMIT + 1):
			with self.subTest(count=count):
				self.check([f"{(index * 7) % 23} /dir/file {index}" for index in range(count)])

	def test_ten_thousand_lines_with_many_ties_and_paths_with_spaces(self) -> None:
		generator = random.Random(7)
		self.check([f"{generator.randrange(0, 60)} /var/tmp/some dir {index}/a  b.bin" for index in range(10000)])

	def test_the_biggest_sizes_win_even_when_they_arrive_last_or_first(self) -> None:
		ascending = [f"{index} /f{index}" for index in range(1, 200)]
		self.check(ascending)
		self.check(list(reversed(ascending)))
		self.check([f"{2**40 + index} /huge{index}" for index in range(40)])


# endregion
