"""Tests of linux/31-updates.py against a simulated host per distribution: dnf exit codes, dnf 4 and dnf 5 forms, apt and zypper
parsing and security flags, a pure report mode, the confirm before any install, lock and time limit handling, the reboot marker
and a second run on the post-state. Authored fixtures are in `tests/fixtures/<distro>/updates/`."""

# region Imports

# Python native packages
import shlex
import unittest
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any

# Local packages
from transitus_sysadmin import BatchRead, CommandResult, ExitCode, ResultStatus, TabFacts
from transitus_sysadmin.params import DRY_RUN_DESCRIPTION
from transitus_sysadmin.testing import Answer, FixtureSet, Harness, Invocation, ResultReview, ScriptLoader

# endregion

# region Globals

UPDATES: ModuleType = ScriptLoader.load("updates")
DISTROS = ("rhel9", "fedora41", "debian12", "ubuntu2404", "sles15")
SUDO_DIALOG = "^sudo password"
APT_UPGRADE_SCRIPT = "exec apt-get -y upgrade </dev/null"
APT_INSTALL_SCRIPT = 'exec apt-get -y install --only-upgrade "$@" </dev/null'
ENV_PREFIX = "env LC_ALL=C PAGER=cat SYSTEMD_PAGER= DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a"
REFRESH_COMMANDS = {"rhel9": "dnf check-update", "fedora41": "dnf check-update", "debian12": "apt-get update", "ubuntu2404": "apt-get update", "sles15": "zypper -n refresh"}
APT_LOCK = (
	"E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 4242 (unattended-upgr)\nE: Unable to acquire the dpkg frontend lock, is another process using it?"
)
ZYPPER_LOCK = "System management is locked by the application with pid 5151 (zypper).\nClose this application before trying again."
DNF_LOCK = "Waiting for process with pid 6262 to finish.\nAnother app is currently holding the yum lock; waiting for it to exit..."
CRITICAL_NAMES = frozenset({"kernel", "kernel-core", "kernel-default", "glibc", "libc6", "linux-image-amd64", "linux-image-generic", "openssh", "openssh-server"})

# endregion


# region Classes


@dataclass
class Pkg:
	"""One pending update of the simulated host; the values mirror the authored fixtures."""

	name: str
	arch: str
	old: str
	new: str
	security: bool
	origin: str
	held: bool = False


SPECS: dict[str, list[Pkg]] = {
	"rhel9": [
		Pkg("glibc", "x86_64", "2.34-100.el9_4.2", "2.34-100.el9_4.4", True, "baseos"),
		Pkg("kernel", "x86_64", "5.14.0-427.28.1.el9_4", "5.14.0-427.42.1.el9_4", True, "baseos"),
		Pkg("kernel-core", "x86_64", "5.14.0-427.28.1.el9_4", "5.14.0-427.42.1.el9_4", True, "baseos"),
		Pkg("openssh", "x86_64", "8.7p1-38.el9", "8.7p1-38.el9_4.4", True, "baseos"),
		Pkg("openssh-server", "x86_64", "8.7p1-38.el9", "8.7p1-38.el9_4.4", True, "baseos"),
		Pkg("tzdata", "noarch", "2024a-1.el9", "2024b-1.el9", False, "baseos"),
		Pkg("vim-minimal", "x86_64", "8.2.2637-20.el9_1", "2:8.2.2637-20.el9_1.1", False, "baseos"),
	],
	"fedora41": [
		Pkg("bash", "x86_64", "5.2.26-3.fc41", "5.2.32-1.fc41", False, "updates"),
		Pkg("glibc", "x86_64", "2.40-9.fc41", "2.40-14.fc41", True, "updates"),
		Pkg("kernel", "x86_64", "6.11.4-301.fc41", "6.11.7-300.fc41", False, "updates"),
		Pkg("openssh", "x86_64", "9.8p1-1.fc41", "9.8p1-4.fc41", True, "updates"),
		Pkg("openssh-server", "x86_64", "9.8p1-1.fc41", "9.8p1-4.fc41", True, "updates"),
	],
	"debian12": [
		Pkg("libc6", "amd64", "2.36-9+deb12u7", "2.36-9+deb12u9", True, "stable-security"),
		Pkg("linux-image-amd64", "amd64", "6.1.106-3", "6.1.112-1", True, "stable-security", held=True),
		Pkg("openssh-server", "amd64", "1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u4", True, "stable-security"),
		Pkg("tzdata", "all", "2024a-0+deb12u1", "2024b-0+deb12u1", False, "stable-updates"),
		Pkg("vim-tiny", "amd64", "2:9.0.1378-2+deb12u1", "2:9.0.1378-2+deb12u2", False, "stable"),
	],
	"ubuntu2404": [
		Pkg("libc6", "amd64", "2.39-0ubuntu8.2", "2.39-0ubuntu8.3", True, "noble-updates,noble-security"),
		Pkg("linux-image-generic", "amd64", "6.8.0-45.45", "6.8.0-48.48", True, "noble-updates,noble-security"),
		Pkg("openssh-server", "amd64", "1:9.6p1-3ubuntu13.4", "1:9.6p1-3ubuntu13.5", True, "noble-updates,noble-security"),
		Pkg("tzdata", "all", "2024a-3ubuntu1", "2024b-0ubuntu0.24.04.1", False, "noble-updates"),
		Pkg("vim-tiny", "amd64", "2:9.1.0016-1ubuntu7.3", "2:9.1.0016-1ubuntu7.4", False, "noble-updates"),
	],
	"sles15": [
		Pkg("glibc", "x86_64", "2.38-150600.14.8.1", "2.38-150600.14.14.1", True, "SLE-Module-Basesystem15-SP6-Updates"),
		Pkg("kernel-default", "x86_64", "6.4.0-150600.23.25.1", "6.4.0-150600.23.33.1", True, "SLE-Module-Basesystem15-SP6-Updates"),
		Pkg("openssh", "x86_64", "9.6p1-150600.1.2", "9.6p1-150600.3.1", True, "SLE-Module-Basesystem15-SP6-Updates"),
		Pkg("timezone", "x86_64", "2024a-150600.1.1", "2024b-150600.1.1", False, "SLE-Module-Basesystem15-SP6-Updates"),
	],
}


@dataclass
class UpdatesHost:
	"""The package state of one host. Answers the exact commands of the script (not a shell) in the formats of the fixtures; an
	install removes the packages it covers, so a second run sees the first run's result."""

	distro: str = "rhel9"
	pending: list[Pkg] = field(default_factory=list)
	reboot: bool = False
	lock: str | None = None
	timeout_at: int = 0
	apply_noop: bool = False
	apply_output: str | None = None
	apply_exit: int = 1
	list_failure: tuple[int, str] | None = None
	reboot_unknown: bool = False
	security_list_fails: bool = False
	applied: list[tuple[str, ...]] = field(default_factory=list)

	def __post_init__(self) -> None:
		if not self.pending and self.distro in SPECS:
			self.pending = [Pkg(**pkg.__dict__) for pkg in SPECS[self.distro]]

	@property
	def family(self) -> str:
		return {"rhel9": "dnf", "fedora41": "dnf5", "debian12": "apt", "ubuntu2404": "apt", "sles15": "zypper"}[self.distro]

	def __call__(self, invocation: Invocation) -> Answer | None:
		words = invocation.words
		if not words:
			return None
		handlers = {
			"dnf": self.__dnf,
			"needs-restarting": self.__needs_restarting,
			"rpm": self.__rpm,
			"apt": self.__apt,
			"apt-get": self.__apt_get,
			"sh": self.__sh,
			"test": self.__test,
			"cat": self.__cat,
			"zypper": self.__zypper,
		}
		handler = handlers.get(words[0])
		return handler(words) if handler else None

	# region Helpers

	@staticmethod
	def __done(code: int, output: str, mutates: bool) -> Answer:
		return Answer(CommandResult(code, output), mutates=mutates)

	def __apply(self, words: tuple[str, ...], names: set[str] | None, *, exit_on_reboot: int = 0) -> Answer:
		"""An install of `names` (everything installable when None): the lock, the timeout or the result the test asks for."""
		self.applied.append(words)
		if self.timeout_at and len(self.applied) == self.timeout_at:
			return Answer(CommandResult(None, "", timed_out=True), mutates=True)
		if self.lock is not None:
			return self.__done(100 if self.family == "apt" else 1, self.lock, True)
		if self.apply_output is not None:
			return self.__done(self.apply_exit, self.apply_output, True)
		done = [pkg for pkg in self.pending if not pkg.held and (names is None or pkg.name in names)]
		if not self.apply_noop:
			self.pending = [pkg for pkg in self.pending if pkg not in done]
		if any(pkg.name in CRITICAL_NAMES and pkg.name != "openssh" for pkg in done):
			self.reboot = True
		return self.__done(exit_on_reboot if self.reboot and exit_on_reboot else 0, "Complete!\n", True)

	def __security_names(self) -> set[str]:
		return {pkg.name for pkg in self.pending if pkg.security}

	# endregion

	# region dnf

	def __dnf(self, words: tuple[str, ...]) -> Answer | None:
		rest = [word for word in words[1:] if word != "-C"]
		if self.family not in ("dnf", "dnf5"):
			return None
		if rest == ["check-update"]:
			if self.list_failure is not None:
				return self.__done(*self.list_failure, False)
			if not self.pending:
				return self.__done(0, "Last metadata expiration check: 0:00:09 ago on Mon 19 Oct 2026 09:12:03 AM UTC.\n", False)
			lines = ["Last metadata expiration check: 0:00:09 ago.", ""] + [f"{pkg.name}.{pkg.arch}".ljust(40) + pkg.new.ljust(30) + pkg.origin for pkg in self.pending]
			return self.__done(100, "\n".join(lines) + "\n", False)
		if rest[:2] == ["updateinfo", "list"]:
			flag = "--security" if self.family == "dnf5" else "security"
			if rest[2:] != [flag] or self.security_list_fails:
				return self.__done(2, f'Unknown argument "{" ".join(rest[2:])}" for command "updateinfo"\n', False)
			return self.__done(
				0, "".join(f"RHSA-2024:{index:04d} Important/Sec. {pkg.name}-{pkg.new}.{pkg.arch}\n" for index, pkg in enumerate(self.pending) if pkg.security), False
			)
		if rest[:2] == ["upgrade", "-y"] and rest[2:] in ([], ["--security"]):
			return self.__apply(words, self.__security_names() if rest[2:] else None)
		if rest == ["needs-restarting", "-r"] and self.family == "dnf5":
			return self.__restarting()
		return None

	def __needs_restarting(self, words: tuple[str, ...]) -> Answer | None:
		if self.family != "dnf" or words != ("needs-restarting", "-r"):
			return None
		return self.__restarting()

	def __restarting(self) -> Answer:
		if self.reboot_unknown:
			return self.__done(127, "needs-restarting: command not found\n", False)
		return self.__done(
			1 if self.reboot else 0,
			"Reboot is required to fully utilize these updates.\n" if self.reboot else "No core libraries or services have been updated since boot-up.\n",
			False,
		)

	def __rpm(self, words: tuple[str, ...]) -> Answer | None:
		if words[:3] != ("rpm", "-q", "--qf"):
			return None
		names = set(words[4:])
		return self.__done(0, "".join(f"{pkg.name}.{pkg.arch} {pkg.old}\n" for pkg in self.pending if pkg.name in names), False)

	# endregion

	# region apt

	def __apt(self, words: tuple[str, ...]) -> Answer | None:
		if words != ("apt", "list", "--upgradable"):
			return None
		if self.list_failure is not None:
			return self.__done(*self.list_failure, False)
		lines = [f"{pkg.name}/{pkg.origin} {pkg.new} {pkg.arch} [upgradable from: {pkg.old}]" for pkg in self.pending]
		return self.__done(0, "\n".join(["Listing... Done", *lines]) + "\n", False)

	def __apt_get(self, words: tuple[str, ...]) -> Answer | None:
		if words == ("apt-get", "update"):
			return self.__done(0, "Reading package lists...\n", False)
		if words == ("apt-get", "-s", "upgrade"):
			lines = [f"Inst {pkg.name} [{pkg.old}] ({pkg.new} {pkg.origin} [{pkg.arch}])" for pkg in self.pending if not pkg.held]
			return self.__done(0, "\n".join(["Reading package lists...", *lines]) + "\n", False)
		return None

	def __sh(self, words: tuple[str, ...]) -> Answer | None:
		if words[:2] != ("sh", "-c") or len(words) < 4:
			return None
		if words[2] == APT_UPGRADE_SCRIPT:
			return self.__apply(words, None)
		if words[2] == APT_INSTALL_SCRIPT:
			return self.__apply(words, set(words[4:]))
		return None

	def __cat(self, words: tuple[str, ...]) -> Answer | None:
		if words != ("cat", "/var/run/reboot-required.pkgs"):
			return None
		return self.__done(0, "linux-image-6.1.0-13-amd64\n", False)

	def __test(self, words: tuple[str, ...]) -> Answer | None:
		if words != ("test", "-f", "/var/run/reboot-required"):
			return None
		return self.__done(2 if self.reboot_unknown else (0 if self.reboot else 1), "", False)

	# endregion

	# region zypper

	def __zypper(self, words: tuple[str, ...]) -> Answer | None:
		rest = [word for word in words[1:] if word not in ("-n", "--no-refresh")]
		if rest == ["refresh"]:
			return self.__done(0, "All repositories have been refreshed.\n", False)
		if rest == ["list-updates"]:
			if self.list_failure is not None:
				return self.__done(*self.list_failure, False)
			rows = [f"v | {pkg.origin} | {pkg.name} | {pkg.old} | {pkg.new} | {pkg.arch}" for pkg in self.pending]
			return self.__done(0, "\n".join(["S | Repository | Name | Current Version | Available Version | Arch", "--+---+---+---+---+---", *rows]) + "\n", False)
		if rest == ["list-patches"]:
			return self.__done(0, self.__patch_table(), False)
		if rest[:1] == ["patch"] and rest[1:] in ([], ["--category", "security"]):
			names = self.__security_names() if rest[1:] else None
			return self.__apply(words, names, exit_on_reboot=102)
		if rest == ["needs-rebooting"]:
			if self.reboot_unknown:
				return self.__done(1, "Unknown command 'needs-rebooting'\n", False)
			return self.__done(102 if self.reboot else 0, "Reboot is suggested.\n" if self.reboot else "", False)
		if rest == ["ps", "-s"]:
			return self.__done(0, "The following running processes use deleted files:\n  sshd\n", False)
		return None

	def __patch_table(self) -> str:
		header = "Repository | Name | Category | Severity | Interactive | Status | Since | Summary"
		rows = []
		for index, pkg in enumerate(self.pending):
			kind, summary = (
				("security", f"Security update for {'the Linux Kernel' if pkg.name.startswith('kernel') else pkg.name}")
				if pkg.security
				else ("recommended", f"Recommended update for {pkg.name}")
			)
			rows.append(f"{pkg.origin} | SUSE-2024-{index:04d} | {kind} | important | --- | needed | - | {summary}")
		return "\n".join([header, "---+---+---+---+---+---+---+---", *rows]) + "\n"

	# endregion


class UpdatesRun:
	"""One run of the script on a simulated host; sudo needs a password unless `uid` is 0."""

	def __init__(self, host: UpdatesHost, *, uid: int = 1000) -> None:
		self.host = host
		self.harness = Harness(distro=host.distro, uid=uid)
		if uid != 0:
			self.harness.table.with_sudo_password()
			self.harness.ui.answer("secret", True, matching=SUDO_DIALOG)
		self.harness.table.add_handler(host)

	@property
	def text(self) -> str:
		return "\n".join(self.harness.output)

	@property
	def calls(self) -> list[str]:
		"""The commands that ran, each part of a batched read as its own line."""
		shown: list[str] = []
		for call in self.harness.remote.calls:
			parts = BatchRead.split(tuple(shlex.split(call.display)))
			shown += [shlex.join(words) for _, words in parts] if parts is not None else [call.display]
		return shown

	def changes(self) -> list[str]:
		return [call.display for call in self.harness.remote.calls if call.mutates]

	def run(self, *argv: str, confirm: bool | None = None) -> ExitCode:
		if confirm is not None:
			self.harness.ui.answer("confirm", confirm)
		return self.harness.run(UPDATES.UpdatesTask(), argv)


class FixtureRun:
	"""A run answered by the authored fixtures only (report mode, nothing changes)."""

	def __init__(self, distro: str) -> None:
		self.harness = Harness(distro=distro, uid=1000)
		self.harness.table.with_sudo_password()
		self.harness.ui.answer("secret", True, matching=SUDO_DIALOG)
		FixtureSet.load(distro, "updates").install(self.harness.table)
		self.harness.table.add_exact("apt-get update", CommandResult(0, "Reading package lists...\n"), mutates=False)
		self.harness.table.add_exact("zypper -n refresh", CommandResult(0, "All repositories have been refreshed.\n"), mutates=False)

	@property
	def text(self) -> str:
		return "\n".join(self.harness.output)


class ParserTests(unittest.TestCase):
	def fixture(self, distro: str, name: str) -> str:
		for fixture in FixtureSet.load(distro, "updates").fixtures:
			if fixture.path.stem == name:
				return fixture.output
		raise AssertionError(f"no fixture {name} for {distro}")

	def test_dnf_rows_of_the_check_update_output(self) -> None:
		rows = UPDATES.DnfSource.rows(self.fixture("rhel9", "dnf-check-update"))
		self.assertEqual([row[0] for row in rows], ["glibc", "kernel", "kernel-core", "openssh", "openssh-server", "tzdata", "vim-minimal"])
		self.assertEqual(rows[5], ("tzdata", "noarch", "2024b-1.el9", "baseos"))
		self.assertEqual(rows[6][2], "2:8.2.2637-20.el9_1.1")
		self.assertNotIn("grub2-tools", [row[0] for row in rows])

	def test_dnf5_table_rows(self) -> None:
		rows = UPDATES.DnfSource.rows(self.fixture("fedora41", "dnf-check-update"))
		self.assertEqual([row[:2] for row in rows], [("bash", "x86_64"), ("glibc", "x86_64"), ("kernel", "x86_64"), ("openssh", "x86_64"), ("openssh-server", "x86_64")])
		self.assertEqual(rows[2][2:], ("6.11.7-300.fc41", "updates"))

	def test_a_wrapped_dnf_line_is_joined(self) -> None:
		text = "Last metadata expiration check: 0:01:00 ago.\n\nlibreoffice-langpack-something-long-name.noarch\n                      1:7.6.7.2-1.el9      appstream\nbash.x86_64   5.1-1   baseos\n"
		self.assertEqual(
			UPDATES.DnfSource.rows(text), [("libreoffice-langpack-something-long-name", "noarch", "1:7.6.7.2-1.el9", "appstream"), ("bash", "x86_64", "5.1-1", "baseos")]
		)

	def test_dnf_security_names_come_from_the_nevra_column_of_both_forms(self) -> None:
		self.assertEqual(
			UPDATES.DnfSource.parse_security(self.fixture("rhel9", "dnf-updateinfo-security")),
			{"glibc.x86_64", "kernel.x86_64", "kernel-core.x86_64", "openssh.x86_64", "openssh-server.x86_64"},
		)
		self.assertEqual(UPDATES.DnfSource.parse_security(self.fixture("fedora41", "dnf-updateinfo-security")), {"openssh.x86_64", "openssh-server.x86_64", "glibc.x86_64"})

	def test_debian_security_comes_from_the_security_suite(self) -> None:
		updates = {update.name: update for update in UPDATES.AptSource.parse_upgradable(self.fixture("debian12", "apt-list-upgradable"))}
		self.assertEqual({name for name, update in updates.items() if update.security}, {"libc6", "linux-image-amd64", "openssh-server"})
		self.assertEqual((updates["tzdata"].old, updates["tzdata"].new, updates["tzdata"].arch), ("2024a-0+deb12u1", "2024b-0+deb12u1", "all"))

	def test_ubuntu_security_comes_from_the_security_pocket(self) -> None:
		updates = {update.name: update for update in UPDATES.AptSource.parse_upgradable(self.fixture("ubuntu2404", "apt-list-upgradable"))}
		self.assertEqual({name for name, update in updates.items() if update.security}, {"libc6", "linux-image-generic", "openssh-server"})
		self.assertEqual(updates["libc6"].origin, "noble-updates,noble-security")
		self.assertFalse(updates["vim-tiny"].security)

	def test_apt_simulation_names_what_upgrade_would_install(self) -> None:
		installed = UPDATES.AptSource.parse_simulation(self.fixture("debian12", "apt-simulate"))
		self.assertEqual(installed, {"libc6", "openssh-server", "tzdata", "vim-tiny"})
		self.assertNotIn("linux-image-amd64", installed)

	def test_suse_updates_and_patches(self) -> None:
		updates = UPDATES.ZypperSource.parse_updates(self.fixture("sles15", "zypper-list-updates"))
		self.assertEqual([update.name for update in updates], ["glibc", "kernel-default", "openssh", "timezone"])
		self.assertEqual((updates[0].old, updates[0].new, updates[0].arch), ("2.38-150600.14.8.1", "2.38-150600.14.14.1", "x86_64"))
		patches = UPDATES.ZypperSource.parse_patches(self.fixture("sles15", "zypper-list-patches"))
		self.assertEqual(len(patches), 4)
		self.assertEqual([patch.security for patch in patches], [True, True, True, False])

	def test_the_authored_fixtures_match_the_simulated_hosts(self) -> None:
		for distro in ("rhel9", "fedora41"):
			rows = UPDATES.DnfSource.rows(self.fixture(distro, "dnf-check-update"))
			self.assertEqual([(row[0], row[1], row[2]) for row in rows], [(pkg.name, pkg.arch, pkg.new) for pkg in SPECS[distro]], distro)
		for distro in ("debian12", "ubuntu2404"):
			updates = UPDATES.AptSource.parse_upgradable(self.fixture(distro, "apt-list-upgradable"))
			self.assertEqual(
				[(update.name, update.old, update.new, update.security) for update in updates], [(pkg.name, pkg.old, pkg.new, pkg.security) for pkg in SPECS[distro]], distro
			)
		updates = UPDATES.ZypperSource.parse_updates(self.fixture("sles15", "zypper-list-updates"))
		self.assertEqual([(update.name, update.old, update.new) for update in updates], [(pkg.name, pkg.old, pkg.new) for pkg in SPECS["sles15"]])


class FixtureReportTests(unittest.TestCase):
	def test_every_distribution_reports_from_its_fixtures(self) -> None:
		expected = {
			"rhel9": "7 pending package updates (5 security)",
			"fedora41": "5 pending package updates (3 security)",
			"debian12": "5 pending package updates (3 security), 1 held back",
			"ubuntu2404": "5 pending package updates (3 security)",
			"sles15": "4 pending package updates, 4 needed patches (3 security)",
		}
		for distro in DISTROS:
			run = FixtureRun(distro)
			code = run.harness.run(UPDATES.UpdatesTask(), [])
			self.assertEqual(code, ExitCode.OK, f"{distro}: {run.text}")
			self.assertIn(expected[distro], run.text, distro)
			self.assertIn("Reboot needed: yes", run.text, distro)
			self.assertIn("report only, nothing was changed", run.text, distro)
			run.harness.log.assert_pure_before_confirm()

	def test_the_fixture_table_shows_installed_available_and_the_security_flag(self) -> None:
		run = FixtureRun("rhel9")
		run.harness.run(UPDATES.UpdatesTask(), [])
		line = next(line for line in run.text.splitlines() if line.startswith("openssh-server"))
		self.assertIn("8.7p1-38.el9", line)
		self.assertIn("8.7p1-38.el9_4.4", line)
		self.assertIn("yes", line)
		tzdata = next(row for row in run.text.splitlines() if row.startswith("tzdata"))
		self.assertIn("-", tzdata.split())


class DnfCodeTests(unittest.TestCase):
	def test_exit_100_is_updates_available_not_a_failure(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9"))
		self.assertEqual(run.run(), ExitCode.OK, run.text)
		self.assertIn("7 pending package updates (5 security)", run.text)
		self.assertIn("Outcome: report only, nothing was changed", run.text)

	def test_exit_0_is_no_updates(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9", pending=[Pkg("x", "noarch", "1", "2", False, "r")]))
		run.host.pending = []
		self.assertEqual(run.run(), ExitCode.OK, run.text)
		self.assertIn("0 pending package updates", run.text)
		self.assertIn("nothing to do", run.text)

	def test_exit_1_is_an_error(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9", list_failure=(1, "Error: Failed to download metadata for repo 'baseos'\n")))
		self.assertEqual(run.run(), ExitCode.FAILED, run.text)
		self.assertIn("`dnf check-update` failed (exit 1)", run.text)

	def test_dnf4_and_dnf5_use_their_own_security_flag_and_reboot_check(self) -> None:
		dnf4 = UpdatesRun(UpdatesHost("rhel9"))
		self.assertEqual(dnf4.run(), ExitCode.OK, dnf4.text)
		self.assertIn("dnf updateinfo list security", dnf4.calls)
		self.assertIn("needs-restarting -r", dnf4.calls)
		self.assertNotIn("dnf needs-restarting -r", dnf4.calls)
		dnf5 = UpdatesRun(UpdatesHost("fedora41"))
		self.assertEqual(dnf5.run(), ExitCode.OK, dnf5.text)
		self.assertIn("dnf updateinfo list --security", dnf5.calls)
		self.assertIn("dnf needs-restarting -r", dnf5.calls)
		self.assertNotIn("needs-restarting -r", dnf5.calls)

	def test_the_installed_versions_come_from_rpm(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9"))
		run.run()
		line = next(line for line in run.text.splitlines() if line.startswith("kernel-core"))
		self.assertIn("5.14.0-427.28.1.el9_4", line)
		self.assertIn("5.14.0-427.42.1.el9_4", line)

	def test_a_failing_security_listing_leaves_the_flag_unknown(self) -> None:
		report = UpdatesRun(UpdatesHost("rhel9", security_list_fails=True))
		self.assertEqual(report.run(), ExitCode.OK, report.text)
		self.assertIn("cannot be told apart", report.text)
		self.assertIn("?", next(line for line in report.text.splitlines() if line.startswith("openssh ")))
		apply = UpdatesRun(UpdatesHost("rhel9", security_list_fails=True))
		self.assertEqual(apply.run("mode=apply", "scope=security", confirm=True), ExitCode.REFUSED, apply.text)
		self.assertEqual(apply.changes(), [])


class ReportModeTests(unittest.TestCase):
	def test_report_mode_issues_no_mutating_command_and_only_refresh_commands_before(self) -> None:
		for distro in DISTROS:
			run = UpdatesRun(UpdatesHost(distro))
			self.assertEqual(run.run(), ExitCode.OK, f"{distro}: {run.text}")
			self.assertEqual(run.changes(), [], distro)
			refreshes = [call.display for call in run.harness.remote.calls if call.refresh]
			self.assertEqual(refreshes, [REFRESH_COMMANDS[distro]], distro)
			run.harness.log.assert_pure_before_confirm()
			self.assertEqual(run.harness.log.prompts("confirm"), [], distro)

	def test_refresh_false_runs_no_refresh_command(self) -> None:
		for distro in DISTROS:
			run = UpdatesRun(UpdatesHost(distro))
			self.assertEqual(run.run("refresh=false"), ExitCode.OK, f"{distro}: {run.text}")
			self.assertEqual([call.display for call in run.harness.remote.calls if call.refresh], [], distro)
			self.assertNotIn("apt-get update", run.calls)
			self.assertNotIn("zypper -n refresh", run.calls)
			self.assertNotIn("dnf check-update", run.calls)
			self.assertIn("was not refreshed", run.text, distro)

	def test_refresh_false_reads_the_caches_only(self) -> None:
		dnf = UpdatesRun(UpdatesHost("rhel9"))
		dnf.run("refresh=false")
		self.assertIn("dnf -C check-update", dnf.calls)
		self.assertIn("dnf -C updateinfo list security", dnf.calls)
		suse = UpdatesRun(UpdatesHost("sles15"))
		suse.run("refresh=false")
		self.assertIn("zypper -n --no-refresh list-updates", suse.calls)
		self.assertIn("zypper -n --no-refresh list-patches", suse.calls)

	def test_report_with_updates_ends_with_the_report_outcome_and_counts(self) -> None:
		run = UpdatesRun(UpdatesHost("ubuntu2404"))
		self.assertEqual(run.run(), ExitCode.OK, run.text)
		self.assertIn("Outcome: report only, nothing was changed", run.text)
		self.assertIn("Pending before this run: 5 pending package updates (3 security)", run.text)

	def test_a_package_list_over_200_rows_is_capped_with_the_full_count_in_the_header(self) -> None:
		many = [Pkg(f"pkg{index:03d}", "noarch", "1.0-1", "1.0-2", index % 2 == 0, "baseos") for index in range(250)]
		run = UpdatesRun(UpdatesHost("rhel9", pending=many))
		self.assertEqual(run.run(), ExitCode.OK, run.text)
		self.assertIn("250 pending package updates (125 security)", run.text)
		self.assertIn("... and 50 more not shown", run.text)
		self.assertEqual(sum(1 for line in run.text.splitlines() if line.startswith("pkg")), 200)

	def test_a_secret_and_the_tab_are_untouched_in_report_mode(self) -> None:
		run = UpdatesRun(UpdatesHost("debian12"))
		run.run()
		run.harness.assert_no_secret_leaks()
		self.assertEqual(run.harness.remote.interrupts, 0)


class RebootTests(unittest.TestCase):
	def test_the_reboot_marker_of_every_family_reaches_the_summary(self) -> None:
		for distro in DISTROS:
			for needed in (True, False):
				run = UpdatesRun(UpdatesHost(distro, reboot=needed))
				self.assertEqual(run.run(), ExitCode.OK, f"{distro}: {run.text}")
				self.assertIn("Reboot needed: yes" if needed else "Reboot needed: no", run.text, f"{distro} {needed}")
				self.assertNotIn("Reboot needed: yes" if not needed else "Reboot needed: no", run.text, f"{distro} {needed}")

	def test_the_script_never_reboots_and_offers_no_reboot_step(self) -> None:
		run = UpdatesRun(UpdatesHost("debian12", reboot=True))
		run.run("mode=apply", confirm=True)
		self.assertFalse(any("reboot" in display.split()[0] or display.startswith(("shutdown", "systemctl")) for display in run.calls))
		self.assertEqual(len(run.harness.log.prompts("confirm")), 1)
		self.assertIn("this script never reboots", run.text)

	def test_a_reboot_check_that_cannot_decide_says_unknown(self) -> None:
		for distro in DISTROS:
			run = UpdatesRun(UpdatesHost(distro, reboot_unknown=True))
			self.assertEqual(run.run(), ExitCode.OK, f"{distro}: {run.text}")
			self.assertIn("Reboot needed: unknown", run.text, distro)
			self.assertNotIn("Reboot needed: yes", run.text, distro)
		suse = UpdatesRun(UpdatesHost("sles15", reboot_unknown=True))
		suse.run()
		self.assertIn("zypper -n ps -s", suse.calls)


class CommandCountTests(unittest.TestCase):
	"""The read-only listing of each family: the refresh, one batched read of the list and what goes with it, and the reboot check."""

	def batches(self, run: "UpdatesRun") -> list[Any]:
		return [call for call in run.harness.remote.calls if BatchRead.split(tuple(shlex.split(call.display))) is not None]

	def test_each_family_reads_the_pending_list_in_one_batch(self) -> None:
		for distro in DISTROS:
			run = UpdatesRun(UpdatesHost(distro))
			self.assertEqual(run.run(), ExitCode.OK, f"{distro}: {run.text}")
			self.assertEqual(len(self.batches(run)), 1, f"{distro}: {[call.display for call in run.harness.remote.calls]}")

	def test_the_apply_dialog_holds_the_counts_and_not_the_command(self) -> None:
		run = UpdatesRun(UpdatesHost("debian12"))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.OK, run.text)
		(confirm,) = run.harness.log.prompts("confirm")
		self.assertNotIn("apt-get -y", confirm.text)
		self.assertLessEqual(len(confirm.text.splitlines()), 5, confirm.text)


class ApplyTests(unittest.TestCase):
	def test_apply_asks_once_and_runs_nothing_that_changes_before_the_confirm(self) -> None:
		for distro in DISTROS:
			run = UpdatesRun(UpdatesHost(distro))
			self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.OK, f"{distro}: {run.text}")
			log = run.harness.log
			log.assert_pure_before_confirm()
			confirms = log.prompts("confirm")
			self.assertEqual(len(confirms), 1, distro)
			self.assertIn("Install", confirms[0].text)
			self.assertNotIn("Command:", confirms[0].text)
			self.assertIn("Command:", run.text)
			self.assertEqual([pkg.name for pkg in run.host.pending if not pkg.held], [], distro)
			self.assertEqual(len(run.changes()), 1, distro)
			run.harness.assert_no_secret_leaks()

	def test_a_declined_confirm_applies_nothing(self) -> None:
		for distro in DISTROS:
			run = UpdatesRun(UpdatesHost(distro))
			self.assertEqual(run.run("mode=apply", confirm=False), ExitCode.DECLINED, f"{distro}: {run.text}")
			run.harness.log.assert_pure_before_confirm()
			run.harness.log.assert_nothing_applied_after_decline()
			self.assertEqual(run.host.applied, [], distro)
			self.assertEqual(run.changes(), [], distro)
			self.assertIn("declined, nothing was changed", run.text)

	def test_dry_run_only_changes_nothing_and_asks_nothing(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9"))
		self.assertEqual(run.run("mode=apply", "dry_run_only=true"), ExitCode.OK, run.text)
		self.assertEqual(run.host.applied, [])
		self.assertEqual(run.harness.log.prompts("confirm"), [])
		self.assertIn("dry run only", run.text)

	def test_dry_run_only_is_ignored_in_report_mode_whatever_it_is_set_to(self) -> None:
		spec = next(spec for spec in UPDATES.UpdatesTask().parameter_spec() if spec.name == "dry_run_only")
		self.assertEqual(spec.ignored_unless, ("mode", "apply"))
		for value in ("true", "false"):
			run = UpdatesRun(UpdatesHost("rhel9"))
			self.assertEqual(run.run(f"dry_run_only={value}"), ExitCode.OK, run.text)
			self.assertEqual(run.host.applied, [])
			self.assertNotIn("is only used when", run.text)

	def test_the_manifest_uses_the_shared_dry_run_text_and_says_report_mode_ignores_it(self) -> None:
		source = ScriptLoader.path_of("updates").read_text(encoding="utf-8")
		self.assertIn(f'# description = "{DRY_RUN_DESCRIPTION}"', source)
		self.assertIn("ignores dry_run_only", source)

	def test_apt_apply_is_upgrade_with_the_noninteractive_prefix_and_sudo(self) -> None:
		run = UpdatesRun(UpdatesHost("ubuntu2404"))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.OK, run.text)
		call = next(call for call in run.harness.remote.calls if call.mutates)
		self.assertEqual(call.line, f"command sudo -n {ENV_PREFIX} sh -c 'exec apt-get -y upgrade </dev/null' transitus-sh")
		self.assertFalse(any("dist-upgrade" in line for line in run.harness.remote.lines()))
		self.assertEqual(run.host.pending, [])

	def test_apt_leaves_a_held_back_package_and_says_so(self) -> None:
		run = UpdatesRun(UpdatesHost("debian12"))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.OK, run.text)
		self.assertEqual([pkg.name for pkg in run.host.pending], ["linux-image-amd64"])
		self.assertIn("1 held back", run.text)
		self.assertIn("held back packages are not touched", run.harness.log.prompts("confirm")[0].text)
		self.assertIn("Left in scope after the install: 0", run.text)

	def test_dnf_apply_commands_carry_the_prefix(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9"))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.OK, run.text)
		call = next(call for call in run.harness.remote.calls if call.mutates)
		self.assertEqual(call.line, f"command sudo -n {ENV_PREFIX} dnf upgrade -y")
		self.assertEqual(run.host.pending, [])
		self.assertIn("Reboot needed: yes", run.text)

	def test_dnf_security_scope_adds_the_security_flag_and_leaves_the_rest(self) -> None:
		for distro in ("rhel9", "fedora41"):
			run = UpdatesRun(UpdatesHost(distro))
			self.assertEqual(run.run("mode=apply", "scope=security", confirm=True), ExitCode.OK, f"{distro}: {run.text}")
			self.assertEqual(run.changes(), ["dnf upgrade -y --security"], distro)
			self.assertTrue(all(not pkg.security for pkg in run.host.pending), distro)
			self.assertTrue(run.host.pending, distro)
			self.assertIn("(security only)", run.harness.log.prompts("confirm")[0].text)

	def test_apt_security_scope_installs_only_the_security_packages(self) -> None:
		run = UpdatesRun(UpdatesHost("ubuntu2404"))
		self.assertEqual(run.run("mode=apply", "scope=security", confirm=True), ExitCode.OK, run.text)
		call = next(call for call in run.harness.remote.calls if call.mutates)
		self.assertIn("--only-upgrade", call.line)
		self.assertEqual(run.host.applied[0][4:], ("libc6", "linux-image-generic", "openssh-server"))
		self.assertEqual([pkg.name for pkg in run.host.pending], ["tzdata", "vim-tiny"])
		self.assertFalse(any("dist-upgrade" in line for line in run.harness.remote.lines()))

	def test_apt_security_scope_skips_a_held_back_package(self) -> None:
		run = UpdatesRun(UpdatesHost("debian12"))
		self.assertEqual(run.run("mode=apply", "scope=security", confirm=True), ExitCode.OK, run.text)
		self.assertEqual(run.host.applied[0][4:], ("libc6", "openssh-server"))

	def test_suse_apply_uses_patch_and_a_reboot_exit_is_a_success(self) -> None:
		run = UpdatesRun(UpdatesHost("sles15"))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), ["zypper -n patch"])
		self.assertIn("Reboot needed: yes", run.text)
		self.assertEqual(run.host.pending, [])

	def test_suse_security_scope_adds_the_category(self) -> None:
		run = UpdatesRun(UpdatesHost("sles15"))
		self.assertEqual(run.run("mode=apply", "scope=security", confirm=True), ExitCode.OK, run.text)
		self.assertEqual(run.changes(), ["zypper -n patch --category security"])
		self.assertEqual([pkg.name for pkg in run.host.pending], ["timezone"])
		self.assertIn("Install 3 patch updates (security only)", run.harness.log.prompts("confirm")[0].text)

	def test_the_plan_names_kernel_and_openssh_and_the_sshd_restart(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9"))
		run.run("mode=apply", confirm=True)
		text = run.harness.log.prompts("confirm")[0].text
		self.assertIn("glibc, kernel, kernel-core, openssh, openssh-server", text)
		self.assertIn("sshd may restart", text)

	def test_a_noop_install_fails_the_check_after_the_change(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9", apply_noop=True))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.FAILED, run.text)
		self.assertIn("the check after the change did not pass", run.text)

	def test_the_second_run_on_the_post_state_skips_the_apply(self) -> None:
		for distro in DISTROS:
			host = UpdatesHost(distro)
			first = UpdatesRun(host)
			self.assertEqual(first.run("mode=apply", confirm=True), ExitCode.OK, f"{distro}: {first.text}")
			held = [pkg.name for pkg in host.pending]
			applied_once = list(host.applied)
			second = UpdatesRun(host)
			self.assertEqual(second.run("mode=apply", "scope=security", confirm=None), ExitCode.OK, f"{distro}: {second.text}")
			self.assertIn("nothing to do", second.text, distro)
			self.assertIn("skipped", second.text, distro)
			self.assertEqual(host.applied, applied_once, distro)
			self.assertEqual(second.harness.log.prompts("confirm"), [], distro)
			self.assertEqual([pkg.name for pkg in host.pending], held, distro)

	def test_the_post_state_with_no_updates_at_all_skips_the_step(self) -> None:
		host = UpdatesHost("debian12")
		host.pending = []
		run = UpdatesRun(host)
		self.assertEqual(run.run("mode=apply"), ExitCode.OK, run.text)
		self.assertIn("0 pending package updates", run.text)
		self.assertIn("skipped", run.text)
		self.assertEqual(host.applied, [])


class ResultTests(unittest.TestCase):
	@staticmethod
	def rows(run: UpdatesRun) -> dict[str, str]:
		assert run.harness.result is not None
		return {row.label: row.value for row in run.harness.result.rows}

	@staticmethod
	def section(run: UpdatesRun, title: str) -> Any:
		assert run.harness.result is not None
		return next((section for section in run.harness.result.sections if section.title == title), None)

	def test_a_report_run_has_status_information_the_counts_and_the_pending_table(self) -> None:
		run = UpdatesRun(UpdatesHost("ubuntu2404"))
		self.assertEqual(run.run(), ExitCode.OK, run.text)
		assert run.harness.result is not None
		self.assertEqual(run.harness.result.status, ResultStatus.INFO)
		rows = self.rows(run)
		self.assertEqual({label: value for label, value in rows.items() if label != "Host"}, {"Mode": "report", "Pending": "5", "Security": "3"})
		pending = self.section(run, "Pending updates")
		self.assertTrue(pending.monospace)
		self.assertRegex(pending.text.splitlines()[0], r"Package\s+Installed\s+Available\s+Security\s+Source")
		self.assertIsNone(self.section(run, "Installed"))
		self.assertEqual(ResultReview.repeats(run.harness.result), [])

	def test_an_apply_run_reports_the_installed_count_and_names(self) -> None:
		run = UpdatesRun(UpdatesHost("ubuntu2404"))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.OK, run.text)
		assert run.harness.result is not None
		self.assertEqual(run.harness.result.status, ResultStatus.SUCCESS)
		rows = self.rows(run)
		self.assertEqual([label for label in rows if label not in ("Host", "Changes applied", "Reboot needed")], ["Mode", "Pending", "Security"])
		self.assertEqual((rows["Mode"], rows["Pending"], rows["Security"]), ("apply", "5 -> 0", "3 -> 0"))
		self.assertEqual(sorted(self.section(run, "Installed").text.split(", ")), ["libc6", "linux-image-generic", "openssh-server", "tzdata", "vim-tiny"])
		self.assertIsNone(self.section(run, "Pending updates"), "one section: the installed names")
		self.assertEqual(ResultReview.repeats(run.harness.result), [])
		run.harness.assert_no_secret_leaks()

	def test_a_declined_apply_installs_nothing_and_reports_no_installed_row(self) -> None:
		run = UpdatesRun(UpdatesHost("debian12"))
		self.assertEqual(run.run("mode=apply", confirm=False), ExitCode.DECLINED, run.text)
		assert run.harness.result is not None
		self.assertEqual(run.harness.result.status, ResultStatus.INFO)
		self.assertRegex(self.rows(run)["Pending"], r"^\d+$", "no after value without an install")
		self.assertIsNone(self.section(run, "Installed"))

	def test_each_apt_batch_reports_progress_before_it_runs(self) -> None:
		many = [Pkg(f"lib{index:03d}-with-a-long-package-name-for-batching", "amd64", "1", "2", True, "noble-security") for index in range(120)]
		run = UpdatesRun(UpdatesHost("ubuntu2404", pending=many))
		self.assertEqual(run.run("mode=apply", "scope=security", confirm=True), ExitCode.OK, run.text)
		total = len(run.host.applied)
		self.assertGreater(total, 3)
		steps = [(fraction, message) for fraction, message in run.harness.progress if message is not None and message.startswith("Installing batch")]
		self.assertEqual(steps, [(number / total, f"Installing batch {number + 1} of {total}") for number in range(total)])


class FailureTests(unittest.TestCase):
	def test_a_package_manager_lock_is_a_failed_step_with_the_holder_text_and_no_retry(self) -> None:
		for distro, lock, holder in (("debian12", APT_LOCK, "held by process 4242"), ("sles15", ZYPPER_LOCK, "pid 5151"), ("rhel9", DNF_LOCK, "holding the yum lock")):
			run = UpdatesRun(UpdatesHost(distro, lock=lock))
			self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.FAILED, f"{distro}: {run.text}")
			self.assertIn("locked by another process (not retried)", run.text, distro)
			self.assertIn(holder, run.text, distro)
			self.assertIn("failed", run.text, distro)
			self.assertEqual(len(run.host.applied), 1, distro)
			self.assertEqual(run.harness.remote.interrupts, 0, distro)

	def test_a_lock_during_the_listing_stops_the_run_with_the_holder_text(self) -> None:
		for distro, lock, holder in (("debian12", APT_LOCK, "held by process 4242"), ("sles15", ZYPPER_LOCK, "pid 5151")):
			run = UpdatesRun(UpdatesHost(distro, list_failure=(100, lock)))
			self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.FAILED, f"{distro}: {run.text}")
			self.assertIn("locked by another process (not retried)", run.text, distro)
			self.assertIn(holder, run.text, distro)
			self.assertEqual(run.changes(), [], distro)

	def test_a_timeout_gives_the_limit_summary_and_one_interrupt(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9", timeout_at=1))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.FAILED, run.text)
		self.assertEqual(run.harness.remote.interrupts, 1)
		self.assertIn("Limit reached, 0 of 1 changes applied", run.text)
		self.assertIn("installed before it: unknown", run.text)
		self.assertIn("Reboot needed: unknown", run.text)
		self.assertEqual(run.calls[-1], "dnf upgrade -y")

	def test_a_timeout_of_a_later_apt_batch_names_the_packages_of_the_finished_batches(self) -> None:
		many = [Pkg(f"lib{index:03d}-with-a-long-package-name-for-batching", "amd64", "1", "2", True, "noble-security") for index in range(120)]
		batches = UPDATES.Batches.of([pkg.name for pkg in many])
		self.assertGreater(len(batches), 3)
		run = UpdatesRun(UpdatesHost("ubuntu2404", pending=many, timeout_at=3))
		self.assertEqual(run.run("mode=apply", "scope=security", confirm=True), ExitCode.FAILED, run.text)
		self.assertEqual(run.harness.remote.interrupts, 1)
		self.assertEqual(len(run.host.applied), 3)
		self.assertIn("Limit reached", run.text)
		done = [name for batch in batches[:2] for name in batch]
		self.assertIn(done[0], run.text)
		self.assertIn(done[-1], run.text)
		self.assertNotIn(batches[2][0], run.text.split("installed before it:")[1].split("(the package manager")[0])
		for line in run.harness.remote.lines():
			self.assertLessEqual(len(line.encode()), 2048)

	def test_a_modified_config_file_prompt_gets_its_own_message(self) -> None:
		run = UpdatesRun(
			UpdatesHost("debian12", apply_output="dpkg: error processing package openssh-server (--configure):\n end of file on stdin at conffile prompt\n", apply_exit=100)
		)
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.FAILED, run.text)
		self.assertIn("a modified configuration file needs your decision", run.text)
		self.assertIn("dpkg --configure -a", run.text)

	def test_zypper_restarting_itself_asks_for_a_second_run(self) -> None:
		run = UpdatesRun(UpdatesHost("sles15", apply_output="Zypper has been updated; restart needed.\n", apply_exit=103))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.FAILED, run.text)
		self.assertIn("run this script again", run.text)

	def test_a_plain_failure_shows_the_exit_code_and_the_tail(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9", apply_output="Error: Transaction test error:\n  file /usr/bin/x conflicts\n", apply_exit=1))
		self.assertEqual(run.run("mode=apply", confirm=True), ExitCode.FAILED, run.text)
		self.assertIn("failed (exit 1)", run.text)
		self.assertIn("conflicts", run.text)


class RefusalTests(unittest.TestCase):
	def test_a_non_ssh_tab_is_refused_before_anything_runs(self) -> None:
		run = UpdatesRun(UpdatesHost("rhel9"))
		run.harness.remote.tab = TabFacts(7, True, "terminal", "connected", "s-1", "Telnet")
		self.assertEqual(run.run(), ExitCode.REFUSED, run.text)
		self.assertEqual(run.calls, [])

	def test_unknown_parameters_and_values_are_refused(self) -> None:
		for argument in ("mode=install", "scope=none", "refresh=maybe", "packages=bash"):
			run = UpdatesRun(UpdatesHost("rhel9"))
			self.assertEqual(run.run(argument), ExitCode.REFUSED, f"{argument}: {run.text}")
			self.assertEqual(run.changes(), [], argument)


# endregion

if __name__ == "__main__":
	unittest.main()
