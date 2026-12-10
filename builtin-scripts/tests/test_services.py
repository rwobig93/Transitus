"""Tests of `linux/32-services.py`: list, pick, status and journal, and the guarded restart or reload with verification, over the
authored fixtures of every distribution (`tests/fixtures/<distro>/services`) and a small stateful host for the changes."""

# region Imports

# Python native packages
import shlex
import unittest
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import ModuleType
from typing import cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import BatchRead, CommandResult, ExitCode, PrivilegeMode, ResultStatus, SysadminRunner
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.testing import (
	DISTROS,
	SSH_TAB,
	Answer,
	CommandTable,
	FakeBinding,
	FakeRemote,
	FakeTransitusClient,
	FakeUi,
	FixtureSet,
	Harness,
	InvalidAnswer,
	Invocation,
	ProbeOutput,
	ResultReview,
	ScriptLoader,
)

# endregion

# region Globals

SLUG = "services"
FAILED = {"rhel9": "httpd.service", "fedora41": "nginx.service", "debian12": "postgresql@15-main.service", "ubuntu2404": "nginx.service", "sles15": "postfix.service"}
SSH = {"rhel9": "sshd.service", "fedora41": "sshd.service", "debian12": "ssh.service", "ubuntu2404": "ssh.service", "sles15": "sshd.service"}
LIST = "systemctl list-units --type=service {} --no-legend --plain --no-pager"
SHOW_PROPS = "--property=Names,ActiveState,SubState,CanReload,UnitFileState"
PLAN_DIALOG = "Planned changes"
NETWORK_DIALOG = "manages the network"

# endregion


# region Classes


@dataclass
class ServicesHost:
	"""Answers the commands that change a unit and the `is-active` polls after a change. `answers` is what successive polls see
	after the change (the last one repeats); before a change the fixtures answer."""

	answers: list[str] = field(default_factory=lambda: ["active"])
	changes: list[str] = field(default_factory=list)
	polls: int = 0

	def __call__(self, invocation: Invocation) -> Answer | None:
		words = invocation.words
		if len(words) == 3 and words[:2] in (("systemctl", "restart"), ("systemctl", "reload")):
			self.changes.append(invocation.display)
			return Answer(CommandResult(0, ""), mutates=True)
		if words == ("sleep", "2"):
			return Answer(CommandResult(0, ""), mutates=False)
		if len(words) == 3 and words[:2] == ("systemctl", "is-active") and self.changes:
			state = self.answers[min(self.polls, len(self.answers) - 1)]
			self.polls += 1
			return Answer(CommandResult(0 if state == "active" else 3, state + "\n"), mutates=False)
		return None


class UnitAnswers:
	"""The read-only answers for one unit that the fixtures do not hold (they win over the fixtures: the table is first match)."""

	@staticmethod
	def of(
		unit: str, *, active: str = "active", sub: str = "running", can_reload: str = "yes", names: str | None = None, dependents: bool = True, lines: int = 30
	) -> dict[str, CommandResult]:
		show = f"Names={names or unit}\nActiveState={active}\nSubState={sub}\nCanReload={can_reload}\nUnitFileState=enabled\n"
		tree = f"{unit}\n" + ("● ├─watcher.service\n" if dependents else "") + "● └─multi-user.target\n"
		return {
			f"systemctl show {unit} --no-pager {SHOW_PROPS}": CommandResult(0, show),
			f"systemctl status {unit} --no-pager -n 20": CommandResult(0 if active == "active" else 3, f"● {unit} - A unit\n     Active: {active} ({sub})\n"),
			f"journalctl -u {unit} -n {lines} --no-pager": CommandResult(0, f"Oct 21 10:00:00 host {unit}[1]: started\n"),
			f"systemctl is-enabled {unit}": CommandResult(0, "enabled\n"),
			f"systemctl list-dependencies --reverse --no-pager {unit}": CommandResult(0, tree),
		}

	@staticmethod
	def listing(scope_filter: str, rows: list[str]) -> dict[str, CommandResult]:
		return {LIST.format(scope_filter): CommandResult(0, "".join(row + "\n" for row in rows))}


class ServicesCase(unittest.TestCase):
	script: ModuleType

	@classmethod
	def setUpClass(cls) -> None:
		cls.script = ScriptLoader.load(SLUG)

	def prepare(
		self, distro: str = "rhel9", *, uid: int = 1000, sudo: str | None = "cached", overrides: Mapping[str, CommandResult] | None = None, host: ServicesHost | None = None
	) -> Harness:
		harness = Harness(distro=distro, uid=uid)
		for display, result in (overrides or {}).items():
			harness.table.add_exact(display, result, mutates=False)
		if host is not None:
			harness.table.add_handler(host)
		FixtureSet.load(distro, SLUG).install(harness.table)
		if sudo == "cached":
			harness.table.with_sudo_cached()
		elif sudo == "password":
			harness.table.with_sudo_password()
		return harness

	def run_task(self, harness: Harness, *arguments: str, action_dialog: str | None = "inspect") -> ExitCode:
		"""Runs the task; without an `action` argument the action dialog follows the pick and is answered with `action_dialog`."""
		if action_dialog is not None and not any(argument.startswith("action=") for argument in arguments):
			harness.ui.answer("select", action_dialog)
		return harness.run(self.script.ServicesTask(), arguments)

	@staticmethod
	def displays(harness: Harness) -> list[str]:
		"""The commands that ran, each part of a batched read as its own line."""
		shown: list[str] = []
		for call in harness.remote.calls:
			parts = BatchRead.split(tuple(shlex.split(call.display)))
			shown += [shlex.join(words) for _, words in parts] if parts is not None else [call.display]
		return shown

	@staticmethod
	def text(harness: Harness) -> str:
		return "\n".join(harness.output)

	@staticmethod
	def changes(harness: Harness) -> list[str]:
		return [call.display for call in harness.remote.calls if call.mutates]

	def pick(self, harness: Harness, unit: str | None, *confirms: bool) -> Harness:
		harness.ui.answer("select", unit)
		if confirms:
			harness.ui.answer("confirm", *confirms)
		return harness


class ListTests(unittest.TestCase):
	def test_hostile_rows_are_dropped_and_only_valid_service_names_are_listed(self) -> None:
		script = ScriptLoader.load(SLUG)
		lines = [
			"foo;rm.service loaded failed failed hostile",
			"foo bar.service loaded failed failed spaced",
			"-evil.service loaded failed failed dash",
			"$(id).service loaded failed failed subst",
			"`id`.service loaded failed failed tick",
			"evil\x1b[31m.service loaded failed failed escape",
			"../up.service loaded failed failed dots",
			"foo.socket loaded active listening not a service",
			"short.service loaded",
			"",
			"good.service loaded failed failed Good",
			"good.service loaded failed failed Good again",
			"● bullet.service loaded failed failed With a bullet",
			"app@1.service loaded active running Instance",
			"esc\\x2dname.service loaded active running Escaped",
		]
		rows = script.UnitList.parse("\n".join(lines))
		self.assertEqual([row.unit for row in rows], ["app@1.service", "bullet.service", "esc\\x2dname.service", "good.service"])
		self.assertEqual(rows[1].description, "With a bullet")

	def test_the_ssh_and_network_guards_match_every_name_of_a_unit(self) -> None:
		guard = ScriptLoader.load(SLUG).UnitGuard
		for names in (["sshd.service"], ["ssh.service"], ["SSHD.service"], ["sshd@2222.service"], ["x.service", "ssh.service"], ["ssh.socket"], ["sshd.socket"]):
			self.assertTrue(guard.is_ssh(names), names)
		for names in (["httpd.service"], ["sshd-keygen.service"], ["sshfs.service"], ["ssh-agent.service"]):
			self.assertFalse(guard.is_ssh(names), names)
		for names in (["NetworkManager.service"], ["systemd-networkd.service"], ["networking.service"], ["wicked.service"], ["firewalld.service"]):
			self.assertTrue(guard.is_network(names), names)
		self.assertFalse(guard.is_network(["httpd.service"]))


class InspectTests(ServicesCase):
	def test_every_distro_lists_picks_and_shows_status_journal_and_enablement_without_a_change(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				unit = FAILED[distro]
				harness = self.pick(self.prepare(distro, sudo=None), unit)
				code = self.run_task(harness)
				self.assertEqual(code, ExitCode.OK, harness.output)
				self.assertEqual(
					self.displays(harness)[1:],
					[
						"systemctl is-system-running",
						LIST.format("--state=failed"),
						f"systemctl show {unit} --no-pager {SHOW_PROPS}",
						f"systemctl status {unit} --no-pager -n 20",
						f"journalctl -u {unit} -n 30 --no-pager",
						f"systemctl is-enabled {unit}",
					],
				)
				self.assertEqual([call.display for call in harness.remote.calls if call.mutates is not False], [])
				self.assertEqual([call.mode for call in harness.remote.calls if call.mode not in (None, PrivilegeMode.NONE)], [])
				text = self.text(harness)
				self.assertIn("Active: failed (Result: exit-code)", text)
				self.assertIn("Failed to start", text)
				self.assertIn("nothing to do", text)
				self.assertEqual([option.value for option in harness.ui.prompts[0].options], [unit])
				harness.ui.assert_all_used()
				harness.assert_no_secret_leaks()

	def test_status_exit_three_is_an_inactive_unit_not_a_failed_run(self) -> None:
		harness = self.pick(self.prepare(), "httpd.service")
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		self.assertIn("systemctl status httpd.service --no-pager -n 20", self.displays(harness))
		self.assertIn("Active: failed", self.text(harness))

	def test_status_of_a_missing_unit_is_a_failure(self) -> None:
		overrides = {"systemctl status httpd.service --no-pager -n 20": CommandResult(4, "Unit httpd.service could not be found.\n")}
		harness = self.pick(self.prepare(overrides=overrides), "httpd.service")
		self.assertEqual(self.run_task(harness), ExitCode.FAILED)
		self.assertIn("could not be found", self.text(harness))

	def test_scope_running_and_all_use_their_own_listing(self) -> None:
		harness = self.pick(self.prepare("debian12", sudo=None, overrides=UnitAnswers.of("ssh.service")), "ssh.service")
		self.assertEqual(self.run_task(harness, "scope=running"), ExitCode.OK, harness.output)
		self.assertIn(LIST.format("--state=running"), self.displays(harness))
		self.assertIn("ssh.service", [option.value for option in harness.ui.prompts[0].options])
		harness = self.pick(self.prepare("debian12", sudo=None), "postgresql@15-main.service")
		self.assertEqual(self.run_task(harness, "scope=all", "action=inspect"), ExitCode.OK, harness.output)
		self.assertIn(LIST.format("--all"), self.displays(harness))
		values = [option.value for option in harness.ui.prompts[0].options]
		self.assertIn("rc-local.service", values)

	def test_log_lines_sets_the_journal_length(self) -> None:
		harness = self.pick(self.prepare(sudo=None), "httpd.service")
		self.assertEqual(self.run_task(harness, "log_lines=10"), ExitCode.OK, harness.output)
		self.assertIn("journalctl -u httpd.service -n 10 --no-pager", self.displays(harness))

	def test_a_bad_parameter_is_refused_before_any_listing(self) -> None:
		for argument in ("log_lines=4", "log_lines=201", "scope=everything", "action=stop", "unit=sshd.service"):
			with self.subTest(argument=argument):
				harness = self.prepare()
				self.assertEqual(self.run_task(harness, argument), ExitCode.REFUSED)
				self.assertFalse([display for display in self.displays(harness) if display.startswith("systemctl list-units")])

	def test_hostile_list_rows_never_reach_a_command(self) -> None:
		rows = [
			"foo;rm.service loaded failed failed hostile",
			"foo bar.service loaded failed failed spaced",
			"-evil.service loaded failed failed dash",
			"$(id).service loaded failed failed",
			"good.service loaded failed failed Good",
		]
		overrides = {**UnitAnswers.listing("--state=failed", rows), **UnitAnswers.of("good.service")}
		harness = self.pick(self.prepare(sudo=None, overrides=overrides), "good.service")
		self.assertEqual(self.run_task(harness), ExitCode.OK, harness.output)
		self.assertEqual([option.value for option in harness.ui.prompts[0].options], ["good.service"])
		for display in self.displays(harness)[1:]:
			for hostile in (";", "$(", "evil", "foo"):
				self.assertNotIn(hostile, display)

	def test_an_empty_list_ends_with_nothing_to_do_and_no_dialog(self) -> None:
		harness = self.prepare(overrides={LIST.format("--state=failed"): CommandResult(0, "")})
		self.assertEqual(self.run_task(harness), ExitCode.OK, harness.output)
		self.assertIn("No services found for scope failed", self.text(harness))
		self.assertEqual(harness.ui.prompts, [])

	def test_a_dismissed_pick_changes_nothing(self) -> None:
		harness = self.pick(self.prepare(), None)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.OK, harness.output)
		self.assertIn("no service was picked", self.text(harness))
		self.assertEqual(self.changes(harness), [])


class CommandCountTests(ServicesCase):
	"""The reads of an inspect run are two batches: the state check with the list, then the unit's show, status, journal and enablement."""

	def test_an_inspect_run_types_three_commands_after_the_probe(self) -> None:
		harness = self.pick(self.prepare(sudo=None), FAILED["rhel9"])
		self.assertEqual(self.run_task(harness), ExitCode.OK, harness.output)
		self.assertEqual(len(harness.remote.calls), 3, [call.display for call in harness.remote.calls])
		self.assertEqual(len(self.displays(harness)), 7)

	def test_the_prompts_are_one_short_line_each(self) -> None:
		harness = self.pick(self.prepare(sudo=None), FAILED["rhel9"])
		self.run_task(harness)
		self.assertTrue(all(len(prompt.text.splitlines()) == 1 and len(prompt.text) < 110 for prompt in harness.ui.prompts), [prompt.text for prompt in harness.ui.prompts])


class ActionDialogTests(ServicesCase):
	def test_the_unit_is_picked_first_and_the_action_dialog_follows_the_status(self) -> None:
		unit = FAILED["rhel9"]
		harness = self.pick(self.prepare(sudo=None), unit)
		self.assertEqual(self.run_task(harness), ExitCode.OK, harness.output)
		self.assertEqual([prompt.dialog for prompt in harness.ui.prompts], ["select", "select"])
		self.assertIn("Which service?", harness.ui.prompts[0].text)
		self.assertIn(f"What to do with {unit} (", harness.ui.prompts[1].text)
		shown = next(event for event in harness.log.runs() if "transitus-batch show" in event.text)
		first, second = harness.log.prompts("select")
		self.assertLess(first.position, shown.position)
		self.assertLess(shown.position, second.position, "the status is shown before the action is asked")
		harness.ui.assert_all_used()

	def test_a_normal_unit_offers_inspect_restart_and_reload(self) -> None:
		harness = self.pick(self.prepare(sudo=None), FAILED["rhel9"])
		self.run_task(harness)
		self.assertEqual([option.value for option in harness.ui.prompts[1].options], ["inspect", "restart", "reload"])

	def test_an_ssh_unit_is_not_offered_the_restart(self) -> None:
		overrides = {**UnitAnswers.listing("--state=running", ["sshd.service loaded active running OpenSSH server daemon"]), **UnitAnswers.of("sshd.service")}
		harness = self.pick(self.prepare("rhel9", overrides=overrides), "sshd.service")
		self.assertEqual(self.run_task(harness, "scope=running"), ExitCode.OK, harness.output)
		self.assertEqual([option.value for option in harness.ui.prompts[1].options], ["inspect", "reload"])

	def test_a_preset_action_shows_no_dialog(self) -> None:
		harness = self.pick(self.prepare(host=ServicesHost()), FAILED["rhel9"], True)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.OK, harness.output)
		self.assertEqual(len(harness.ui.prompts), 2, "the unit pick and the plan confirm only")
		self.assertEqual([prompt.dialog for prompt in harness.ui.prompts], ["select", "confirm"])

	def test_the_chosen_restart_is_planned_and_confirmed_like_the_parameter(self) -> None:
		host = ServicesHost()
		harness = self.pick(self.prepare(host=host), FAILED["rhel9"], True)
		self.assertEqual(self.run_task(harness, action_dialog="restart"), ExitCode.OK, harness.output)
		self.assertEqual(host.changes, [f"systemctl restart {FAILED['rhel9']}"])
		self.assertEqual(len(harness.ui.texts("confirm")), 1)

	def test_a_closed_action_dialog_ends_without_changes(self) -> None:
		host = ServicesHost()
		harness = self.pick(self.prepare(host=host), FAILED["rhel9"])
		harness.ui.answer("select", None)
		self.assertEqual(self.run_task(harness, action_dialog=None), ExitCode.OK, harness.output)
		self.assertIn("no value was picked for `action`", self.text(harness))
		self.assertEqual(host.changes, [])
		self.assertEqual(self.changes(harness), [])
		self.assertEqual(harness.ui.texts("confirm"), [])


class LargeListTests(ServicesCase):
	"""A list over the 200 options of one dialog is narrowed by part of the service name first."""

	@staticmethod
	def rows(count: int, *extra: str) -> list[str]:
		return [f"svc{index:03d}.service loaded active running Service {index}" for index in range(count)] + [f"{name} loaded active running Special" for name in extra]

	def prepare_large(self, rows: list[str], *units: str) -> Harness:
		overrides = {**UnitAnswers.listing("--all", rows), **{key: value for unit in units for key, value in UnitAnswers.of(unit).items()}}
		return self.prepare("debian12", sudo=None, overrides=overrides)

	def test_a_filter_narrows_250_services_below_the_option_limit(self) -> None:
		harness = self.prepare_large(self.rows(250, "special-a.service", "special-b.service"), "special-a.service")
		harness.ui.answer("text", "SPECIAL").answer("select", "special-a.service")
		self.assertEqual(self.run_task(harness, "scope=all", "action=inspect"), ExitCode.OK, harness.output)
		(filter_prompt,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "text"]
		self.assertIn("252 services match", filter_prompt.text)
		(select,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "select"]
		self.assertEqual([option.value for option in select.options], ["special-a.service", "special-b.service"])
		self.assertIn("2 services, scope all", select.text)

	def test_a_filter_that_still_matches_too_many_is_asked_again(self) -> None:
		harness = self.prepare_large(self.rows(250), "svc249.service")
		harness.ui.answer("text", "svc", "svc2").answer("select", "svc249.service")
		self.assertEqual(self.run_task(harness, "scope=all", "action=inspect"), ExitCode.OK, harness.output)
		self.assertEqual(len([prompt for prompt in harness.ui.prompts if prompt.dialog == "text"]), 2)
		(select,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "select"]
		self.assertEqual(len(select.options), 50)

	def test_the_select_never_carries_more_than_the_option_limit(self) -> None:
		harness = self.prepare_large(self.rows(250), "svc000.service")
		harness.ui.answer("text", "svc0").answer("select", "svc000.service")
		self.assertEqual(self.run_task(harness, "scope=all", "action=inspect"), ExitCode.OK, harness.output)
		(select,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "select"]
		self.assertEqual(len(select.options), 100)

	def test_a_filter_that_matches_nothing_refuses_and_names_the_filter(self) -> None:
		harness = self.prepare_large(self.rows(250))
		harness.ui.answer("text", "nosuchname")
		self.assertEqual(self.run_task(harness, "scope=all"), ExitCode.REFUSED, harness.output)
		self.assertIn("no service name contains `nosuchname`", self.text(harness))
		self.assertEqual([prompt.dialog for prompt in harness.ui.prompts], ["text"])

	def test_a_closed_filter_dialog_cancels_without_changes(self) -> None:
		harness = self.prepare_large(self.rows(250))
		harness.ui.answer("text", None)
		self.assertEqual(self.run_task(harness, "scope=all", "action=restart"), ExitCode.OK, harness.output)
		self.assertIn("no service name filter was given", self.text(harness))
		self.assertEqual(self.changes(harness), [])

	def test_the_filter_pattern_accepts_unit_name_characters_only(self) -> None:
		harness = self.prepare_large(self.rows(250))
		harness.ui.answer("text", "svc;id")
		with self.assertRaises(InvalidAnswer):
			self.run_task(harness, "scope=all")

	def test_a_unit_name_over_the_option_value_limit_is_not_offered(self) -> None:
		long_name = "a" * 195 + ".service"
		harness = self.prepare_large([*self.rows(3), f"{long_name} loaded active running Long"], "svc001.service")
		harness.ui.answer("select", "svc001.service")
		self.assertEqual(self.run_task(harness, "scope=all", "action=inspect"), ExitCode.OK, harness.output)
		(select,) = harness.ui.prompts
		self.assertEqual([option.value for option in select.options], ["svc000.service", "svc001.service", "svc002.service"])
		self.assertIn("1 service(s) with a unit name over 200 characters are not offered", self.text(harness))

	def test_a_list_within_the_limit_asks_no_filter(self) -> None:
		harness = self.prepare_large(self.rows(200), "svc007.service")
		harness.ui.answer("select", "svc007.service")
		self.assertEqual(self.run_task(harness, "scope=all", "action=inspect"), ExitCode.OK, harness.output)
		self.assertEqual([prompt.dialog for prompt in harness.ui.prompts], ["select"])


class SystemdTests(ServicesCase):
	def assert_refused_before_listing(self, harness: Harness) -> None:
		"""The state check and the unit list are one read; the refusal comes before anything is offered or inspected."""
		self.assertEqual(self.run_task(harness), ExitCode.REFUSED, harness.output)
		self.assertFalse([display for display in self.displays(harness) if display.startswith(("systemctl show", "systemctl status"))])
		self.assertIn("systemd", self.text(harness))
		self.assertEqual(harness.ui.prompts, [])

	def test_a_host_without_systemctl_is_refused(self) -> None:
		class NoSystemctl(ProbeOutput):
			def text(self) -> str:
				return super().text().replace("\nsystemctl\n", "\n")

		harness = self.prepare()
		harness.remote = FakeRemote(harness.table, probe=NoSystemctl("rhel9", 1000), log=harness.log, vault=harness.vault)
		harness.binding = FakeBinding(harness.remote, harness.ui)
		self.assert_refused_before_listing(harness)
		self.assertEqual(len(self.displays(harness)), 1)

	def test_a_host_where_systemd_is_not_the_init_system_is_refused(self) -> None:
		for state in (CommandResult(1, "offline\n"), CommandResult(127, "bash: systemctl: command not found\n"), CommandResult(1, "unknown\n"), CommandResult(1, "")):
			with self.subTest(state=state):
				harness = self.prepare(overrides={"systemctl is-system-running": state})
				self.assert_refused_before_listing(harness)

	def test_degraded_and_running_hosts_are_fine(self) -> None:
		for state in ("running", "degraded", "starting"):
			with self.subTest(state=state):
				harness = self.pick(self.prepare(overrides={"systemctl is-system-running": CommandResult(0 if state == "running" else 1, state + "\n")}), "httpd.service")
				self.assertEqual(self.run_task(harness), ExitCode.OK, harness.output)


class RestartTests(ServicesCase):
	def test_every_distro_restarts_confirms_verifies_and_summarises(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				unit = FAILED[distro]
				host = ServicesHost()
				harness = self.pick(self.prepare(distro, host=host), unit, True)
				code = self.run_task(harness, "action=restart")
				self.assertEqual(code, ExitCode.OK, harness.output)
				self.assertEqual(host.changes, [f"systemctl restart {unit}"])
				self.assertEqual(self.changes(harness), [f"systemctl restart {unit}"])
				change = next(call for call in harness.remote.calls if call.mutates)
				self.assertEqual(change.mode, PrivilegeMode.SUDO_CACHED)
				self.assertIn(f"systemctl is-active {unit}", self.displays(harness))
				self.assertEqual(self.displays(harness).count("sleep 2"), 1)
				harness.log.assert_pure_before_confirm()
				confirm = harness.log.prompts("confirm")[0]
				restart = next(event for event in harness.log.runs() if event.text.startswith("systemctl restart"))
				self.assertLess(confirm.position, restart.position)
				self.assertIn(f"Restart {unit}", harness.ui.texts("confirm")[0])
				self.assertNotIn("systemctl restart", harness.ui.texts("confirm")[0])
				self.assertIn(f"Command: systemctl restart {unit}", self.text(harness))
				self.assertIn("services that depend on it: 1", harness.ui.texts("confirm")[0])
				text = self.text(harness)
				self.assertIn(f"{unit} is active again", text)
				self.assertIn("is-active before: failed, after: active", text)
				self.assertIn("Outcome: applied", text)
				harness.ui.assert_all_used()
				harness.assert_no_secret_leaks()

	def test_a_root_login_needs_no_sudo(self) -> None:
		host = ServicesHost()
		harness = self.pick(self.prepare(uid=0, sudo=None, host=host), "httpd.service", True)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.OK, harness.output)
		self.assertEqual(host.changes, ["systemctl restart httpd.service"])
		self.assertFalse([line for line in harness.remote.lines()[1:] if "sudo" in line])

	def test_a_unit_that_becomes_active_on_the_second_poll_passes(self) -> None:
		host = ServicesHost(["activating", "active"])
		harness = self.pick(self.prepare(host=host), "httpd.service", True)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.OK, harness.output)
		self.assertEqual(host.polls, 2)

	def test_a_unit_that_stays_down_fails_the_step_and_the_summary_holds_the_journal(self) -> None:
		for last in ("activating", "failed"):
			with self.subTest(last=last):
				host = ServicesHost([last])
				harness = self.pick(self.prepare(host=host), "httpd.service", True)
				self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.FAILED, harness.output)
				self.assertEqual(host.polls, 3)
				self.assertEqual(self.displays(harness).count("sleep 2"), 3)
				summary = harness.output[-1]
				self.assertIn("Outcome: failed", summary)
				self.assertIn("httpd.service is not active after the restart", summary)
				self.assertIn("journalctl -u httpd.service -n 30:", summary)
				self.assertIn("Failed to start The Apache HTTP Server.", summary)
				self.assertIn("systemctl status httpd.service:", summary)
				self.assertIn(f"after: {last}", summary)
				self.assertNotIn("is active again", summary)
				journal = [call for call in harness.remote.calls if call.display.startswith("journalctl -u httpd.service -n 30")]
				self.assertEqual([call.mode for call in journal][-1], PrivilegeMode.SUDO_CACHED)

	def test_a_declined_confirm_applies_nothing(self) -> None:
		host = ServicesHost()
		harness = self.pick(self.prepare(host=host), "httpd.service", False)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.DECLINED, harness.output)
		self.assertEqual(host.changes, [])
		self.assertEqual(self.changes(harness), [])
		harness.log.assert_nothing_applied_after_decline()
		self.assertIn("declined, nothing was changed", self.text(harness))

	def test_dry_run_only_stops_before_the_confirm(self) -> None:
		host = ServicesHost()
		harness = self.pick(self.prepare(host=host), "httpd.service")
		self.assertEqual(self.run_task(harness, "action=restart", "dry_run_only=true"), ExitCode.OK, harness.output)
		self.assertEqual(host.changes, [])
		self.assertEqual(harness.log.prompts("confirm"), [])
		self.assertIn("dry run only, nothing was changed", self.text(harness))
		self.assertIn("Restart httpd.service", self.text(harness))
		harness.log.assert_pure_before_confirm()

	def test_the_sudo_password_is_asked_once_and_never_typed_as_a_word_of_a_command(self) -> None:
		host = ServicesHost()
		harness = self.pick(self.prepare(sudo="password", host=host), "httpd.service", True)
		harness.ui.answer("secret", True)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.OK, harness.output)
		self.assertEqual(harness.remote.secret_feeds, 1)
		self.assertEqual(len(harness.ui.texts("secret")), 1)
		self.assertEqual(host.changes, ["systemctl restart httpd.service"])
		harness.assert_no_secret_leaks()
		harness.ui.assert_all_used()

	def test_dependents_are_counted_from_the_reverse_dependency_list(self) -> None:
		overrides = UnitAnswers.of("httpd.service", active="failed", sub="failed", dependents=False)
		harness = self.pick(self.prepare(overrides=overrides, host=ServicesHost()), "httpd.service", True)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.OK, harness.output)
		self.assertIn("services that depend on it: 0", harness.ui.texts("confirm")[0])

	def test_a_network_unit_warning_joins_the_plan_confirmation(self) -> None:
		unit = "NetworkManager.service"
		for second in (True, False):
			with self.subTest(second=second):
				host = ServicesHost()
				rows = [f"{unit} loaded active running Network Manager"]
				harness = self.prepare(overrides={**UnitAnswers.listing("--state=failed", rows), **UnitAnswers.of(unit)}, host=host)
				harness.ui.answer("select", unit).answer("confirm", second, matching=NETWORK_DIALOG)
				self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.OK if second else ExitCode.DECLINED, harness.output)
				self.assertEqual(host.changes, [f"systemctl restart {unit}"] if second else [])
				self.assertIn(PLAN_DIALOG, harness.ui.texts("confirm")[0])
				self.assertEqual(len(harness.log.prompts("confirm")), 1)
				harness.ui.assert_all_used()

	def test_reload_of_a_unit_without_reload_support_or_a_stopped_unit_is_refused(self) -> None:
		for overrides, reason in (
			(UnitAnswers.of("httpd.service", can_reload="no"), "does not support reload"),
			(UnitAnswers.of("httpd.service", active="failed", sub="failed"), "nothing to reload"),
		):
			with self.subTest(reason=reason):
				host = ServicesHost()
				harness = self.pick(self.prepare(overrides=overrides, host=host), "httpd.service")
				self.assertEqual(self.run_task(harness, "action=reload"), ExitCode.REFUSED, harness.output)
				self.assertIn(reason, self.text(harness))
				self.assertEqual(host.changes, [])


class ResultTests(ServicesCase):
	@staticmethod
	def rows(harness: Harness) -> dict[str, str]:
		assert harness.result is not None
		return {row.label: row.value for row in harness.result.rows}

	def test_a_restart_reports_the_service_the_states_and_the_action(self) -> None:
		harness = self.pick(self.prepare(host=ServicesHost()), "httpd.service", True)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.OK, harness.output)
		self.assertEqual(
			{label: value for label, value in self.rows(harness).items() if label not in ("Host", "Changes applied")},
			{"Service": "httpd.service", "State": "failed -> active", "Action": "restart (0 s)"},
		)
		assert harness.result is not None
		self.assertEqual([section.title for section in harness.result.sections if section.title == "Why it is not active"], [])
		self.assertEqual(ResultReview.repeats(harness.result), [])
		harness.assert_no_secret_leaks()

	def test_an_inspect_run_reports_the_state_without_an_after(self) -> None:
		harness = self.pick(self.prepare(), "httpd.service")
		self.assertEqual(self.run_task(harness), ExitCode.OK, harness.output)
		rows = self.rows(harness)
		self.assertEqual((rows["Service"], rows["State"], rows["Action"]), ("httpd.service", "failed", "inspect"))

	def test_a_unit_that_stays_down_adds_the_why_section_with_status_and_journal(self) -> None:
		harness = self.pick(self.prepare(host=ServicesHost(["failed"])), "httpd.service", True)
		self.assertEqual(self.run_task(harness, "action=restart"), ExitCode.FAILED, harness.output)
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.ERROR)
		self.assertEqual(self.rows(harness)["State"], "failed -> failed")
		why = next(section for section in harness.result.sections if section.title == "Why it is not active")
		self.assertTrue(why.monospace)
		self.assertIn("systemctl status httpd.service:", why.text or "")
		self.assertIn("journalctl -u httpd.service -n 30:", why.text or "")
		self.assertIn("Failed to start The Apache HTTP Server.", why.text or "")

	def test_the_polling_reports_each_poll_with_a_rising_fraction(self) -> None:
		harness = self.pick(self.prepare(host=ServicesHost(["activating", "activating", "failed"])), "httpd.service", True)
		self.run_task(harness, "action=restart")
		waiting = [(fraction, message) for fraction, message in harness.progress if message is not None and message.startswith("Waiting for httpd")]
		self.assertEqual(waiting, [(1 / 3, "Waiting for httpd.service (1 of 3)"), (2 / 3, "Waiting for httpd.service (2 of 3)"), (1.0, "Waiting for httpd.service (3 of 3)")])

	def test_a_unit_that_is_active_on_the_first_poll_stops_polling(self) -> None:
		harness = self.pick(self.prepare(host=ServicesHost()), "httpd.service", True)
		self.run_task(harness, "action=restart")
		waiting = [message for _, message in harness.progress if message is not None and message.startswith("Waiting for httpd")]
		self.assertEqual(waiting, ["Waiting for httpd.service (1 of 3)"])


class SshGuardTests(ServicesCase):
	def ssh_harness(self, distro: str, unit: str, host: ServicesHost | None = None, names: str | None = None, sshd_t: CommandResult | None = None) -> Harness:
		overrides = {**UnitAnswers.listing("--state=running", [f"{unit} loaded active running OpenBSD Secure Shell server"]), **UnitAnswers.of(unit, names=names)}
		if sshd_t is not None:
			overrides["sshd -t"] = sshd_t
		return self.prepare(distro, overrides=overrides, host=host)

	def test_restarting_an_ssh_unit_is_refused_and_reload_is_named_instead(self) -> None:
		for distro in DISTROS:
			for unit in (SSH[distro], "sshd@2222.service", "ssh.service", "sshd.service"):
				with self.subTest(distro=distro, unit=unit):
					host = ServicesHost()
					harness = self.pick(self.ssh_harness(distro, unit, host), unit)
					self.assertEqual(self.run_task(harness, "scope=running", "action=restart"), ExitCode.REFUSED, harness.output)
					self.assertEqual(host.changes, [])
					self.assertFalse([display for display in self.displays(harness) if display.startswith("systemctl restart")])
					self.assertEqual([call.display for call in harness.remote.calls if call.mutates is not False], [])
					self.assertIn("would cut this tab's own session", self.text(harness))
					self.assertIn("action=reload", self.text(harness))
					self.assertEqual(harness.log.prompts("confirm"), [])

	def test_an_alias_of_the_ssh_unit_is_refused_too(self) -> None:
		host = ServicesHost()
		harness = self.pick(self.ssh_harness("debian12", "remote-login.service", host, names="remote-login.service ssh.service"), "remote-login.service")
		self.assertEqual(self.run_task(harness, "scope=running", "action=restart"), ExitCode.REFUSED, harness.output)
		self.assertEqual(host.changes, [])

	def test_inspecting_an_ssh_unit_is_allowed(self) -> None:
		harness = self.pick(self.ssh_harness("rhel9", "sshd.service"), "sshd.service")
		self.assertEqual(self.run_task(harness, "scope=running"), ExitCode.OK, harness.output)

	def test_reload_runs_after_sshd_t_and_the_confirm_and_verifies(self) -> None:
		for distro in DISTROS:
			with self.subTest(distro=distro):
				unit = SSH[distro]
				host = ServicesHost()
				harness = self.pick(self.ssh_harness(distro, unit, host), unit, True)
				self.assertEqual(self.run_task(harness, "scope=running", "action=reload"), ExitCode.OK, harness.output)
				self.assertEqual(host.changes, [f"systemctl reload {unit}"])
				self.assertEqual(self.changes(harness), [f"systemctl reload {unit}"])
				self.assertFalse([display for display in self.displays(harness) if display.startswith("systemctl restart")])
				test = next(event for event in harness.log.runs() if event.text == "sshd -t")
				confirm = harness.log.prompts("confirm")[0]
				reload = next(event for event in harness.log.runs() if event.text.startswith("systemctl reload"))
				self.assertLess(test.position, confirm.position)
				self.assertLess(confirm.position, reload.position)
				self.assertEqual(test.mutates, False)
				harness.log.assert_pure_before_confirm()
				self.assertIn("sshd -t accepted the configuration", harness.ui.texts("confirm")[0])
				self.assertIn(f"{unit} is active again", self.text(harness))

	def test_a_failing_sshd_t_blocks_the_reload(self) -> None:
		for result in (CommandResult(255, "/etc/ssh/sshd_config line 12: Bad configuration option: Foo\n"), CommandResult(127, "env: 'sshd': No such file or directory\n")):
			with self.subTest(exit=result.exit_code):
				host = ServicesHost()
				harness = self.pick(self.ssh_harness("debian12", "ssh.service", host, sshd_t=result), "ssh.service")
				self.assertEqual(self.run_task(harness, "scope=running", "action=reload"), ExitCode.REFUSED, harness.output)
				self.assertEqual(host.changes, [])
				self.assertEqual(harness.log.prompts("confirm"), [])
				self.assertIn("was blocked", self.text(harness))
				self.assertFalse([display for display in self.displays(harness) if display.startswith("systemctl re")])


class SourceTests(unittest.TestCase):
	def test_only_one_builder_changes_the_host_and_nothing_builds_shell_text(self) -> None:
		source = ScriptLoader.path_of(SLUG).read_text(encoding="utf-8")
		self.assertEqual(source.count("mutates=True"), 1)
		self.assertNotIn("Command.sh", source)
		self.assertNotIn("write_file", source)
		self.assertIn("mutating = True", source)
		self.assertIn("probe_needs_root = False", source)


class SdkRunTests(ServicesCase):
	def test_a_restart_through_the_fake_sdk_client(self) -> None:
		host = ServicesHost()
		table = CommandTable().add_handler(host)
		FixtureSet.load("debian12", SLUG).install(table).with_sudo_cached()
		ui = FakeUi().answer("select", "postgresql@15-main.service").answer("confirm", True)
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("debian12", 1000))
		lines: list[str] = []
		code = SysadminRunner(SdkBinding(cast(TransitusClient, client), SSH_TAB.tab), argv=["action=restart"], out=lines.append).run(self.script.ServicesTask())
		self.assertEqual(code, ExitCode.OK, lines)
		self.assertEqual(host.changes, ["systemctl restart postgresql@15-main.service"])
		self.assertEqual([call.display for call in client.terminal.calls if call.mutates], ["systemctl restart postgresql@15-main.service"])
		self.assertTrue(client.closed)
		self.assertIn("postgresql@15-main.service is active again", "\n".join(lines))
		client.vault.assert_absent("\n".join(lines) + repr(client.calls), "the run log or the SDK calls")
		ui.assert_all_used()


# endregion
