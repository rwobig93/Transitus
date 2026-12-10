"""Tests of the built-in script `21-docker-cleanup.py`: previews are pure, nothing is pruned before the confirmation, named volumes need a typed
confirmation, the commands carry the keep label, sudo and rootless hosts are told apart and the reclaimed sizes are read from each prune's output."""

# region Imports

# Python native packages
import re
import shlex
import shutil
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType
from typing import Any, ClassVar

# Local packages
from transitus_sysadmin import BatchRead, CommandResult, ExitCode, PrivilegeMode, ResultStatus
from transitus_sysadmin.testing import CommandTable, Fixture, FixtureSet, Harness, InvalidAnswer, Invocation, Reply, ResultReview, ScriptLoader

# endregion

# region Globals

SLUG = "docker-cleanup"
FIXTURE_ROOT = Path(__file__).resolve().parent / "fixtures" / SLUG
DF = "docker system df --format '{{json .}}'"
VERSION = "docker version --format '{{.Server.Version}}'"
ANONYMOUS_ONE = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
ANONYMOUS_TWO = "9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f30211203f4e5d6c7b8a9"
WEB_ID = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
DB_ID = "b2c3d4e5f6071829a3b4c5d6e7f8091ab2c3d4e5f6071829a3b4c5d6e7f8091a"
WEB_LOG = f"/var/lib/docker/containers/{WEB_ID}/{WEB_ID}-json.log"
DB_LOG = f"/var/lib/docker/containers/{DB_ID}/local-logs/container.log"
PREVIEW = (
	"engine-docker",
	"version-docker",
	"info-rootful",
	"info-rootdir",
	"ps-exited",
	"images-dangling",
	"volumes-dangling",
	"networks",
	"builder-du",
	"ps-all",
	"inspect-logs",
	"stat-logs",
)
PRUNES = ("prune-containers", "prune-images-dangling", "prune-images-unused", "prune-build-cache", "prune-networks", "prune-volumes", "truncate")
DEFAULT_AREAS = ["containers", "dangling_images", "build_cache", "networks"]
KEEP = "'label!=transitus.keep'"

# endregion


# region Classes


class Fixtures:
	"""Reads `tests/fixtures/docker-cleanup/*.txt` (no distro level) through `FixtureSet`, which wants `<distro>/<slug>/`: the files are
	copied once into a temporary folder of that shape and kept in memory, by file name without `.txt`. `folder` names a subfolder, such as
	`captured/docker29` (output recorded from a real engine)."""

	__loaded: ClassVar[dict[str, dict[str, Fixture]]] = {}

	def __init__(self, folder: str = "") -> None:
		self.__folder = folder

	def __all(self) -> dict[str, Fixture]:
		if self.__folder not in self.__loaded:
			with tempfile.TemporaryDirectory(prefix="transitus-docker-fixtures-") as temp:
				folder = Path(temp) / "rhel9" / SLUG
				shutil.copytree(FIXTURE_ROOT / self.__folder, folder)
				self.__loaded[self.__folder] = {fixture.path.stem: fixture for fixture in FixtureSet.load("rhel9", SLUG, Path(temp)).fixtures}
		return self.__loaded[self.__folder]

	def output(self, stem: str) -> str:
		return self.__all()[stem].output

	def stems(self) -> tuple[str, ...]:
		return tuple(self.__all())

	def install(self, table: CommandTable, stems: tuple[str, ...], *, engine: str = "docker", mutates: bool = False) -> CommandTable:
		for stem in stems:
			fixture = self.__all()[stem]
			command = fixture.command.replace("docker", engine, 1) if engine != "docker" else fixture.command
			pattern = re.compile(command) if fixture.is_regex else CommandTable.exact(command)
			table.add(pattern, CommandResult(fixture.exit_code, fixture.output), mutates=mutates)
		return table


class DockerCase(unittest.TestCase):
	script: ModuleType

	@classmethod
	def setUpClass(cls) -> None:
		cls.script = ScriptLoader.load(SLUG)

	def setUp(self) -> None:
		self.fixtures = Fixtures()

	def task(self) -> Any:
		return self.script.DockerCleanupTask()

	def host(self, *, uid: int = 1000, stems: tuple[str, ...] = PREVIEW, group_member: bool = True, rules: Sequence[tuple[re.Pattern[str], Reply]] = ()) -> Harness:
		"""A rootful Docker host. `group_member` False models a user outside the docker group: docker answers `permission denied` unless it runs
		through sudo."""
		harness = Harness(uid=uid)
		table = harness.table.with_sudo_cached()
		# A table answers with the first rule that matches, so the overrides of a test go in before the fixtures.
		for pattern, reply in rules:
			table.add(pattern, reply, mutates=False)
		before, after = self.fixtures.output("df-before"), self.fixtures.output("df-after")
		remote = harness.remote
		table.add_exact(DF, lambda _: CommandResult(0, after if any(call.mutates for call in remote.calls) else before), mutates=False)
		if not group_member:
			denied = self.fixtures.output("version-denied")
			table.add_exact(VERSION, lambda invocation: CommandResult(1, denied) if invocation.mode in (None, PrivilegeMode.NONE) else CommandResult(0, "27.3.1\n"), mutates=False)
		self.fixtures.install(table, stems)
		self.fixtures.install(table, PRUNES, mutates=True)
		return harness

	def run_task(self, harness: Harness, *argv: str) -> ExitCode:
		return harness.run(self.task(), list(argv))

	@staticmethod
	def parts(call: Any) -> list[str]:
		"""The commands of one call: the parts of a batched read, or the command itself."""
		batch = BatchRead.split(tuple(shlex.split(call.display)))
		return [shlex.join(words) for _, words in batch] if batch is not None else [call.display]

	@classmethod
	def displays(cls, harness: Harness) -> list[str]:
		"""Every command that ran, each part of a batched read as its own line."""
		return [display for call in harness.remote.calls for display in cls.parts(call)]

	@staticmethod
	def mutating(harness: Harness) -> list[str]:
		return [call.display for call in harness.remote.calls if call.mutates]

	@staticmethod
	def offered(harness: Harness) -> list[str]:
		(prompt,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "checklist"]
		return [option.value for option in prompt.options if not option.disabled]

	@staticmethod
	def greyed(harness: Harness) -> dict[str, str]:
		(prompt,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "checklist"]
		return {option.value: option.description or "" for option in prompt.options if option.disabled}

	@staticmethod
	def output(harness: Harness) -> str:
		return "\n".join(harness.output)


class CommandCountTests(DockerCase):
	"""The preview is the host probe, one engine check, one daemon read and one batched inventory read; the dialogs hold a short line plus the steps."""

	def test_the_preview_before_the_checklist_takes_four_commands(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", None)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		shown = [call.display for call in harness.remote.calls]
		self.assertEqual(len(shown), 4, "\n".join(shown))
		self.assertEqual(len([call for call in harness.remote.calls if BatchRead.split(tuple(shlex.split(call.display))) is not None]), 2)
		self.assertGreater(len(self.displays(harness)), 8)

	def test_the_checklist_text_is_one_short_line_and_the_commands_go_to_the_log(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["containers", "networks"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		self.assertEqual(harness.ui.texts("checklist"), ["Choose what to clean"])
		(dialog,) = harness.ui.texts("confirm")
		self.assertNotIn("&&", dialog)
		self.assertNotIn("prune -f", dialog)
		self.assertIn(f"Note: Prune unused networks: docker network prune -f --filter {KEEP}", self.output(harness))


class AreaTests(DockerCase):
	def test_the_default_areas_are_pruned_with_the_keep_label_and_no_all_flag(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", [*DEFAULT_AREAS, "volumes"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		applied = self.mutating(harness)
		self.assertEqual(
			applied,
			[
				f"docker volume prune -f --filter {KEEP}",
				f"docker image prune -f --filter until=168h --filter {KEEP}",
				f"docker network prune -f --filter {KEEP}",
				"docker builder prune -f --filter until=168h",
				f"docker container prune -f --filter until=168h --filter {KEEP}",
			],
		)
		self.assertFalse(any("--all" in line for line in applied))
		self.assertTrue(all(KEEP in line for line in applied if " builder " not in line))
		self.assertFalse(any("transitus.keep" in line for line in applied if " builder " in line))
		self.harness_clean(harness)

	def test_the_checklist_offers_each_area_with_its_default(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", None)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		(prompt,) = harness.ui.prompts
		defaults = {option.value: option.checked for option in prompt.options}
		self.assertEqual(
			defaults,
			{"containers": True, "dangling_images": True, "unused_images": False, "build_cache": True, "networks": True, "volumes": False},
		)
		labels = {option.value: option.label or "" for option in prompt.options}
		self.assertIn("3 found", labels["containers"])
		self.assertIn("2 found", labels["dangling_images"])
		self.assertEqual(labels["volumes"], "Unused volumes: 2 (anonymous unused volumes)")
		self.assertEqual(self.mutating(harness), [])

	def test_no_prune_names_a_container_image_or_volume(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", [*DEFAULT_AREAS, "unused_images", "volumes"]).answer("confirm", True)
		self.run_task(harness)
		joined = "\n".join(self.mutating(harness))
		for name in ("7d1e0c9b4a21", "old_build_job", "4d5e6f708192", ANONYMOUS_ONE, ANONYMOUS_TWO, "pgdata", "appnet"):
			self.assertNotIn(name, joined)
		previews = [display for display in self.displays(harness) if display.startswith("docker ps -a ")]
		self.assertEqual(len(previews), 1)
		self.assertIn("status=exited", previews[0])
		self.assertIn("status=created", previews[0])
		self.assertNotIn("status=running", previews[0])

	def test_unused_images_use_the_all_flag_and_the_age_filter(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["unused_images"]).answer("confirm", True)
		self.run_task(harness)
		self.assertEqual(self.mutating(harness), [f"docker image prune -f -a --filter until=168h --filter {KEEP}"])

	def test_the_until_parameter_reaches_the_age_filters(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["containers", "build_cache"]).answer("confirm", True)
		self.run_task(harness, "until=24")
		self.assertEqual(self.mutating(harness), ["docker builder prune -f --filter until=24h", f"docker container prune -f --filter until=24h --filter {KEEP}"])

	def test_until_zero_removes_whatever_the_age_and_adds_no_age_filter(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["containers", "unused_images", "build_cache"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness, "until=0"), ExitCode.OK, self.output(harness))
		self.assertEqual(
			self.mutating(harness),
			[f"docker image prune -f -a --filter {KEEP}", "docker builder prune -f", f"docker container prune -f --filter {KEEP}"],
		)
		self.assertIn("of any age", self.output(harness))
		self.assertNotIn("older than 0h", self.output(harness))

	def test_nothing_to_clean_asks_nothing_and_runs_nothing(self) -> None:
		empty = '{"Active":"0","Reclaimable":"0B","Size":"0B","TotalCount":"0","Type":"Images"}'
		quiet = (
			"docker ps -a --filter status=exited --filter status=created --format '{{.ID}} {{.Names}} {{.Status}}'",
			"docker images --filter dangling=true --format '{{.ID}} {{.Repository}} {{.Size}}'",
			"docker volume ls --filter dangling=true --format '{{.Name}}'",
			"docker builder du",
		)
		rules: list[tuple[re.Pattern[str], Reply]] = [(CommandTable.exact(display), CommandResult(0, "")) for display in quiet]
		rules += [
			(CommandTable.exact("docker network ls --format '{{.ID}} {{.Name}}'"), CommandResult(0, "1a2b3c4d5e6f bridge\n")),
			(CommandTable.exact(DF), CommandResult(0, empty + "\n")),
		]
		harness = self.host(rules=rules)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		self.assertEqual(harness.ui.prompts, [])
		self.assertIn("nothing to do", self.output(harness))

	def harness_clean(self, harness: Harness) -> None:
		harness.assert_no_secret_leaks()
		harness.log.assert_pure_before_confirm()
		harness.ui.assert_all_used()


class SafetyTests(DockerCase):
	def test_the_dry_run_is_pure_and_lists_what_it_found(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["containers", "dangling_images", "networks", "volumes"])
		self.assertEqual(self.run_task(harness, "dry_run_only=true"), ExitCode.OK)
		self.assertEqual(self.mutating(harness), [])
		harness.log.assert_pure_before_confirm()
		self.assertEqual(harness.ui.prompts[-1].dialog, "checklist")
		text = self.output(harness)
		self.assertIn("dry run only, nothing was changed", text)
		for listed in ("old_build_job", "broken_web", "4d5e6f708192", ANONYMOUS_ONE, ANONYMOUS_TWO, "appnet"):
			self.assertIn(listed, text)
		self.assertTrue(all(event.mutates is False for event in harness.log.runs() if event.mutates is not None))

	def test_a_declined_confirmation_applies_nothing(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", DEFAULT_AREAS).answer("confirm", False)
		self.assertEqual(self.run_task(harness), ExitCode.DECLINED)
		self.assertEqual(self.mutating(harness), [])
		harness.log.assert_nothing_applied_after_decline()
		self.assertIn("declined", self.output(harness))

	def test_the_confirmation_carries_the_danger_flag(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["networks"]).answer("confirm", False)
		self.run_task(harness)
		(confirm,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "confirm"]
		self.assertTrue(confirm.danger)
		self.assertIn("docker network prune -f", self.output(harness))

	def test_the_plan_lists_every_command(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", [*DEFAULT_AREAS, "volumes"]).answer("confirm", False)
		self.run_task(harness)
		text = self.output(harness)
		for command in ("docker container prune -f", "docker image prune -f", "docker builder prune -f", "docker network prune -f", "docker volume prune -f"):
			self.assertIn(command, text)

	def test_hostile_parameters_are_refused_before_any_docker_command(self) -> None:
		for argument in (
			"until=168h;reboot",
			"until=1d",
			"until=-5h",
			"until=$(id)h",
			"truncate_logs_over=1G;reboot",
			"truncate_logs_over=$(id)",
			"truncate_logs_over=1 G",
			"truncate_logs_over=-1G",
			"until=1.5",
			"until=24h",
			"until=168hours",
			"until=100000",
			"volumes_scope=everything",
			"engine=rkt",
			"until=1234567",
			"log_threshold=1G",
			"truncate_logs=true",
		):
			with self.subTest(argument=argument):
				harness = self.host()
				self.assertEqual(self.run_task(harness, argument), ExitCode.REFUSED)
				self.assertEqual(self.mutating(harness), [])
				self.assertFalse(any(display.startswith(("docker", "sh -c 'command -v")) for display in self.displays(harness)))
				self.assertEqual(harness.ui.prompts, [])

	def test_invalid_hours_are_refused_with_a_message_that_says_what_is_expected(self) -> None:
		for argument, expected in (
			("until=100000", "expected a value from 0 to 99999"),
			("until=-5", "expected a value from 0 to 99999"),
			("until=24h", "expected a whole number"),
			("until=1.5", "expected a whole number"),
		):
			with self.subTest(argument=argument):
				harness = self.host()
				self.assertEqual(self.run_task(harness, argument), ExitCode.REFUSED)
				self.assertIn(f"parameter `until`: {expected}", self.output(harness))

	def test_the_removed_parameter_names_are_unknown(self) -> None:
		for argument in ("log_threshold=1G", "truncate_logs=true"):
			with self.subTest(argument=argument):
				harness = self.host()
				self.assertEqual(self.run_task(harness, argument), ExitCode.REFUSED)
				self.assertIn(f"unknown parameter `{argument.split('=')[0]}`", self.output(harness))
				self.assertIn("truncate_logs_over", self.output(harness))

	def test_an_empty_truncate_logs_over_keeps_log_truncation_off_and_a_size_turns_it_on(self) -> None:
		off = self.host()
		off.ui.answer("checklist", ["containers"]).answer("confirm", True)
		self.assertEqual(self.run_task(off, "truncate_logs_over="), ExitCode.OK)
		self.assertNotIn("logs", self.offered(off))
		self.assertFalse(any(display.startswith(("docker inspect", "stat ", "truncate")) for display in self.displays(off)))
		on = self.host()
		on.ui.answer("checklist", ["containers"]).answer("confirm", True)
		self.assertEqual(self.run_task(on, "truncate_logs_over=100M"), ExitCode.OK)
		self.assertIn("logs", self.offered(on))

	def test_a_bad_log_size_names_the_accepted_forms(self) -> None:
		harness = self.host()
		self.assertEqual(self.run_task(harness, "truncate_logs_over=1 G"), ExitCode.REFUSED)
		self.assertIn("parameter `truncate_logs_over`: expected a size such as 100M or 1G", self.output(harness))

	def test_the_age_value_is_the_only_text_in_a_filter(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", DEFAULT_AREAS).answer("confirm", True)
		self.run_task(harness, "until=48")
		for line in self.mutating(harness):
			self.assertRegex(line, r"^docker [a-z]+ prune -f( --filter (until=48h|'label!=transitus\.keep'))+$")


class VolumeTests(DockerCase):
	def named_run(self, *answers: str | None) -> Harness:
		harness = self.host()
		harness.ui.answer("checklist", ["volumes"]).answer("confirm", True)
		for answer in answers:
			harness.ui.answer("text", answer)
		self.run_task(harness, "volumes_scope=all_unused")
		return harness

	def test_all_unused_needs_the_exact_typed_confirmation(self) -> None:
		harness = self.named_run("DELETE 4 VOLUMES")
		self.assertEqual(self.mutating(harness), [f"docker volume prune -f --all --filter {KEEP}"])
		(typed,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "text"]
		self.assertEqual(typed.pattern, "^DELETE 4 VOLUMES$")
		self.assertEqual(sum(line.count("--all") for line in self.mutating(harness)), 1)
		self.assertIn("Total reclaimed: 700.0 MB", self.output(harness))

	def test_a_dismissed_typed_confirmation_applies_nothing(self) -> None:
		harness = self.named_run(None)
		self.assertEqual(self.mutating(harness), [])
		harness.log.assert_nothing_applied_after_decline()
		self.assertIn("declined", self.output(harness))

	def test_a_wrong_phrase_is_not_accepted_by_the_dialog(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["volumes"]).answer("confirm", True).answer("text", "DELETE 2 VOLUMES")
		with self.assertRaises(InvalidAnswer):
			self.run_task(harness, "volumes_scope=all_unused")
		self.assertEqual(self.mutating(harness), [])

	def test_the_plan_names_every_volume_that_would_go(self) -> None:
		harness = self.named_run(None)
		(confirm,) = [prompt for prompt in harness.ui.prompts if prompt.dialog == "text"]
		for name in (ANONYMOUS_ONE, "pgdata", "grafana-storage"):
			self.assertIn(name, confirm.text)
			self.assertIn(name, self.output(harness))
		self.assertRegex(confirm.text, r"\n\nType DELETE \d+ VOLUMES to go ahead\.$")
		self.assertIn("NAMED", self.output(harness))
		self.assertEqual(self.script.ANONYMOUS_VOLUME.fullmatch("pgdata"), None)

	def test_the_default_scope_never_lists_or_prunes_named_volumes(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["volumes"]).answer("confirm", True)
		self.run_task(harness)
		self.assertEqual(self.mutating(harness), [f"docker volume prune -f --filter {KEEP}"])
		self.assertEqual(harness.ui.prompts[-1].dialog, "confirm")
		self.assertNotIn("pgdata", harness.ui.prompts[-1].text)
		self.assertEqual([prompt for prompt in harness.ui.prompts if prompt.dialog == "text"], [])

	def test_a_volume_that_appeared_after_the_preview_stops_the_prune(self) -> None:
		first = self.fixtures.output("volumes-dangling")
		listings: list[str] = []

		def listing(_: Invocation) -> CommandResult:
			listings.append("seen")
			return CommandResult(0, first if len(listings) == 1 else first + "a-new-volume\n")

		harness = self.host(rules=[(CommandTable.exact("docker volume ls --filter dangling=true --format '{{.Name}}'"), listing)])
		harness.ui.answer("checklist", ["volumes"]).answer("confirm", True).answer("text", "DELETE 4 VOLUMES")
		self.assertEqual(self.run_task(harness, "volumes_scope=all_unused"), ExitCode.FAILED)
		self.assertEqual(self.mutating(harness), [])
		self.assertIn("appeared since the preview", self.output(harness))

	def test_docker_before_23_hides_the_volume_area(self) -> None:
		harness = self.host(stems=tuple("version-old-docker" if stem == "version-docker" else stem for stem in PREVIEW))
		harness.ui.answer("checklist", None)
		self.run_task(harness)
		self.assertNotIn("volumes", self.offered(harness))
		self.assertFalse(any("volume ls" in display for display in self.displays(harness)))
		self.assertIn("Unused volumes are hidden", self.output(harness))


class LogTests(DockerCase):
	def test_only_json_file_and_local_logs_over_the_threshold_are_truncated(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["logs"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness, "truncate_logs_over=100M"), ExitCode.OK)
		self.assertEqual(self.mutating(harness), [f"truncate -s 0 {WEB_LOG}", f"truncate -s 0 {DB_LOG}"])
		truncates = [call.line for call in harness.remote.calls if call.mutates]
		self.assertTrue(all(line.startswith("command sudo -n env ") for line in truncates))
		self.assertEqual(self.offered(harness), ["containers", "dangling_images", "unused_images", "build_cache", "networks", "volumes", "logs"])
		harness.assert_no_secret_leaks()

	def test_a_higher_threshold_leaves_the_smaller_log_alone(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["logs"]).answer("confirm", True)
		self.run_task(harness, "truncate_logs_over=1G")
		self.assertEqual(self.mutating(harness), [f"truncate -s 0 {WEB_LOG}"])

	def test_without_truncate_logs_no_log_command_runs(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["containers"]).answer("confirm", True)
		self.run_task(harness)
		self.assertNotIn("logs", self.offered(harness))
		self.assertFalse(any(display.startswith(("docker inspect", "stat ", "truncate", "docker ps -aq")) for display in self.displays(harness)))

	def test_a_log_path_outside_the_docker_root_is_skipped(self) -> None:
		outside = f"/web json-file /srv/data/containers/{WEB_ID}/{WEB_ID}-json.log\n/db local /var/lib/docker/containers/{DB_ID}/../../../etc/shadow\n"
		harness = self.host(rules=[(re.compile(r"^docker inspect --format"), CommandResult(0, outside))])
		harness.ui.answer("checklist", None)
		self.run_task(harness, "truncate_logs_over=100M")
		self.assertNotIn("logs", self.offered(harness))
		self.assertFalse(any(display.startswith(("stat ", "truncate")) for display in self.displays(harness)))
		self.assertIn("skipped", self.output(harness))

	def test_a_log_path_of_another_container_is_skipped(self) -> None:
		other = "c" * 64
		forged = f"/web json-file /var/lib/docker/containers/{other}/{other}-json.log\n/db json-file /var/lib/docker/containers/{WEB_ID}/{DB_ID}-json.log\n"
		harness = self.host(rules=[(re.compile(r"^docker inspect --format"), CommandResult(0, forged))])
		harness.ui.answer("checklist", None)
		self.run_task(harness, "truncate_logs_over=100M")
		self.assertNotIn("logs", self.offered(harness))
		self.assertFalse(any(display.startswith("truncate") for display in self.displays(harness)))

	def test_the_daemon_json_is_only_printed_never_written(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["logs"]).answer("confirm", True)
		self.run_task(harness, "truncate_logs_over=100M")
		self.assertFalse(any("daemon.json" in call.line for call in harness.remote.calls))
		text = self.output(harness)
		self.assertIn("/etc/docker/daemon.json", text)
		self.assertIn('"log-driver": "json-file"', text)
		self.assertIn('"max-size": "10m"', text)
		self.assertIn('"max-file": "3"', text)

	def test_the_plan_names_every_log_file(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["logs"]).answer("confirm", False)
		self.run_task(harness, "truncate_logs_over=100M")
		self.assertIn(WEB_LOG, self.output(harness))
		self.assertIn(DB_LOG, self.output(harness))

	def test_a_log_that_grows_the_stat_batch_is_split(self) -> None:
		ids = [f"{number:012x}" for number in range(1, 13)]
		full = [ids[number - 1] + "f" * 52 for number in range(1, 13)]
		lines = "".join(f"/c{index} json-file /var/lib/docker/containers/{value}/{value}-json.log\n" for index, value in enumerate(full))
		stats: list[str] = []

		def stat(invocation: Invocation) -> CommandResult:
			stats.append(invocation.display)
			return CommandResult(0, "".join(f"{2 * 1024**3} {word}\n" for word in invocation.words[3:]))

		harness = self.host(
			rules=[
				(re.compile(r"^docker ps -aq"), CommandResult(0, "\n".join(ids) + "\n")),
				(re.compile(r"^docker inspect --format"), CommandResult(0, lines)),
				(re.compile(r"^stat -c"), stat),
			]
		)
		harness.ui.answer("checklist", None)
		self.run_task(harness, "truncate_logs_over=100M")
		self.assertGreater(len(stats), 1)
		self.assertTrue(all(len(line) < 1500 for line in stats))
		prompt = next(prompt for prompt in harness.ui.prompts if prompt.dialog == "checklist")
		self.assertIn("12 over the threshold", next(option.label or "" for option in prompt.options if option.value == "logs"))


class PrivilegeTests(DockerCase):
	def test_a_rootless_engine_never_uses_sudo_and_offers_no_log_area(self) -> None:
		stems = tuple("info-rootless" if stem == "info-rootful" else stem for stem in PREVIEW)
		harness = self.host(stems=stems)
		harness.ui.answer("checklist", ["containers", "networks"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness, "truncate_logs_over=100M"), ExitCode.OK)
		self.assertNotIn("logs", self.offered(harness))
		self.assertFalse(any(call.line.startswith("command sudo") for call in harness.remote.calls))
		self.assertFalse(any(display.startswith(("docker inspect", "stat ", "truncate")) for display in self.displays(harness)))
		self.assertIn("rootless", self.output(harness))
		self.assertEqual(len(self.mutating(harness)), 2)

	def test_a_user_outside_the_docker_group_runs_docker_through_sudo(self) -> None:
		harness = self.host(group_member=False)
		harness.ui.answer("checklist", ["containers", "networks"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		docker_calls = [call for call in harness.remote.calls if any(display.startswith("docker ") for display in self.parts(call))]
		first, *later = docker_calls
		self.assertIn(VERSION, self.parts(first))
		self.assertFalse(first.line.startswith("command sudo"))
		self.assertTrue(later)
		self.assertTrue(all(call.line.startswith("command sudo -n env ") for call in later), [call.line for call in later])
		self.assertIn("through sudo", self.output(harness))

	def test_a_user_in_the_docker_group_uses_no_sudo_for_pruning(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["containers", "networks"]).answer("confirm", True)
		self.run_task(harness)
		self.assertFalse(any(call.line.startswith("command sudo") for call in harness.remote.calls if call.display.startswith("docker ")))

	def test_root_runs_docker_without_a_sudo_prefix(self) -> None:
		harness = self.host(uid=0)
		harness.ui.answer("checklist", ["containers", "logs"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness, "truncate_logs_over=100M"), ExitCode.OK)
		self.assertFalse(any(call.line.startswith("command sudo") for call in harness.remote.calls))
		self.assertEqual(len(self.mutating(harness)), 3)

	def test_a_stopped_daemon_is_refused_without_asking_for_sudo(self) -> None:
		stopped = CommandResult(1, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?")
		harness = self.host(rules=[(CommandTable.exact(VERSION), stopped)])
		self.assertEqual(self.run_task(harness), ExitCode.REFUSED)
		self.assertFalse(any(call.line.startswith("command sudo") for call in harness.remote.calls))
		self.assertIn("not reachable", self.output(harness))

	def test_no_engine_is_refused(self) -> None:
		harness = Harness()
		harness.table.add(r"^sh -c 'command -v", CommandResult(1, ""), mutates=False)
		self.assertEqual(self.run_task(harness), ExitCode.REFUSED)
		self.assertIn("is not installed", self.output(harness))
		self.assertEqual(harness.ui.prompts, [])


class PodmanTests(DockerCase):
	def podman(self, help_text: str, **help_by_noun: str) -> Harness:
		harness = Harness()
		table = harness.table
		table.add_exact("sh -c 'command -v \"$1\"' transitus-sh docker", CommandResult(1, ""), mutates=False)
		table.add_exact("sh -c 'command -v \"$1\"' transitus-sh podman", CommandResult(0, "/usr/bin/podman\n"), mutates=False)
		table.add_exact("podman info --format '{{.Host.Security.Rootless}}'", CommandResult(0, "true\n"), mutates=False)
		for noun, text in help_by_noun.items():
			table.add_exact(f"podman {noun} prune --help", CommandResult(0, text), mutates=False)
		table.add(r"^podman (container|image|network|volume) prune --help$", CommandResult(0, help_text), mutates=False)
		self.fixtures.install(table, ("df-before", "ps-exited", "images-dangling", "networks"), engine="podman")
		table.add(r"^podman [a-z]+ prune -f", CommandResult(0, "Total reclaimed space: 1.5GiB\n"), mutates=True)
		return harness

	FILTER_HELP = "Usage: podman prune\n  --filter stringArray   Provide filter values (e.g. 'label=<key>=<value>')\n"

	def test_podman_offers_what_its_help_confirms_and_hides_the_rest(self) -> None:
		harness = self.podman(self.FILTER_HELP)
		harness.ui.answer("checklist", ["containers", "dangling_images", "unused_images", "networks"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness, "engine=podman"), ExitCode.OK)
		self.assertEqual(self.offered(harness), ["containers", "dangling_images", "unused_images", "networks"])
		self.assertEqual(
			self.mutating(harness),
			[
				f"podman image prune -f --filter until=168h --filter {KEEP}",
				f"podman image prune -f -a --filter until=168h --filter {KEEP}",
				f"podman network prune -f --filter {KEEP}",
				f"podman container prune -f --filter until=168h --filter {KEEP}",
			],
		)
		self.assertEqual(sorted(self.greyed(harness)), ["build_cache", "volumes"])
		self.assertIn("podman has no verified build cache prune", self.greyed(harness)["build_cache"])
		self.assertIn("also remove named ones", self.greyed(harness)["volumes"])
		text = self.output(harness)
		self.assertNotIn("Stopped containers is hidden", text)
		self.assertIn("Build cache is hidden", text)
		self.assertIn("Unused volumes are hidden", text)
		self.assertFalse(any(call.line.startswith("command sudo") for call in harness.remote.calls))

	def test_an_area_whose_help_lacks_the_filters_is_greyed_out_and_cannot_be_ticked(self) -> None:
		harness = self.podman(self.FILTER_HELP, container="Usage: podman container prune\n  -f, --force   Do not prompt for confirmation\n")
		harness.ui.answer("checklist", ["containers"])
		with self.assertRaises(InvalidAnswer):
			self.run_task(harness, "engine=podman")
		self.assertEqual(self.offered(harness), ["dangling_images", "unused_images", "networks"])
		self.assertIn("`podman container prune --help` does not confirm --filter, label", self.greyed(harness)["containers"])
		self.assertEqual(self.mutating(harness), [])

	def test_podman_hides_every_area_whose_help_does_not_name_the_filters(self) -> None:
		for help_text, missing in (
			("Usage: podman prune\n  -f, --force   Do not prompt for confirmation\n", "--filter, label"),
			("Usage: podman prune\n  --filter stringArray   Provide filter values\n", "label"),
		):
			with self.subTest(missing=missing):
				harness = self.podman(help_text)
				self.assertEqual(self.run_task(harness, "engine=podman"), ExitCode.OK)
				self.assertEqual(harness.ui.prompts, [])
				self.assertEqual(self.mutating(harness), [])
				self.assertEqual(self.output(harness).count(f"does not confirm {missing}"), 3)

	def test_the_engine_parameter_picks_podman_over_docker(self) -> None:
		harness = self.host(rules=[(CommandTable.exact("sh -c 'command -v \"$1\"' transitus-sh podman"), CommandResult(1, ""))])
		self.assertEqual(self.run_task(harness, "engine=podman"), ExitCode.REFUSED)
		self.assertFalse(any(display.startswith("docker ") for display in self.displays(harness)))


class ReclaimedTests(DockerCase):
	def test_reclaimed_space_is_read_in_decimal_and_binary_units(self) -> None:
		parser = self.script.ReclaimedParser
		self.assertEqual(parser.parse("Deleted Containers:\nabc\n\nTotal reclaimed space: 1.2GB\n"), 1_200_000_000)
		self.assertEqual(parser.parse("Total reclaimed space: 1.5GiB"), 1_610_612_736)
		self.assertEqual(parser.parse("Total reclaimed space: 120.4MB"), 120_400_000)
		self.assertEqual(parser.parse("Total reclaimed space: 0B"), 0)
		self.assertEqual(parser.parse("Total reclaimed space: 12.29kB\r\n"), 12_290)
		self.assertEqual(parser.parse("ID  RECLAIMABLE\nTotal:\t900MB\n"), 900_000_000)
		self.assertIsNone(parser.parse("Deleted Networks:\nappnet\n"))
		self.assertIsNone(parser.parse("Total reclaimed space: lots"))

	def test_df_sizes_with_a_percentage_are_read(self) -> None:
		snapshot = self.script.DfSnapshot.parse(self.fixtures.output("df-before"))
		images = snapshot.row("Images")
		self.assertEqual((images.total, images.active, images.size, images.reclaimable), (9, 3, 2_600_000_000, 1_200_000_000))
		self.assertEqual(snapshot.reclaimable("Build Cache"), 900_000_000)
		self.assertEqual(snapshot.reclaimable("Nothing"), 0)

	def test_an_unreadable_df_fails_the_preview(self) -> None:
		harness = self.host(rules=[(CommandTable.exact(DF), CommandResult(0, "not json\n"))])
		self.assertEqual(self.run_task(harness), ExitCode.FAILED)
		self.assertEqual(self.mutating(harness), [])

	def test_the_summary_adds_up_each_prune_and_compares_df(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", [*DEFAULT_AREAS, "unused_images", "volumes"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		text = self.output(harness)
		# 120.4 MB + 1.5 GB + 1.5 GiB + 900 MB + 700 MB = 4,831,012,736 bytes
		self.assertIn("Total reclaimed: 4.8 GB", text)
		self.assertRegex(text, r"containers\s+120\.4 MB\s+from the prune output")
		self.assertRegex(text, r"unused_images\s+1\.6 GB")
		self.assertRegex(text, r"networks\s+not reported")
		self.assertRegex(text, r"Images\s+2\.6 GB\s+1\.0 GB\s+1\.2 GB\s+0 B")
		self.assertIn("run the cleanup again", text)
		self.assertEqual(self.displays(harness).count(DF), 2)

	def test_log_truncation_reports_the_size_found_at_preview(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["logs"]).answer("confirm", True)
		self.run_task(harness, "truncate_logs_over=100M")
		self.assertRegex(self.output(harness), r"logs\s+2\.8 GB\s+estimated from the log size at preview")


class ResultTests(DockerCase):
	def test_an_applied_run_reports_the_engine_the_total_and_the_per_area_table_once(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", [*DEFAULT_AREAS, "unused_images", "volumes"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		result = harness.result
		assert result is not None
		rows = {row.label: row.value for row in result.rows}
		self.assertEqual([label for label in rows if label not in ("Host", "Changes applied")], ["Engine", "Total reclaimed"])
		self.assertEqual((rows["Engine"], rows["Total reclaimed"], rows["Changes applied"]), ("docker", "4.8 GB", "6 of 6"))
		per_area = result.sections[0]
		self.assertEqual(per_area.title, "Reclaimed per area")
		self.assertTrue(per_area.monospace)
		self.assertRegex(per_area.text or "", r"Area\s+Reclaimed\s+How measured")
		self.assertRegex(per_area.text or "", r"containers\s+120\.4 MB\s+from the prune output")
		self.assertNotIn("docker system df before and after", [section.title for section in result.sections])
		self.assertRegex(self.output(harness), r"Images\s+2\.6 GB\s+1\.0 GB\s+1\.2 GB\s+0 B", "the df comparison stays in the log")
		self.assertEqual(ResultReview.repeats(result), [])
		harness.assert_no_secret_leaks()

	def test_the_recommended_log_options_are_a_result_note(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", ["logs"]).answer("confirm", True)
		self.run_task(harness, "truncate_logs_over=100M")
		assert harness.result is not None
		notes = next(section for section in harness.result.sections if section.title == "Notes")
		self.assertIn("Recommended /etc/docker/daemon.json", notes.text or "")
		self.assertEqual(ResultReview.repeats(harness.result), [])

	def test_a_declined_run_reports_information_and_no_total(self) -> None:
		harness = self.host()
		harness.ui.answer("checklist", list(DEFAULT_AREAS)).answer("confirm", False)
		self.run_task(harness)
		result = harness.result
		assert result is not None
		self.assertEqual(result.status, ResultStatus.INFO)
		self.assertNotIn("Total reclaimed", {row.label for row in result.rows})

	def test_the_log_scan_reports_one_progress_step_per_inspect_batch(self) -> None:
		ids = [f"{number:012x}" for number in range(1, 46)]
		harness = self.host(rules=[(re.compile(r"^docker ps -aq"), CommandResult(0, "\n".join(ids) + "\n")), (re.compile(r"^docker inspect --format"), CommandResult(0, ""))])
		harness.ui.answer("checklist", None)
		self.run_task(harness, "truncate_logs_over=100M")
		steps = [(fraction, message) for fraction, message in harness.progress if message is not None and message.startswith("Inspecting containers")]
		self.assertEqual(steps, [(1 / 3, "Inspecting containers (batch 1 of 3)"), (2 / 3, "Inspecting containers (batch 2 of 3)"), (1.0, "Inspecting containers (batch 3 of 3)")])


class RecordedOutputTests(DockerCase):
	"""The script's parsers and the whole task over output recorded from real engines: `tests/fixtures/docker-cleanup/captured/<engine>`,
	each file naming the image it was recorded on (Docker 29.1.3 and Podman 4.9.3 on Ubuntu 24.04, Docker 20.10.24 and Podman 4.3.1 on
	Debian 12, Podman 5.8.9 on Fedora 44)."""

	# Folders that are not a preview or prune answer of their own.
	SKIPPED = frozenset({"version-denied", "df-before", "df-after", "builder-du-after"})

	def recorded(self, folder: str, *, builder_du: str | None = None) -> Harness:
		"""A host that answers with the recorded output of `folder`; `builder_du` takes `docker builder du` from another recorded folder."""
		fixtures = Fixtures(f"captured/{folder}")
		engine = "podman" if folder.startswith("podman") else "docker"
		harness = Harness(uid=1000)
		table = harness.table.with_sudo_cached()
		remote = harness.remote
		before, after = fixtures.output("df-before"), fixtures.output("df-after")
		table.add_exact(f"{engine} system df --format '{{{{json .}}}}'", lambda _: CommandResult(0, after if any(call.mutates for call in remote.calls) else before), mutates=False)
		skipped = self.SKIPPED | ({"builder-du"} if builder_du else set())
		if builder_du:
			table.add_exact("docker builder du", CommandResult(0, Fixtures(f"captured/{builder_du}").output("builder-du")), mutates=False)
		stems = tuple(stem for stem in fixtures.stems() if stem not in skipped)
		fixtures.install(table, tuple(stem for stem in stems if not stem.startswith("prune-")), engine=engine)
		fixtures.install(table, tuple(stem for stem in stems if stem.startswith("prune-")), engine=engine, mutates=True)
		return harness

	def rows(self, folder: str, stem: str) -> list[tuple[str, int, int, int, int]]:
		snapshot = self.script.DfSnapshot.parse(Fixtures(f"captured/{folder}").output(stem))
		return [(row.kind, row.total, row.active, row.size, row.reclaimable) for row in snapshot.rows]

	def test_system_df_is_read_from_every_recorded_engine(self) -> None:
		recorded = {
			"docker29": [("Images", 4, 1, 13_270_000, 5_495), ("Containers", 5, 1, 20_480, 16_380), ("Local Volumes", 2, 0, 0, 0), ("Build Cache", 0, 0, 0, 0)],
			"docker20": [("Images", 4, 1, 7_929_000, 7_929_000), ("Containers", 5, 1, 0, 0), ("Local Volumes", 2, 0, 0, 0), ("Build Cache", 0, 0, 0, 0)],
			"docker29-buildkit": [("Images", 3, 0, 18_400_000, 9_536_000), ("Containers", 0, 0, 0, 0), ("Local Volumes", 0, 0, 0, 0), ("Build Cache", 7, 0, 11_980_000, 2_142_000)],
			# Podman 4.3 prints the sizes as plain byte counts, later versions as text such as `6.385MB (100%)`.
			"podman43": [("Images", 3, 1, 9_926_040, 7_940_544), ("Containers", 3, 1, 24, 12), ("Local Volumes", 1, 0, 0, 0)],
			"podman49": [("Images", 3, 1, 6_385_000, 6_385_000), ("Containers", 3, 1, 21_200, 10_600), ("Local Volumes", 1, 0, 0, 0)],
			"podman58": [("Images", 3, 1, 4_335_000, 4_333_000), ("Containers", 3, 1, 22_530, 11_260), ("Local Volumes", 1, 0, 0, 0)],
		}
		for folder, rows in recorded.items():
			with self.subTest(engine=folder):
				self.assertEqual(self.rows(folder, "df-before"), rows)

	def test_everything_gone_reads_as_zero_rows(self) -> None:
		self.assertTrue(all(row[1:] == (0, 0, 0, 0) for row in self.rows("docker29", "df-after")))
		self.assertEqual(self.rows("docker29-buildkit", "df-after")[3], ("Build Cache", 4, 0, 9_842_000, 0))

	def test_the_reclaimed_size_is_read_from_the_prune_output(self) -> None:
		parse = self.script.ReclaimedParser.parse
		recorded = {
			("docker29", "prune-containers"): 16_380,
			("docker29", "prune-images-dangling"): 1_148_000,
			("docker29", "prune-images-unused"): 3_440_000,
			("docker29", "prune-volumes"): 0,
			("docker29", "prune-build-cache"): 0,
			("docker29-buildkit", "prune-build-cache"): 2_142_000,
			("docker20", "prune-images-unused"): 5_947_000,
			# Docker prints no total for networks, Podman none for anything: the ids it removed are all it says.
			("docker29", "prune-networks"): None,
			("podman49", "prune-containers"): None,
			("podman58", "prune-images-unused"): None,
		}
		for (folder, stem), size in recorded.items():
			with self.subTest(engine=folder, prune=stem):
				self.assertEqual(parse(Fixtures(f"captured/{folder}").output(stem)), size)

	def test_a_recorded_docker_29_host_offers_what_it_has_and_prunes_it(self) -> None:
		harness = self.recorded("docker29")
		harness.ui.answer("checklist", ["containers", "dangling_images", "networks", "volumes"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		self.assertEqual(self.offered(harness), ["containers", "dangling_images", "unused_images", "networks", "volumes"])
		self.assertEqual(
			self.mutating(harness),
			[
				f"docker volume prune -f --filter {KEEP}",
				f"docker image prune -f --filter until=168h --filter {KEEP}",
				f"docker network prune -f --filter {KEEP}",
				f"docker container prune -f --filter until=168h --filter {KEEP}",
			],
		)
		text = self.output(harness)
		self.assertRegex(text, r"containers\s+16\.4 kB\s+from the prune output")
		self.assertRegex(text, r"dangling_images\s+1\.1 MB\s+from the prune output")
		self.assertRegex(text, r"networks\s+not reported")

	def test_a_recorded_docker_20_host_never_offers_volumes(self) -> None:
		harness = self.recorded("docker20")
		harness.ui.answer("checklist", ["containers"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		self.assertNotIn("volumes", self.offered(harness))
		self.assertIn("Unused volumes are hidden", self.output(harness))
		self.assertEqual(self.mutating(harness), [f"docker container prune -f --filter until=168h --filter {KEEP}"])

	def test_a_recorded_host_without_buildkit_hides_the_build_cache(self) -> None:
		# `docker builder du` does not exist on Docker 20.10 or on a Docker 29 without the buildx plugin: both exit 1.
		for folder in ("docker20", "docker29"):
			with self.subTest(engine=folder):
				harness = self.recorded(folder)
				harness.ui.answer("checklist", None)
				self.run_task(harness)
				self.assertNotIn("build_cache", self.offered(harness))

	def test_the_buildkit_cache_of_a_recorded_host_is_offered_and_measured(self) -> None:
		harness = self.recorded("docker29", builder_du="docker29-buildkit")
		harness.ui.answer("checklist", ["build_cache"]).answer("confirm", True)
		self.assertEqual(self.run_task(harness), ExitCode.OK)
		self.assertIn("build_cache", self.offered(harness))
		self.assertEqual(self.mutating(harness), ["docker builder prune -f --filter until=168h"])

	def test_recorded_podman_hosts_offer_containers_images_and_networks(self) -> None:
		# The help of Podman 4.3 to 5.8 names `--filter` and `label` but never `until`, which container and image prune accept all the same;
		# volumes are not offered, because Podman's `volume prune` cannot be limited to anonymous volumes.
		for folder in ("podman43", "podman49", "podman58"):
			with self.subTest(engine=folder):
				harness = self.recorded(folder)
				harness.ui.answer("checklist", ["containers", "dangling_images", "unused_images", "networks"]).answer("confirm", True)
				self.assertEqual(self.run_task(harness, "engine=podman"), ExitCode.OK)
				self.assertEqual(self.offered(harness), ["containers", "dangling_images", "unused_images", "networks"])
				self.assertEqual(
					self.mutating(harness),
					[
						f"podman image prune -f --filter until=168h --filter {KEEP}",
						f"podman image prune -f -a --filter until=168h --filter {KEEP}",
						f"podman network prune -f --filter {KEEP}",
						f"podman container prune -f --filter until=168h --filter {KEEP}",
					],
				)


# endregion
