"""The image table of `scripts/builtin-scripts-e2e.sh`: every distro image is pinned by digest and no Rust version tag appears in the script
(`ToolchainPinCheck` scans scripts for `rust:<version>`), and the shell script and the driver agree on distributions and lanes."""

# region Imports

# Python native packages
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

# Local packages
from transitus_sysadmin import CommandResult

from .containers import SCRIPT_PATH, Container, Distro, ImageTable
from .exec_remote import Docker
from .lanes import LANES

# endregion

# region Globals

RUST_TAG = re.compile(r"\brust:\d")
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
DIGEST = "sha256:" + "a" * 64

# endregion


# region Functions


def listing() -> dict[str, list[str]]:
	"""`--list` of the script as `{"distros": [...], "lanes": [...], "default lanes": [...]}`."""
	bash = shutil.which("bash")
	if bash is None:
		raise unittest.SkipTest("bash is not available")
	text = subprocess.run([bash, str(SCRIPT_PATH), "--list"], capture_output=True, text=True, check=True).stdout
	return {key: value.split() for key, _, value in (line.partition(": ") for line in text.splitlines()) if key in ("distros", "lanes", "default lanes")}


def table_of(lines: list[str]) -> ImageTable:
	with tempfile.TemporaryDirectory() as folder:
		path = Path(folder) / "script.sh"
		path.write_text("IMAGES=(\n" + "\n".join(f'    "{line}"' for line in lines) + "\n)\n", encoding="utf-8")
		return ImageTable.read(path)


# endregion


# region Classes


class ImagePinTests(unittest.TestCase):
	def test_every_image_of_the_script_carries_a_digest(self) -> None:
		table = ImageTable.read()
		self.assertTrue(table.entries)
		self.assertEqual(table.unpinned(), [])
		for key, reference in table.entries.items():
			self.assertRegex(reference, r"@sha256:[0-9a-f]{64}$", key)

	def test_the_script_names_no_rust_version_tag(self) -> None:
		text = SCRIPT_PATH.read_text(encoding="utf-8")
		self.assertIsNone(RUST_TAG.search(text))
		for reference in ImageTable.read().entries.values():
			self.assertIsNone(RUST_TAG.search(reference))

	def test_a_reference_without_a_digest_is_flagged(self) -> None:
		table = table_of([f"good=registry.example/os:1@{DIGEST}", "tag-only=registry.example/os:2", f"short=registry.example/os:3@sha256:{'a' * 12}"])
		self.assertEqual(table.unpinned(), ["tag-only", "short"])

	def test_a_line_that_is_not_an_image_entry_is_rejected(self) -> None:
		with self.assertRaises(ValueError):
			table_of(["no equals sign"])

	def test_the_shell_check_agrees(self) -> None:
		bash = shutil.which("bash")
		if bash is None:
			self.skipTest("bash is not available")
		done = subprocess.run([bash, str(SCRIPT_PATH), "--check-pins"], capture_output=True, text=True, check=False)
		self.assertEqual((done.returncode, done.stdout.strip()), (0, "image pins: ok"))


class ListingTests(unittest.TestCase):
	def test_the_distributions_match_the_table_and_the_driver(self) -> None:
		table = ImageTable.read()
		self.assertEqual(listing()["distros"], list(table.entries))
		self.assertEqual(set(table.entries), set(ImageTable.FAMILIES))

	def test_the_lanes_match_the_driver(self) -> None:
		shown = listing()
		self.assertEqual(shown["lanes"], list(LANES))
		self.assertEqual(shown["default lanes"], [name for name, lane in LANES.items() if lane.default])

	def test_a_lane_that_needs_privileges_is_not_a_default_lane(self) -> None:
		for lane in LANES.values():
			self.assertFalse(lane.privileged and lane.default, lane.name)

	def test_every_lane_names_known_distros_and_script_slugs(self) -> None:
		known = set(ImageTable.FAMILIES)
		for lane in LANES.values():
			self.assertTrue(set(lane.distros or known) <= known, lane.name)
			self.assertTrue(lane.scripts, lane.name)
			for slug in lane.scripts:
				self.assertRegex(slug, SLUG)

	def test_a_systemd_lane_is_privileged_and_not_a_default_lane(self) -> None:
		systemd = [lane for lane in LANES.values() if lane.systemd]
		self.assertTrue(systemd)
		for lane in systemd:
			self.assertFalse(lane.default, lane.name)

	def test_a_systemd_container_installs_systemd_and_becomes_its_init(self) -> None:
		calls: list[tuple[str, ...]] = []

		class Recorder(Docker):
			def run(self, *args: str, timeout_s: float | None = None, check: bool = False) -> CommandResult:
				calls.append(args)
				return CommandResult(0, "")

		for key in ("debian12", "rocky9", "leap"):
			calls.clear()
			Container(Recorder(), ImageTable.read().distro(key), "run", "services", systemd=True).start()
			args = calls[0]
			self.assertIn("--privileged", args, key)
			self.assertIn("--tmpfs", args, key)
			self.assertTrue(args[-1].endswith("&& exec /sbin/init"), key)
			self.assertIn("systemd", args[-1], key)

	def test_the_pending_scripts_are_only_ones_whose_wave_has_not_landed_yet(self) -> None:
		# A typo in a lane's slug would otherwise leave the lane pending for good.
		for lane in LANES.values():
			for slug in lane.pending():
				self.assertIn(slug, {"cert-expiry", "firewall-status"}, f"{lane.name} names {slug}, which does not exist")


class SkipReasonTests(unittest.TestCase):
	WSL = "6.18.33.2-microsoft-standard-WSL2"

	def test_leap_on_a_four_part_host_kernel_gives_a_reason(self) -> None:
		reason = LANES["lvm"].skip_reason(ImageTable.read().distro("leap"), self.WSL)
		self.assertIsNotNone(reason)
		self.assertIn(self.WSL, reason or "")

	def test_leap_on_a_three_part_host_kernel_runs(self) -> None:
		self.assertIsNone(LANES["lvm"].skip_reason(ImageTable.read().distro("leap"), "6.8.0-45-generic"))

	def test_leap_on_an_unknown_host_kernel_runs(self) -> None:
		self.assertIsNone(LANES["lvm"].skip_reason(ImageTable.read().distro("leap"), None))

	def test_another_distro_on_a_four_part_host_kernel_runs(self) -> None:
		self.assertIsNone(LANES["lvm"].skip_reason(ImageTable.read().distro("rocky9"), self.WSL))

	def test_the_other_lanes_never_skip(self) -> None:
		distro: Distro = ImageTable.read().distro("leap")
		for lane in LANES.values():
			if lane.name != "lvm":
				self.assertIsNone(lane.skip_reason(distro, self.WSL), lane.name)


# endregion
