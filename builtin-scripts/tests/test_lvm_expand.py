"""Tests of `linux/01-lvm-expand.py` and of the shared `transitus_sysadmin.lvm` module on the simulated LVM host and on authored
per-distribution fixtures. `LvmToolHost` answers what the simulator lacks (`parted`, `/proc/mdstat`, `test -s`, `partx`) from the
simulator's own sizes."""

# region Imports

# Python native packages
import json
import shlex
import unittest
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any, cast

# Non-native packages
from transitus import TransitusClient

# Local packages
from transitus_sysadmin import BatchRead, Command, CommandResult, ExitCode, RefusedError, ResultStatus, SysadminRunner, ToolCheck, ValidationError
from transitus_sysadmin._binding import SdkBinding
from transitus_sysadmin.lvm import BlockTree, GrowBy, LvmCommands, PartedDisk
from transitus_sysadmin.params import DRY_RUN_DESCRIPTION, DRY_RUN_LABEL
from transitus_sysadmin.testing import (
	GIB,
	MIB,
	SSH_TAB,
	Answer,
	CommandTable,
	FakeBinding,
	FakeRemote,
	FakeTransitusClient,
	FakeUi,
	FixtureSet,
	Harness,
	Invocation,
	LvmToolHost,
	ProbeOutput,
	ResultReview,
	ScriptLoader,
	SimulatedLvmHost,
)

from ._lvm_shortfall import Shortfall
from ._manifest import ScriptManifest

# endregion

# region Globals

MODULE = ScriptLoader.load("lvm-expand")
LvmExpandTask = MODULE.LvmExpandTask
STAMP = "20261021-120000"
BACKUP = f"/root/transitus-vg-rhel-{STAMP}.vg"
RESCAN = f"sh -c '{SimulatedLvmHost.RESCAN_SCRIPT}' transitus-sh sda"
ROOT_LV = "/dev/rhel/root"
FIXED_NOW = datetime(2026, 10, 21, 12, 0, 0, tzinfo=UTC)
GROW_BY_FORMS = "expected `all` or a size such as `10G`, `512M` or `1.5GiB`"

# endregion


# region Classes


class Rig:
	"""A simulated host plus the host answers; `session()` builds a fresh harness over it, so one host can be run twice."""

	def __init__(self, sim: SimulatedLvmHost | None = None, *, distro: str = "rhel9", numbers: Sequence[int] = (1, 2), label: str = "gpt", disk: str = "sda") -> None:
		self.sim = sim or SimulatedLvmHost.single_disk(20 * GIB)
		self.sim.tools |= {"fsadm", "parted"}
		self.distro = distro
		self.host = LvmToolHost(self.sim, disk=disk, numbers=numbers, label=label)

	def session(self, *, uid: int = 1000, password: bool = False, overrides: Sequence[Callable[[Invocation], Answer | None]] = ()) -> Harness:
		harness = Harness(distro=self.distro, uid=uid)
		for override in overrides:
			harness.table.add_handler(override)
		harness.table.add_handler(self.host).add_handler(self.sim)
		if password:
			harness.table.with_sudo_password()
		else:
			harness.table.with_sudo_cached()
		return harness

	@staticmethod
	def confirmed(harness: Harness, typed: str | None = "/dev/sda") -> Harness:
		if typed is not None:
			harness.ui.answer("text", typed)
		return harness

	def run(self, *argv: str, harness: Harness | None = None, answers: bool = True) -> tuple[ExitCode, Harness]:
		session = harness or self.session()
		if answers and harness is None:
			self.confirmed(session)
		return session.run(LvmExpandTask(lambda: FIXED_NOW), argv), session


def mutating(harness: Harness) -> list[str]:
	return [event.text for event in harness.log.runs() if event.mutates]


def log_text(harness: Harness) -> str:
	return "\n".join(harness.output)


def reads_before_change(harness: Harness) -> list[str]:
	"""The read-only commands up to the first change, each part of a batched read as its own line."""
	lines: list[str] = []
	for call in harness.remote.calls:
		if call.mutates:
			break
		parts = BatchRead.split(tuple(shlex.split(call.display)))
		lines += [shlex.join(words) for _, words in parts] if parts is not None else [call.display]
	return lines


def md_array(sim: SimulatedLvmHost) -> Callable[[Invocation], Answer | None]:
	"""Answers `lsblk` like the simulator, plus two disks whose partitions hold the software RAID array md0."""

	def override(invocation: Invocation) -> Answer | None:
		if invocation.words != SimulatedLvmHost.LSBLK:
			return None
		answer = sim(invocation)
		assert answer is not None
		tree = json.loads(answer.result.output)
		array = {"name": "md0", "kname": "md0", "type": "raid1", "size": GIB, "fstype": "ext4", "mountpoint": "/srv", "pkname": None}
		for disk in ("sdy", "sdz"):
			member = {"name": f"{disk}1", "kname": f"{disk}1", "type": "part", "size": GIB, "fstype": "linux_raid_member", "mountpoint": None, "pkname": disk, "children": [array]}
			tree["blockdevices"].append({"name": disk, "kname": disk, "type": "disk", "size": GIB, "fstype": None, "mountpoint": None, "pkname": None, "children": [member]})
		return Answer(CommandResult(0, json.dumps(tree)), mutates=False)

	return override


class UnattendedUi(FakeUi):
	"""Dialogs of a run nobody can answer: a select is refused like the host does."""

	def select(self, text: str, options: Sequence[Any], *, title: str | None = None, default: str | None = None) -> str | None:
		raise RefusedError("this run has no dialogs")


class LvmExpandCase(unittest.TestCase):
	def assertRefused(self, harness: Harness, code: ExitCode, cause: str) -> None:
		self.assertEqual(code, ExitCode.REFUSED, log_text(harness))
		self.assertEqual(mutating(harness), [])
		self.assertIn(cause, log_text(harness))
		harness.log.assert_pure_before_confirm()
		self.assertEqual(harness.log.prompts("confirm"), [])


class GrowTests(LvmExpandCase):
	def test_a_grown_disk_is_grown_layer_by_layer_and_a_second_run_does_nothing(self) -> None:
		rig = Rig()
		lv, df = rig.sim.lv_size("rhel", "root"), rig.sim.df_size("/")
		rig.sim.grow_disk("sda", 10 * GIB)
		code, first = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(first))
		self.assertEqual(
			mutating(first),
			[RESCAN, "growpart /dev/sda 2", "partprobe /dev/sda", "pvresize /dev/sda2", f"vgcfgbackup -f {BACKUP} rhel", f"lvextend -r -l +100%FREE {ROOT_LV}"],
		)
		self.assertEqual(rig.sim.lv_size("rhel", "root"), lv + 10 * GIB)
		self.assertEqual(rig.sim.df_size("/"), df + 10 * GIB)
		first.log.assert_pure_before_confirm()
		text = log_text(first)
		titles = [
			"Rescan /dev/sda",
			"Grow partition /dev/sda2",
			"Resize physical volume /dev/sda2",
			"Back up the metadata",
			"Grow logical volume /dev/rhel/root and its filesystem",
		]
		positions = [text.index(title) for title in titles]
		self.assertEqual(positions, sorted(positions))
		self.assertIn("-- dry run of Grow partition /dev/sda2", text)
		self.assertIn("CHANGE: partition=2", text)
		self.assertIn(f"LVM metadata backup: {BACKUP}", text)
		self.assertIn("Sizes before and after:", text)
		self.assertIn("Outcome: applied", text)
		self.assertEqual(first.ui.prompts[-1].pattern, "^/dev/sda$")
		self.assertEqual(len(first.log.prompts("text")), 1)
		first.ui.assert_all_used()
		code, second = rig.run("target=/")
		self.assertEqual(code, ExitCode.OK)
		self.assertEqual(mutating(second), [])
		second.log.assert_pure_before_confirm()
		again = log_text(second)
		self.assertIn("Outcome: nothing to do", again)
		self.assertIn("skipped", again)
		self.assertNotIn("applied", again.replace("nothing to do", ""))

	def test_nothing_to_grow_plans_no_change_and_says_so(self) -> None:
		rig = Rig()
		code, harness = rig.run("target=/", answers=False)
		self.assertEqual(code, ExitCode.OK)
		self.assertEqual(harness.log.prompts(), [])
		self.assertEqual(mutating(harness), [])
		text = log_text(harness)
		self.assertIn("Outcome: nothing to do", text)
		self.assertIn("Sizes now:", text)
		self.assertIn("rescan=always", text)

	def test_growth_the_kernel_has_not_seen_needs_rescan_always_and_a_second_run(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB, visible=False)
		code, quiet = rig.run("target=/", answers=False)
		self.assertEqual((code, mutating(quiet)), (ExitCode.OK, []))
		self.assertIn("rescan=always", log_text(quiet))
		harness = rig.session()
		harness.ui.answer("confirm", True)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["target=/", "rescan=always"])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness), [RESCAN])
		self.assertEqual(harness.log.prompts("text"), [])
		self.assertIn("run this script again", log_text(harness))
		code, grown = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(grown))
		self.assertEqual(mutating(grown)[1:3], ["growpart /dev/sda 2", "partprobe /dev/sda"])
		self.assertEqual(rig.sim.vg_free("rhel"), 0)

	def test_the_old_rescan_names_are_refused(self) -> None:
		for argv, cause in (
			(["force_rescan=true"], "unknown parameter `force_rescan`"),
			(["rescan=true"], "one of auto, always, never"),
			(["rescan=false"], "one of auto, always, never"),
		):
			with self.subTest(argv=argv):
				harness = Rig().session()
				code = harness.run(LvmExpandTask(lambda: FIXED_NOW), argv)
				self.assertRefused(harness, code, cause)

	def test_rescan_never_skips_the_rescan_step(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run("rescan=never")
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertNotIn(RESCAN, mutating(harness))
		self.assertEqual(rig.sim.vg_free("rhel"), 0)

	def test_rescan_auto_is_the_default_and_rescans_only_when_a_layer_grows(self) -> None:
		for argv in ([], ["rescan=auto"]):
			with self.subTest(argv=argv):
				rig = Rig()
				rig.sim.grow_disk("sda", 10 * GIB)
				code, grown = rig.run("target=/", *argv)
				self.assertEqual(code, ExitCode.OK, log_text(grown))
				self.assertEqual(mutating(grown)[0], RESCAN)
				code, idle = Rig().run("target=/", *argv, answers=False)
				self.assertEqual((code, mutating(idle)), (ExitCode.OK, []))
				self.assertIn("rescan=always", log_text(idle))

	def test_rescan_always_rescans_although_nothing_is_visible_and_stops_suggesting_it(self) -> None:
		rig = Rig()
		harness = rig.session()
		harness.ui.answer("confirm", True)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["target=/", "rescan=always"])
		self.assertEqual((code, mutating(harness)), (ExitCode.OK, [RESCAN]))
		self.assertNotIn("rescan=always", log_text(harness))

	def test_a_sized_grow_adds_exactly_that_much_and_all_takes_the_rest(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		lv = rig.sim.lv_size("rhel", "root")
		code, harness = rig.run("grow_by=3G")
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertIn(f"lvextend -r -L +3072m {ROOT_LV}", mutating(harness))
		self.assertEqual(rig.sim.lv_size("rhel", "root"), lv + 3 * GIB)
		self.assertEqual(rig.sim.vg_free("rhel"), 7 * GIB)
		# The volume group has no free extent before the physical volume grows, so `lvextend -t` has nothing to preview yet.
		self.assertFalse([event for event in harness.log.runs() if event.text.startswith("lvextend -t")])
		code, rest = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(rest))
		self.assertEqual(rig.sim.vg_free("rhel"), 0)
		self.assertEqual(rig.sim.lv_size("rhel", "root"), lv + 10 * GIB)

	def test_a_size_the_volume_group_will_not_have_is_refused(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run("grow_by=20G", answers=False)
		self.assertRefused(harness, code, "asks for more than the volume group will have free")

	def test_a_size_just_above_the_predicted_free_space_is_refused_at_the_probe(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run(f"grow_by={10 * 1024 + 8}M", answers=False)
		self.assertRefused(harness, code, "asks for more than the volume group will have free (10.0 GiB)")

	def test_a_size_a_little_above_the_real_free_space_extends_by_all_of_it_and_says_so(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		lv = rig.sim.lv_size("rhel", "root")
		shortfall = Shortfall(rig.sim, "rhel", 4 * MIB, after="pvresize")
		code, harness = rig.run("grow_by=10G", harness=Rig.confirmed(rig.session(overrides=[shortfall])))
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertTrue(shortfall.taken)
		self.assertIn(f"lvextend -r -l +100%FREE {ROOT_LV}", mutating(harness))
		self.assertFalse([line for line in mutating(harness) if line.startswith("lvextend") and " -L " in line])
		self.assertIn("just under the 10.0 GiB asked for: extending by all of it", log_text(harness))
		self.assertEqual(rig.sim.lv_size("rhel", "root"), lv + 10 * GIB - 4 * MIB)

	def test_a_size_far_above_the_real_free_space_fails_before_any_lvextend(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		shortfall = Shortfall(rig.sim, "rhel", 64 * MIB, after="pvresize")
		code, harness = rig.run("grow_by=10G", harness=Rig.confirmed(rig.session(overrides=[shortfall])))
		self.assertEqual(code, ExitCode.FAILED, log_text(harness))
		self.assertFalse([line for line in mutating(harness) if line.startswith("lvextend")])
		self.assertIn("asks for more than volume group rhel has free", log_text(harness))

	def test_a_logical_volume_with_free_space_in_its_group_grows_without_touching_the_disk(self) -> None:
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
		sim.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
		sim.add_pv(sim.add_partition("sda")).add_vg("rhel", "sda2").add_lv("rhel", "root", 10 * GIB, fstype="xfs", mountpoint="/")
		rig = Rig(sim)
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness), [f"vgcfgbackup -f {BACKUP} rhel", f"lvextend -r -l +100%FREE {ROOT_LV}"])
		self.assertIn(f"lvextend -t -l +100%FREE {ROOT_LV}", [event.text for event in harness.log.runs()])
		self.assertEqual(sim.vg_free("rhel"), 0)
		(destructive,) = [line for line in harness.log.prompts("text")[0].text.splitlines() if line.endswith("[destructive]")]
		self.assertIn(". Grow logical volume /dev/rhel/root and its filesystem -> ", destructive)

	def test_a_whole_disk_physical_volume_has_no_partition_step(self) -> None:
		sim = SimulatedLvmHost().add_disk("sdb", 20 * GIB)
		sim.add_pv("sdb").add_vg("data", "sdb").add_lv("data", "vol", fstype="xfs", mountpoint="/data")
		sim.grow_disk("sdb", 5 * GIB)
		rig = Rig(sim, numbers=(), disk="sdb")
		harness = rig.session()
		harness.ui.answer("confirm", True).answer("text", "/dev/sdb")
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["target=/data"])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(
			mutating(harness),
			[RESCAN.replace("sda", "sdb"), "pvresize /dev/sdb", f"vgcfgbackup -f /root/transitus-vg-data-{STAMP}.vg data", "lvextend -r -l +100%FREE /dev/data/vol"],
		)
		self.assertEqual(sim.vg_free("data"), 0)

	def test_the_filesystem_on_a_plain_partition_grows_after_the_partition(self) -> None:
		for fstype, grow in (("ext4", "resize2fs /dev/sda2"), ("xfs", "xfs_growfs /")):
			with self.subTest(fstype=fstype):
				sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
				sim.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
				sim.add_partition("sda", fstype=fstype, mountpoint="/")
				sim.grow_disk("sda", 10 * GIB)
				df = sim.df_size("/")
				rig = Rig(sim)
				code, harness = rig.run("target=/")
				self.assertEqual(code, ExitCode.OK, log_text(harness))
				self.assertEqual(mutating(harness), [RESCAN, "growpart /dev/sda 2", "partprobe /dev/sda", grow])
				self.assertEqual(sim.df_size("/"), df + 10 * GIB)
				code, again = rig.run("target=/", answers=False)
				self.assertEqual((code, mutating(again)), (ExitCode.OK, []))

	def test_a_nvme_partition_name_works_through_the_whole_flow(self) -> None:
		sim = SimulatedLvmHost().add_disk("nvme0n1", 20 * GIB)
		sim.add_partition("nvme0n1", GIB, fstype="xfs", mountpoint="/boot")
		sim.add_pv(sim.add_partition("nvme0n1")).add_vg("rhel", "nvme0n1p2").add_lv("rhel", "root", fstype="xfs", mountpoint="/")
		sim.grow_disk("nvme0n1", 10 * GIB)
		rig = Rig(sim, disk="nvme0n1")
		harness = rig.session()
		harness.ui.answer("confirm", True).answer("text", "/dev/nvme0n1")
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness)[1:4], ["growpart /dev/nvme0n1 2", "partprobe /dev/nvme0n1", "pvresize /dev/nvme0n1p2"])
		self.assertEqual(sim.vg_free("rhel"), 0)

	def test_two_physical_volumes_on_one_disk_grow_only_where_there_is_room(self) -> None:
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
		sim.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
		first, second = sim.add_partition("sda", 9 * GIB), sim.add_partition("sda")
		sim.add_pv(first).add_pv(second).add_vg("rhel", first, second).add_lv("rhel", "root", fstype="xfs", mountpoint="/")
		sim.grow_disk("sda", 10 * GIB)
		rig = Rig(sim, numbers=(1, 2, 3))
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness)[1:4], ["growpart /dev/sda 3", "partprobe /dev/sda", "pvresize /dev/sda3"])
		self.assertEqual(sim.vg_free("rhel"), 0)


class FilesystemFallbackTests(LvmExpandCase):
	def grown(self, fstype: str, *, fsadm: bool) -> tuple[Rig, ExitCode, Harness]:
		rig = Rig(SimulatedLvmHost.single_disk(20 * GIB, fstype=fstype))
		if not fsadm:
			rig.sim.tools.discard("fsadm")
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run()
		return rig, code, harness

	def test_each_filesystem_without_fsadm_has_its_own_step(self) -> None:
		for fstype, grow in (("xfs", "xfs_growfs /"), ("ext4", f"resize2fs {ROOT_LV}"), ("btrfs", "btrfs filesystem resize max /")):
			with self.subTest(fstype=fstype):
				rig, code, harness = self.grown(fstype, fsadm=False)
				self.assertEqual(code, ExitCode.OK, log_text(harness))
				commands = mutating(harness)
				self.assertEqual(commands[-2:], [f"lvextend -l +100%FREE {ROOT_LV}", grow])
				self.assertEqual(rig.sim.fs_size("rhel", "root"), rig.sim.lv_size("rhel", "root"))
				self.assertEqual(len(harness.log.prompts("text")), 1)

	def test_btrfs_gets_its_own_step_even_with_fsadm(self) -> None:
		rig, code, harness = self.grown("btrfs", fsadm=True)
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness)[-2:], [f"lvextend -l +100%FREE {ROOT_LV}", "btrfs filesystem resize max /"])
		self.assertEqual(rig.sim.fs_size("rhel", "root"), rig.sim.lv_size("rhel", "root"))

	def test_a_filesystem_left_behind_by_an_earlier_lvextend_is_grown_alone(self) -> None:
		rig = Rig(SimulatedLvmHost.single_disk(20 * GIB))
		rig.sim.grow_disk("sda", 10 * GIB)
		for words in (("growpart", "/dev/sda", "2"), ("pvresize", "/dev/sda2"), ("lvextend", "-l", "+100%FREE", ROOT_LV)):
			rig.sim(Invocation(" ".join(words), words))
		self.assertLess(rig.sim.fs_size("rhel", "root"), rig.sim.lv_size("rhel", "root"))
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness), ["xfs_growfs /"])
		self.assertEqual(rig.sim.fs_size("rhel", "root"), rig.sim.lv_size("rhel", "root"))

	def test_a_missing_filesystem_tool_is_refused(self) -> None:
		rig = Rig()
		rig.sim.tools.discard("xfs_growfs")
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run(answers=False)
		self.assertRefused(harness, code, "`xfs_growfs` is not installed")

	def test_a_missing_vgcfgbackup_is_refused(self) -> None:
		rig = Rig()
		rig.sim.tools.discard("vgcfgbackup")
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run(answers=False)
		self.assertRefused(harness, code, "`vgcfgbackup` is not installed")


class RefusalTests(LvmExpandCase):
	@staticmethod
	def retyped(sim: SimulatedLvmHost, kind: str) -> Callable[[Invocation], Answer | None]:
		"""Answers `lsblk` like the simulator, with the physical volume's partition shown as another kind of device."""

		def override(invocation: Invocation) -> Answer | None:
			if invocation.words != SimulatedLvmHost.LSBLK:
				return None
			answer = sim(invocation)
			assert answer is not None
			tree = json.loads(answer.result.output)
			tree["blockdevices"][0]["children"][1]["type"] = kind
			return Answer(CommandResult(0, json.dumps(tree)), mutates=False)

		return override

	def refused(self, cause: str, *, kind: str | None = None, mdstat: str | None = None, rig: Rig | None = None, argv: Sequence[str] = ()) -> None:
		rig = rig or Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		overrides = []
		if kind is not None:
			overrides.append(self.retyped(rig.sim, kind))
		if mdstat is not None:
			rig.host.mdstat = mdstat
			overrides.append(md_array(rig.sim))
		harness = rig.session(overrides=overrides)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), argv)
		self.assertRefused(harness, code, cause)

	def test_an_encrypted_volume_is_refused_with_instructions(self) -> None:
		self.refused("encrypted (LUKS)", kind="crypt")

	def test_software_raid_is_refused(self) -> None:
		for kind in ("raid1", "raid5", "md"):
			with self.subTest(kind=kind):
				self.refused("software RAID (md)", kind=kind)

	def test_multipath_is_refused(self) -> None:
		self.refused("multipath", kind="mpath")

	def test_an_unknown_layer_is_refused(self) -> None:
		self.refused("`dm` device", kind="dm")

	def test_a_degraded_md_array_is_refused_even_when_the_root_is_not_on_it(self) -> None:
		self.refused("degraded software RAID", mdstat="Personalities : [raid1]\nmd0 : active raid1 sdb1[1] sdc1[0]\n      1046528 blocks super 1.2 [2/1] [U_]\n")

	def test_a_healthy_md_array_does_not_stop_a_plain_disk(self) -> None:
		rig = Rig()
		rig.host.mdstat = "Personalities : [raid1]\nmd0 : active raid1 sdy1[1] sdz1[0]\n      1046528 blocks super 1.2 [2/2] [UU]\n"
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run(harness=Rig.confirmed(rig.session(overrides=[md_array(rig.sim)])))
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertIn("cat /proc/mdstat", reads_before_change(harness))

	def test_mdstat_is_read_only_when_lsblk_shows_software_raid(self) -> None:
		rig = Rig()
		rig.host.mdstat = "Personalities : [raid1]\nmd0 : active raid1 sdy1[1] sdz1[0]\n      1046528 blocks super 1.2 [2/1] [U_]\n"
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertNotIn("cat /proc/mdstat", reads_before_change(harness))

	def test_a_missing_physical_volume_is_refused(self) -> None:
		rig = Rig()
		rig.sim.set_missing_pvs("rhel", 1)
		self.refused("reports 1 missing physical volume", rig=rig)

	def test_a_logical_mbr_partition_is_refused(self) -> None:
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
		for _ in range(4):
			sim.add_partition("sda", GIB)
		sim.add_pv(sim.add_partition("sda")).add_vg("rhel", "sda5").add_lv("rhel", "root", fstype="xfs", mountpoint="/")
		self.refused("logical partition inside an extended partition", rig=Rig(sim, numbers=(1, 2, 3, 4, 5), label="msdos"))

	def test_the_same_layout_on_gpt_is_not_a_logical_partition(self) -> None:
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
		for _ in range(4):
			sim.add_partition("sda", GIB)
		sim.add_pv(sim.add_partition("sda")).add_vg("rhel", "sda5").add_lv("rhel", "root", fstype="xfs", mountpoint="/")
		sim.grow_disk("sda", GIB)
		code, harness = Rig(sim, numbers=(1, 2, 3, 4, 5)).run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))

	def test_btrfs_on_a_plain_partition_is_refused(self) -> None:
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
		sim.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
		sim.add_partition("sda", fstype="btrfs", mountpoint="/")
		self.refused("btrfs directly on a partition", rig=Rig(sim), argv=("target=/",))

	def test_zfs_is_refused(self) -> None:
		def zfs(invocation: Invocation) -> Answer | None:
			if invocation.words[:1] == ("findmnt",):
				return Answer(CommandResult(0, "rpool/ROOT zfs /\n"), mutates=False)
			return None

		rig = Rig()
		harness = rig.session(overrides=[zfs])
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertRefused(harness, code, "ZFS")

	def test_a_volume_over_two_disks_is_refused(self) -> None:
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB).add_disk("sdb", 10 * GIB)
		sim.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
		first, second = sim.add_partition("sda"), sim.add_partition("sdb")
		sim.add_pv(first).add_pv(second).add_vg("rhel", first, second).add_lv("rhel", "root", fstype="xfs", mountpoint="/")
		self.refused("spans more than one disk (/dev/sda, /dev/sdb)", rig=Rig(sim))

	def test_a_thin_or_stacked_volume_is_refused(self) -> None:
		def stacked(invocation: Invocation) -> Answer | None:
			if invocation.words != SimulatedLvmHost.LSBLK:
				return None
			tree = json.loads(rig.sim(invocation).result.output)  # type: ignore[union-attr]
			partition = tree["blockdevices"][0]["children"][1]
			partition["children"] = [
				{"name": "rhel-pool", "kname": "dm-1", "type": "lvm", "size": 1, "fstype": None, "mountpoint": None, "pkname": "sda2", "children": partition["children"]}
			]
			return Answer(CommandResult(0, json.dumps(tree)), mutates=False)

		rig = Rig()
		harness = rig.session(overrides=[stacked])
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertRefused(harness, code, "thin or stacked LVM")

	def test_something_that_is_not_a_mount_point_is_refused(self) -> None:
		self.refused("is not a mount point", argv=["target=/nowhere"])

	def test_a_directory_inside_a_mount_is_refused(self) -> None:
		def inside(invocation: Invocation) -> Answer | None:
			if invocation.words[:1] == ("findmnt",):
				return Answer(CommandResult(0, "/dev/mapper/rhel-root xfs /\n"), mutates=False)
			return None

		harness = Rig().session(overrides=[inside])
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["target=/var/log"])
		self.assertRefused(harness, code, "it is inside the mount /")

	def test_a_mount_that_is_not_a_block_device_is_refused(self) -> None:
		def nfs(invocation: Invocation) -> Answer | None:
			if invocation.words[:1] == ("findmnt",):
				return Answer(CommandResult(0, "server:/export nfs4 /\n"), mutates=False)
			return None

		harness = Rig().session(overrides=[nfs])
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertRefused(harness, code, "not from a local block device")

	def test_an_unsupported_filesystem_is_refused(self) -> None:
		sim = SimulatedLvmHost.single_disk(20 * GIB, fstype="reiserfs")
		self.refused("reiserfs filesystem", rig=Rig(sim))


class ParameterTests(LvmExpandCase):
	def test_the_manifest_uses_the_shared_dry_run_wording_and_one_rescan_choice(self) -> None:
		manifest = ScriptManifest("lvm-expand")
		self.assertEqual(manifest.names, ["target", "grow_by", "rescan", "dry_run_only"])
		dry = manifest.parameter("dry_run_only")
		self.assertEqual((dry["label"], dry["description"]), (DRY_RUN_LABEL, DRY_RUN_DESCRIPTION))
		rescan = manifest.parameter("rescan")
		self.assertEqual((rescan["type"], rescan["choices"], rescan["default"]), ("choice", ["auto", "always", "never"], "auto"))
		for example in ("all", "10G", "512M"):
			self.assertIn(example, manifest.parameter("grow_by")["description"])

	def test_a_hostile_target_is_rejected_before_it_can_reach_a_command(self) -> None:
		rig = Rig()
		harness = rig.session()
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["target=/; rm"])
		self.assertEqual(code, ExitCode.REFUSED)
		self.assertEqual(mutating(harness), [])
		self.assertTrue(all("rm" not in line.split() and "; rm" not in line for line in harness.remote.lines()))
		self.assertEqual(harness.log.runs(), [])
		self.assertIn("abs_path", log_text(harness))

	def test_bad_sizes_and_unknown_parameters_are_refused(self) -> None:
		for argv, cause in (
			(["grow_by=-5G"], GROW_BY_FORMS),
			(["grow_by=banana"], GROW_BY_FORMS),
			(["grow_by=1M"], "smaller than"),
			(["grow_by=10G; rm"], GROW_BY_FORMS),
			(["colour=red"], "unknown parameter"),
			(["target=/var/../etc"], "contains `..`"),
		):
			with self.subTest(argv=argv):
				harness = Rig().session()
				code = harness.run(LvmExpandTask(lambda: FIXED_NOW), argv)
				self.assertRefused(harness, code, cause)

	def test_a_size_with_a_plain_partition_is_refused(self) -> None:
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
		sim.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
		sim.add_partition("sda", fstype="ext4", mountpoint="/")
		harness = Rig(sim).session()
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["target=/", "grow_by=3G"])
		self.assertRefused(harness, code, "needs a logical volume")


class ChooseTargetTests(LvmExpandCase):
	WHICH = "Which filesystem should be grown"

	@staticmethod
	def two_volumes() -> Rig:
		"""A volume group with 10 GiB free and an ext4 root and an xfs /var in it."""
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
		sim.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
		sim.add_pv(sim.add_partition("sda")).add_vg("rhel", "sda2")
		sim.add_lv("rhel", "root", 4 * GIB, fstype="ext4", mountpoint="/").add_lv("rhel", "var", 4 * GIB, fstype="xfs", mountpoint="/var")
		return Rig(sim)

	def test_two_candidates_ask_which_one_and_only_that_volume_grows(self) -> None:
		rig = self.two_volumes()
		harness = rig.session()
		harness.ui.answer("select", "/var", matching=self.WHICH)
		Rig.confirmed(harness)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness), ["vgcfgbackup -f " + BACKUP + " rhel", "lvextend -r -l +100%FREE /dev/rhel/var"])
		options = harness.ui.prompts[0].options
		self.assertEqual([option.value for option in options], ["/", "/var"])
		self.assertEqual([option.label for option in options], ["/  4G  +11G", "/var  4G  +11G"])
		# The chosen volume's state comes from the survey's snapshot: nothing is read again for it.
		reads = reads_before_change(harness)
		self.assertEqual(reads.count(shlex.join(SimulatedLvmHost.LSBLK)), 1)
		for tool in ("pvs", "vgs", "lvs"):
			report = shlex.join((tool, *SimulatedLvmHost.LVM_REPORT, SimulatedLvmHost.LVM_COLUMNS[tool]))
			# Once for the survey and the chosen volume, once for the state guard right before the first change.
			self.assertEqual(reads.count(report), 2, report)

	def test_one_candidate_is_used_without_asking(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(harness.log.prompts("select"), [])
		self.assertIn("(the only one that can grow)", log_text(harness))
		self.assertEqual(mutating(harness)[1:3], ["growpart /dev/sda 2", "partprobe /dev/sda"])

	def test_nothing_to_grow_is_refused_with_the_reasons(self) -> None:
		code, harness = Rig().run(answers=False)
		self.assertRefused(harness, code, "no mounted logical volume can grow")
		self.assertIn("Not offered: / (/dev/rhel/root)", log_text(harness))
		self.assertEqual(harness.log.prompts("select"), [])

	def test_an_explicit_target_skips_the_list(self) -> None:
		rig = self.two_volumes()
		code, harness = rig.run("target=/var")
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(harness.log.prompts("select"), [])
		self.assertEqual(mutating(harness)[-1], "lvextend -r -l +100%FREE /dev/rhel/var")

	def test_an_unattended_run_with_several_candidates_is_refused_naming_the_parameter(self) -> None:
		harness = self.two_volumes().session()
		harness.ui = UnattendedUi(log=harness.log, vault=harness.vault)
		harness.binding = FakeBinding(harness.remote, harness.ui, harness.reporter)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertRefused(harness, code, "`target` is empty and nobody can pick it in this run")
		self.assertIn("pass `target=...`", log_text(harness))

	def test_a_cancelled_choice_changes_nothing(self) -> None:
		rig = self.two_volumes()
		harness = rig.session()
		harness.ui.answer("select", None, matching=self.WHICH)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertNotEqual(code, ExitCode.FAILED, log_text(harness))
		self.assertIn("no value was picked for `target`", log_text(harness))
		self.assertEqual(mutating(harness), [])
		self.assertEqual(harness.log.prompts("confirm"), [])


class ConfirmationTests(LvmExpandCase):
	def grown_rig(self) -> Rig:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		return rig

	def test_a_declined_confirm_applies_nothing(self) -> None:
		rig = self.grown_rig()
		harness = rig.session()
		harness.ui.answer("text", None)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.DECLINED)
		self.assertEqual(mutating(harness), [])
		harness.log.assert_nothing_applied_after_decline()
		self.assertIn("Outcome: declined", log_text(harness))
		self.assertEqual(rig.sim.vg_free("rhel"), 0)
		self.assertLess(rig.sim.partition_size("sda2"), 20 * GIB)

	def test_a_dismissed_typed_disk_path_applies_nothing(self) -> None:
		rig = self.grown_rig()
		harness = rig.session()
		harness.ui.answer("confirm", True).answer("text", None)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.DECLINED)
		self.assertEqual(mutating(harness), [])
		harness.log.assert_nothing_applied_after_decline()
		(typed,) = harness.ui.prompts[-1:]
		self.assertEqual((typed.dialog, typed.pattern), ("text", "^/dev/sda$"))
		self.assertIn("Type /dev/sda", typed.text)

	def test_the_confirmation_dialog_is_one_short_list_of_the_changes(self) -> None:
		rig = self.grown_rig()
		harness = rig.session()
		Rig.confirmed(harness)
		harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		(confirm,) = harness.ui.prompts
		self.assertEqual((confirm.dialog, confirm.pattern), ("text", "^/dev/sda$"))
		self.assertEqual(
			confirm.text,
			"Planned changes:\n"
			"1. Rescan /dev/sda -> re-read its size (now 30.0 GiB)\n"
			"2. Grow partition /dev/sda2 -> ~29.0 GiB (now 19.0 GiB) [destructive]\n"
			"3. Resize physical volume /dev/sda2 -> ~29.0 GiB (now 19.0 GiB)\n"
			f"4. Back up the metadata of volume group rhel -> {BACKUP}\n"
			"5. Grow logical volume /dev/rhel/root and its filesystem -> ~29.0 GiB (now 19.0 GiB)\n"
			"Note: Layers: /dev/sda (30.0 GiB) > /dev/sda2 > rhel/root > xfs on /\n\n"
			"Type /dev/sda to go ahead.",
		)

	def test_a_plan_with_nothing_but_a_rescan_is_not_destructive(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB, visible=False)
		harness = rig.session()
		harness.ui.answer("confirm", True)
		harness.run(LvmExpandTask(lambda: FIXED_NOW), ["target=/", "rescan=always"])
		self.assertFalse(harness.ui.prompts[0].danger)

	def test_dry_run_only_stops_after_the_plan(self) -> None:
		rig = self.grown_rig()
		harness = rig.session()
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["dry_run_only=true"])
		self.assertEqual((code, mutating(harness), harness.log.prompts()), (ExitCode.OK, [], []))
		text = log_text(harness)
		self.assertIn("Outcome: dry run only, nothing was changed", text)
		self.assertIn("will change", text)
		self.assertIn("not run", text)

	def test_the_sudo_password_never_reaches_a_command_a_dialog_or_the_log(self) -> None:
		rig = self.grown_rig()
		harness = rig.session(password=True)
		harness.ui.answer("secret", True)
		Rig.confirmed(harness)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		harness.assert_no_secret_leaks()
		self.assertEqual(harness.remote.secret_feeds, 1)
		self.assertEqual(rig.sim.vg_free("rhel"), 0)


class ResultTests(LvmExpandCase):
	@staticmethod
	def rows(harness: Harness) -> dict[str, str]:
		assert harness.result is not None
		return {row.label: row.value for row in harness.result.rows}

	def test_an_applied_run_reports_the_sizes_before_and_after_and_the_backup(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		rows = self.rows(harness)
		self.assertEqual(list(rows), ["Host", "Changes applied", "Target", "Size", "Metadata backup"])
		self.assertEqual(rows["Target"], f"/ ({ROOT_LV})")
		self.assertEqual(rows["Size"], "18.9 GiB -> 28.9 GiB")
		self.assertEqual(rows["Metadata backup"], BACKUP)
		assert harness.result is not None
		self.assertEqual(ResultReview.repeats(harness.result), [])
		self.assertNotIn("Notes", [section.title for section in harness.result.sections], "the sizes table stays in the log")
		harness.assert_no_secret_leaks()

	def test_a_declined_run_reports_the_current_size_and_no_size_after(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		harness = rig.session()
		harness.ui.answer("text", None)
		harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		assert harness.result is not None
		self.assertEqual(harness.result.status, ResultStatus.INFO)
		rows = self.rows(harness)
		self.assertEqual(rows["Size"], "18.9 GiB")
		self.assertNotIn("Metadata backup", rows)

	def test_each_layer_read_is_reported_as_progress_in_order(self) -> None:
		for argv, read in (([], "Looking for mounted logical volumes that can grow"), (["target=/"], "Reading the filesystem, partitions and volumes of /")):
			with self.subTest(argv=argv):
				rig = Rig()
				rig.sim.grow_disk("sda", 10 * GIB)
				_, harness = rig.run(*argv)
				messages = [message for _, message in harness.progress]
				wanted = ["Probing the host", read, "Checking the request and the tools"]
				self.assertEqual([message for message in messages if message in wanted], wanted)


class CommandCountTests(LvmExpandCase):
	"""How many commands a run types into the tab: the reads are batched, the tool check is one plain command limited to what the plan
	needs, one state guard runs before the first change and the summary reads nothing more."""

	@staticmethod
	def tool_checks(harness: Harness) -> list[str]:
		return [call.display for call in harness.remote.calls if ToolCheck.command(["x"]).words[2] in call.display]

	def test_a_grown_disk_takes_eighteen_commands(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run("target=/")
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		# Host probe, sudo check, two snapshot reads, tool check, two previews, state guard, then 6 changes and 4 checks after them.
		self.assertEqual(len(harness.remote.calls), 18, "\n".join(call.display for call in harness.remote.calls))
		self.assertEqual(len([call for call in harness.remote.calls if call.mutates]), 6)
		(check,) = self.tool_checks(harness)
		self.assertTrue(check.endswith("transitus-sh growpart parted partprobe partx vgcfgbackup fsadm xfs_growfs"), check)
		self.assertFalse([call for call in harness.remote.calls if 'command -v "$1"' in call.display])
		self.assertEqual(log_text(harness).count("Sizes before and after:"), 1)

	def test_the_survey_adds_one_read(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(len(harness.remote.calls), 19)

	def test_nothing_to_grow_reads_twice_and_checks_no_tool(self) -> None:
		code, harness = Rig().run("target=/", answers=False)
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(len(harness.remote.calls), 4)
		self.assertEqual(self.tool_checks(harness), [])

	def test_a_volume_that_changed_after_the_plan_stops_the_run_before_any_change(self) -> None:
		sim = SimulatedLvmHost().add_disk("sda", 20 * GIB)
		sim.add_partition("sda", GIB, fstype="xfs", mountpoint="/boot")
		sim.add_pv(sim.add_partition("sda")).add_vg("rhel", "sda2").add_lv("rhel", "root", 10 * GIB, fstype="xfs", mountpoint="/")
		rig = Rig(sim)
		reads: list[int] = []

		def grown_meanwhile(invocation: Invocation) -> Answer | None:
			if invocation.words[:1] == ("lvs",):
				reads.append(1)
				if len(reads) == 2:
					sim(Invocation(f"lvextend -L +1024m {ROOT_LV}", ("lvextend", "-L", "+1024m", ROOT_LV)))
			return None

		code, harness = rig.run(harness=Rig.confirmed(rig.session(overrides=[grown_meanwhile])))
		self.assertEqual(code, ExitCode.FAILED, log_text(harness))
		self.assertEqual(mutating(harness), [])
		self.assertIn(f"logical volume {ROOT_LV} changed since the plan was made; nothing was changed", log_text(harness))


class FailureTests(LvmExpandCase):
	def test_a_growpart_that_changes_nothing_stops_the_run_before_the_next_layer(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)

		def liar(invocation: Invocation) -> Answer | None:
			if invocation.words == ("growpart", "/dev/sda", "2"):
				return Answer(CommandResult(0, "CHANGED: partition=2\n"), mutates=True)
			return None

		harness = rig.session(overrides=[liar])
		Rig.confirmed(harness)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.FAILED)
		self.assertEqual(mutating(harness), [RESCAN, "growpart /dev/sda 2", "partprobe /dev/sda"])
		text = log_text(harness)
		self.assertIn("a reboot may be needed", text)
		self.assertIn("not run", text)
		self.assertIn("failed", text)

	def test_a_failing_partprobe_falls_back_to_partx(self) -> None:
		rig = Rig()
		rig.sim.tools.add("partx")
		rig.sim.grow_disk("sda", 10 * GIB)

		def busy(invocation: Invocation) -> Answer | None:
			if invocation.words == ("partprobe", "/dev/sda"):
				return Answer(CommandResult(1, "Error: partition(s) 2 on /dev/sda have been written, but we have been unable to inform the kernel\n"), mutates=True)
			return None

		harness = rig.session(overrides=[busy])
		Rig.confirmed(harness)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness)[1:4], ["growpart /dev/sda 2", "partprobe /dev/sda", "partx -u /dev/sda"])

	def test_a_disk_without_a_rescan_file_is_not_an_error(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)

		def virtio(invocation: Invocation) -> Answer | None:
			if invocation.words[:1] == ("sh",) and SimulatedLvmHost.RESCAN_SCRIPT in invocation.words:
				return Answer(CommandResult(1, "sh: 1: cannot create /sys/class/block/sda/device/rescan: Directory nonexistent\n"), mutates=True)
			return None

		harness = rig.session(overrides=[virtio])
		Rig.confirmed(harness)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertIn("has no rescan file", log_text(harness))
		self.assertEqual(rig.sim.vg_free("rhel"), 0)

	def test_another_rescan_failure_stops_the_run(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)

		def denied(invocation: Invocation) -> Answer | None:
			if invocation.words[:1] == ("sh",) and SimulatedLvmHost.RESCAN_SCRIPT in invocation.words:
				return Answer(CommandResult(1, "sh: 1: Permission denied\n"), mutates=True)
			return None

		harness = rig.session(overrides=[denied])
		Rig.confirmed(harness)
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.FAILED)
		self.assertEqual(mutating(harness), [RESCAN])


class GrowpartMissingTests(LvmExpandCase):
	def fixture_session(self, distro: str, fixtures: str) -> Harness:
		harness = Harness(distro=distro, uid=1000)
		harness.table.with_sudo_cached()
		FixtureSet.load(fixtures, "lvm-expand").install(harness.table)
		return harness

	def test_each_family_offers_its_install_in_the_plan_dialog_and_declining_changes_nothing(self) -> None:
		for distro, fixtures, command, package in (
			("rhel9", "rhel9", "dnf install -y cloud-utils-growpart", "cloud-utils-growpart"),
			("fedora41", "rhel9", "dnf5 install -y cloud-utils-growpart", "cloud-utils-growpart"),
			("ubuntu2404", "ubuntu2404", "apt-get install -y cloud-guest-utils", "cloud-guest-utils"),
		):
			with self.subTest(distro=distro):
				harness = self.fixture_session(distro, fixtures)
				harness.ui.answer("text", None)
				code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
				self.assertEqual(code, ExitCode.DECLINED, log_text(harness))
				self.assertEqual(mutating(harness), [])
				harness.log.assert_nothing_applied_after_decline()
				separate = harness.ui.prompts[-1].text
				self.assertIn(command, separate)
				self.assertIn(f"Install {package}", log_text(harness))
				self.assertIn("declined", log_text(harness))
				self.assertEqual(harness.ui.prompts[-1].dialog, "text")

	def test_the_install_is_applied_first_and_then_growpart_runs(self) -> None:
		rig = Rig(distro="ubuntu2404")
		rig.sim.tools.discard("growpart")
		rig.sim.grow_disk("sda", 10 * GIB)
		harness = rig.session()
		harness.ui.answer("confirm", True, True).answer("text", "/dev/sda")
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness)[:3], ["apt-get install -y cloud-guest-utils", RESCAN, "growpart /dev/sda 2"])
		self.assertEqual(rig.sim.vg_free("rhel"), 0)

	def test_suse_uses_parted_instead_of_installing_anything(self) -> None:
		harness = self.fixture_session("sles15", "sles15")
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["dry_run_only=true"])
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness), [])
		text = log_text(harness)
		self.assertIn("Grow partition /dev/sda2", text)
		self.assertNotIn("Install", text)
		self.assertFalse([call for call in harness.remote.calls if call.display.startswith("growpart")])

	def test_suse_grows_the_partition_with_parted_resizepart(self) -> None:
		rig = Rig(distro="sles15")
		rig.sim.tools.discard("growpart")
		rig.sim.grow_disk("sda", 10 * GIB)
		code, harness = rig.run()
		self.assertEqual(code, ExitCode.OK, log_text(harness))
		self.assertEqual(mutating(harness)[:3], [RESCAN, "parted -s /dev/sda resizepart 2 100%", "partprobe /dev/sda"])
		self.assertEqual(rig.sim.vg_free("rhel"), 0)

	def test_a_host_with_neither_growpart_nor_parted_is_refused(self) -> None:
		rig = Rig(distro="sles15")
		rig.sim.tools.discard("growpart")
		rig.sim.tools.discard("parted")
		rig.sim.grow_disk("sda", 10 * GIB)
		harness = rig.session()
		code = harness.run(LvmExpandTask(lambda: FIXED_NOW), [])
		self.assertRefused(harness, code, "neither `growpart` nor `parted`")

	def test_the_fixture_plans_show_the_distribution_layouts(self) -> None:
		for distro, vg, lv in (("rhel9", "rl", "/dev/rl/root"), ("ubuntu2404", "ubuntu-vg", "/dev/ubuntu-vg/ubuntu-lv"), ("sles15", "system", "/dev/system/root")):
			with self.subTest(distro=distro):
				harness = self.fixture_session(distro, distro)
				code = harness.run(LvmExpandTask(lambda: FIXED_NOW), ["dry_run_only=true"])
				self.assertEqual(code, ExitCode.OK, log_text(harness))
				text = log_text(harness)
				self.assertIn(f"volume group {vg}", text)
				self.assertIn(f"logical volume {lv}", text)
				self.assertIn("30.0 GiB", text)
				self.assertEqual(mutating(harness), [])


class SdkRouteTests(unittest.TestCase):
	def test_the_whole_flow_runs_through_the_fake_sdk_client_and_the_real_binding(self) -> None:
		rig = Rig()
		rig.sim.grow_disk("sda", 10 * GIB)
		df = rig.sim.df_size("/")
		table = CommandTable().with_sudo_cached().add_handler(rig.host).add_handler(rig.sim)
		ui = FakeUi().answer("confirm", True).answer("text", "/dev/sda")
		client = FakeTransitusClient(table, ui, probe=ProbeOutput("rhel9", 1000))
		lines: list[str] = []
		binding = SdkBinding(cast(TransitusClient, client), SSH_TAB.tab)
		code = SysadminRunner(binding, argv=[], out=lines.append).run(LvmExpandTask(lambda: FIXED_NOW))
		self.assertEqual(code, ExitCode.OK, "\n".join(lines))
		client.log.assert_pure_before_confirm()
		self.assertEqual(rig.sim.df_size("/"), df + 10 * GIB)
		self.assertEqual([call.display for call in client.terminal.calls if call.mutates][-1], f"lvextend -r -l +100%FREE {ROOT_LV}")
		self.assertEqual(client.terminal.interrupts, 0)
		self.assertTrue(client.closed)


class ParserTests(unittest.TestCase):
	PARTED = (
		"Warning: Not all of the space available to /dev/sda appears to be used, you can fix the GPT to use all of the space (an extra 20971520 blocks) or continue with the current setting?\n"
		"BYT;\n"
		"/dev/sda:32212254720B:scsi:512:512:gpt:QEMU HARDDISK:;\n"
		"1:17408B:1048575B:1031168B:free;\n"
		"1:1048576B:2097151B:1048576B::bios_grub:bios_grub;\n"
		"2:2097152B:21473787903B:21471690752B:ext4::;\n"
		"1:21473787904B:32211206143B:10737418240B:free;\n"
	)

	def test_parted_machine_output_with_a_warning_line_and_free_rows(self) -> None:
		disk = PartedDisk.parse(self.PARTED)
		self.assertEqual((disk.path, disk.size, disk.label), ("/dev/sda", 32212254720, "gpt"))
		self.assertEqual([row.number for row in disk.rows if not row.free], [1, 2])
		self.assertEqual(disk.free_after(2), 10737418240)
		self.assertEqual(disk.free_after(1), 0)
		self.assertEqual(disk.free_after(9), 0)
		partition = disk.partition(2)
		assert partition is not None
		self.assertEqual((partition.start, partition.fstype), (2097152, "ext4"))

	def test_parted_output_without_the_header_is_refused(self) -> None:
		for text in ("", "Error: /dev/sda: unrecognised disk label\n", "BYT;\n", "BYT;\n/dev/sda:12:x\n"):
			with self.subTest(text=text), self.assertRaises(ValueError):
				PartedDisk.parse(text)

	def test_lsblk_sizes_may_be_text_in_older_versions(self) -> None:
		host = SimulatedLvmHost.single_disk(8 * GIB)
		host.quoted_sizes = True
		table = CommandTable().add_handler(host)
		output = FakeRemote(table).run(LvmCommands.lsblk()).output
		tree = BlockTree.parse(output)
		node = tree.find("dm-0")
		assert node is not None
		self.assertEqual((node.name, node.kind, node.size > GIB), ("rhel-root", "lvm", True))

	def test_commands_refuse_values_that_are_not_devices_or_paths(self) -> None:
		builds: list[Callable[[], Command]] = [
			lambda: LvmCommands.growpart("/dev/sda; rm", 2),
			lambda: LvmCommands.pvresize("sda"),
			lambda: LvmCommands.findmnt("relative"),
			lambda: LvmCommands.vgcfgbackup("/root/x.vg", "-f"),
			lambda: LvmCommands.rescan("sda; x"),
			lambda: LvmCommands.filesystem_grow("xfs", "/dev/sda", "/a b"),
		]
		for build in builds:
			with self.assertRaises(ValidationError):
				build()

	def test_grow_by_arguments(self) -> None:
		self.assertEqual(GrowBy().arguments(), ("-l", "+100%FREE"))
		self.assertEqual(GrowBy(3 * GIB).arguments(), ("-L", "+3072m"))
		self.assertEqual(GrowBy(MIB // 2).arguments(), ("-L", "+1m"))

	def test_the_canonical_rescan_line_is_the_simulators(self) -> None:
		command = LvmCommands.rescan("sda")
		self.assertEqual(command.words, ("sh", "-c", SimulatedLvmHost.RESCAN_SCRIPT, "transitus-sh", "sda"))
		self.assertTrue(command.mutates and command.needs_root)

	def test_every_probe_command_is_read_only_and_every_change_is_marked(self) -> None:
		reads: list[Command] = [
			LvmCommands.findmnt("/"),
			LvmCommands.lsblk(),
			LvmCommands.partition_number("sda2"),
			LvmCommands.report("pvs"),
			LvmCommands.report("vgs"),
			LvmCommands.report("lvs"),
			LvmCommands.parted_print("/dev/sda"),
			LvmCommands.mdstat(),
			LvmCommands.mdstat(needs_root=True),
			LvmCommands.lsblk(needs_root=True),
			LvmCommands.df("/"),
			LvmCommands.growpart("/dev/sda", 2, dry_run=True),
			LvmCommands.pvresize("/dev/sda2", test=True),
			LvmCommands.lvextend("/dev/rhel/root", GrowBy(), test=True),
			LvmCommands.backup_exists("/root/x.vg"),
		]
		self.assertTrue(all(not command.mutates for command in reads))
		changes: list[Any] = [
			LvmCommands.rescan("sda"),
			LvmCommands.growpart("/dev/sda", 2),
			LvmCommands.parted_resize("/dev/sda", 2),
			LvmCommands.partprobe("/dev/sda"),
			LvmCommands.partx_update("/dev/sda"),
			LvmCommands.pvresize("/dev/sda2"),
			LvmCommands.vgcfgbackup("/root/x.vg", "rhel"),
			LvmCommands.lvextend("/dev/rhel/root", GrowBy(), resize_fs=True),
			LvmCommands.filesystem_grow("ext4", "/dev/rhel/root", "/"),
			LvmCommands.install_package("dnf", "cloud-utils-growpart"),
		]
		self.assertTrue(all(command.mutates and command.needs_root for command in changes))


# endregion
