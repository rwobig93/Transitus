"""Tests of the NetBox and Nautobot built-in inventory sync scripts, run as child processes.

Each script reads the canned inventory of inventory_server.py and saves sessions through the `rpc_fixture` API server (set TRANSITUS_RPC_FIXTURE to its
binary, or run scripts/python-client-tests.sh). Every assertion about what a run changed reads the store through the API afterwards.
"""

# region Imports

# Python native packages
import ast
import contextlib
import importlib.util
import inspect
import io
import os
import socket
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, cast
from unittest import mock

# Local packages
import test_client
from inventory_server import NAUTOBOT, NAUTOBOT_TOKEN, NETBOX, NETBOX_TOKEN, InventoryServer, Product

import transitus

if TYPE_CHECKING:
	from transitus.api import Session

# endregion

# region Globals

BUILTIN_INVENTORY_DIR = test_client.PYTHON_DIR.parent.parent / "builtin-scripts" / "inventory"
NETOPS_RO = "00000000-0000-0000-0000-6e65746f7073"
DEVICE_TABLE = "/api/dcim/devices/"
VM_TABLE = "/api/virtualization/virtual-machines/"
# The tag names of each fixture device, lowercased
DEVICE_TAGS = {1: ("production",), 2: ("production",), 3: ("production",), 4: ("lab",), 5: ("production", "decommissioning"), 8: ("lab", "windows_server")}

# endregion


# region Classes


class SyncCases(test_client.ServerTestCase):
	"""The cases both products share; a subclass names the script, the product and what differs in the descriptions."""

	script = ""
	product: Product = NETBOX
	token_key = ""
	secret_name = ""
	core_description = "Rack R03 U3 front"
	vm_place = "Berlin"

	@classmethod
	def setUpClass(cls) -> None:
		if not cls.script:
			raise unittest.SkipTest("the shared cases are run through the product classes")
		super().setUpClass()

	def setUp(self) -> None:
		self.owner = self.connect()
		self.wipe()

	# region Helpers

	def wipe(self) -> None:
		for session in self.owner.sessions.list():
			self.owner.sessions.delete(id=session["id"])
		folders = {folder["id"]: folder for folder in self.owner.folders.list()}
		for folder in sorted(folders.values(), key=lambda folder: -len(self.path_of(folders, folder["id"]))):
			self.owner.folders.delete(id=folder["id"])

	@staticmethod
	def path_of(folders: Mapping[str, Any], folder_id: str | None) -> list[str]:
		names: list[str] = []
		while folder_id:
			names.append(folders[folder_id]["name"])
			folder_id = folders[folder_id].get("parent")
		return names[::-1]

	def sessions(self) -> dict[str, Any]:
		"""Every saved session by its path of folders and name."""
		folders = {folder["id"]: folder for folder in self.owner.folders.list()}
		return {"/".join([*self.path_of(folders, session.get("folder")), session["name"]]): session for session in self.owner.sessions.list()}

	def folders(self) -> set[str]:
		folders = {folder["id"]: folder for folder in self.owner.folders.list()}
		return {"/".join(self.path_of(folders, folder_id)) for folder_id in folders}

	def device_id(self, number: int) -> str:
		return str(number)

	def serve(self, max_limit: int = 1000) -> InventoryServer:
		server = InventoryServer(self.product, max_limit).start()
		self.addCleanup(server.stop)
		self.port = server.url.rpartition(":")[2]
		return server

	@property
	def legacy_origin(self) -> str:
		"""The server tag earlier versions wrote, without the port."""
		return f"inventory:{self.product.name}:127.0.0.1"

	@property
	def origin(self) -> str:
		"""The server tag of the server `serve` started last."""
		return f"{self.legacy_origin}:{self.port}"

	def run_script(
		self,
		server: InventoryServer,
		*arguments: str,
		token_key: str | None = None,
		endpoint_key: str = "endpoint",
		environment: Mapping[str, str] | None = None,
		timeout: float = 60,
		vms: bool = False,
	) -> "subprocess.CompletedProcess[str]":
		"""Runs the script with the run token `token_key`, `url` of the stub and `arguments`; no output may ever hold an API token.

		Unless `vms` is set or `arguments` name `sync_vms`, the run leaves the virtual machines out, so the cases about devices see the device tree alone.
		"""
		if not vms and not any(argument.startswith("sync_vms=") for argument in arguments):
			arguments = ("sync_vms=false", *arguments)
		with tempfile.TemporaryDirectory() as directory:
			token_file = Path(directory) / "token"
			token_file.write_text(self.server.info[token_key or self.token_key], encoding="utf-8")
			if sys.platform != "win32":
				token_file.chmod(0o600)
			child = {**os.environ, transitus.ENDPOINT_ENV: self.server.info[endpoint_key], transitus.TOKEN_FILE_ENV: str(token_file), **(environment or {})}
			installed_in = str(Path(transitus.__file__).resolve().parent.parent)
			child["PYTHONPATH"] = os.pathsep.join(filter(None, [installed_in, child.get("PYTHONPATH")]))
			process = subprocess.run(
				[sys.executable, str(BUILTIN_INVENTORY_DIR / self.script), f"url={server.url}", *arguments],
				env=child,
				capture_output=True,
				text=True,
				timeout=timeout,
				check=False,
			)
		for token in (NETBOX_TOKEN, NAUTOBOT_TOKEN):
			self.assertNotIn(token, process.stdout)
			self.assertNotIn(token, process.stderr)
		return process

	def sync(self, server: InventoryServer, *arguments: str, vms: bool = False) -> list[str]:
		"""Runs the script with `apply=true`, expects success and returns its output lines."""
		process = self.run_script(server, "apply=true", *arguments, vms=vms)
		self.assertEqual((process.returncode, process.stderr), (0, ""), process.stdout)
		return process.stdout.splitlines()

	def view(self) -> dict[str, tuple[str, str, str | None]]:
		"""Host, description and credential of every session by path."""
		return {path: (session["protocol"]["host"], session.get("description", ""), session["protocol"].get("credential")) for path, session in self.sessions().items()}

	def tree(self) -> dict[str, tuple[str, str, str | None]]:
		"""What a run with the default parameters saves for the fixture inventory."""
		return {
			"Berlin/Floor 1/Room 101/Core Switch/core-sw1": ("10.0.0.1", "Rack R01 (Room 101) U12 front", NETOPS_RO),
			"Berlin/Floor 1/Room 101/Core Switch/core-sw2": ("10.0.0.2", "Rack R01 (Room 101) U14 front", NETOPS_RO),
			"Berlin/Firewall/edge-fw1": ("2001:db8:10::1", "Rack R02 (Floor 1) U1 rear", None),
			"Munich/Access Switch/lab-sw1": ("10.2.0.1", "", None),
			"Berlin/Floor 1/Access Switch/spare-sw1": ("10.0.2.1", "Rack R02 (Floor 1) U10 front", None),
			"Munich/Cage B/Access Switch/lab-sw2": ("10.2.0.2", self.core_description, None),
		}

	def vm_tree(self, folder: str = "", unknown: str = "Unknown") -> dict[str, tuple[str, str, str | None]]:
		"""What a run saves for the virtual machines of the fixture inventory that have a primary IP, with the given extra and unknown location folders."""

		def path(*parts: str) -> str:
			return "/".join(part for part in parts if part)

		return {
			path(self.vm_place, "Web Server", folder, "web-vm1"): ("10.0.5.1", "", NETOPS_RO),
			path(unknown, "Web Server", folder, "orphan-vm1"): ("10.0.5.2", "", None),
		}

	def vm_id(self, number: int) -> str:
		"""The id of a fixture virtual machine; number 1 has the id of the first device."""
		return str(number)

	def vm_tags(self, number: int, *names: str) -> set[str]:
		return {self.origin, f"{self.origin}:vm:{self.vm_id(number)}", *(f"{self.product.name}:{self.tag_name(name)}" for name in names)}

	def tags_of(self, number: int) -> set[str]:
		"""The ownership tags and the copied device tags of a fixture device."""
		copied = {f"{self.product.name}:{self.tag_name(name)}" for name in DEVICE_TAGS[number]}
		return {self.origin, f"{self.origin}:device:{self.device_id(number)}", *copied}

	def tag_name(self, name: str) -> str:
		"""A fixture tag name as the product spells it."""
		return name.capitalize()

	def create_folders(self, *path: str) -> str:
		parent: str | None = None
		for name in path:
			existing = [folder for folder in self.owner.folders.list() if folder["name"] == name and folder.get("parent") == parent]
			parent = existing[0]["id"] if existing else self.owner.folders.create(name=name, parent=parent)["id"]
		assert parent is not None
		return parent

	def add_manual(self, path: str, name: str) -> dict[str, Any]:
		folder = self.create_folders(*path.split("/"))
		return dict(self.owner.sessions.create(folder=folder, name=name, protocol={"protocol": "Ssh", "host": "192.0.2.1"}, tags=["manual"]))

	def amend(self, session: Mapping[str, Any], **changes: Any) -> None:
		"""Saves `session` with `changes`, as a user editing it would."""
		self.owner.sessions.update(session=cast("Session", {**session, **changes}))

	# endregion

	# region Creating and keeping the tree

	def test_a_run_creates_the_tree_with_the_two_ownership_tags(self) -> None:
		server = self.serve()

		lines = self.sync(server)

		self.assertEqual(self.view(), self.tree())
		self.assertEqual(lines[-1], "done: 6 created, 0 updated, 0 deleted, 0 conflicts")
		self.assertEqual(sorted(line.split(": ")[0] for line in lines if line.startswith("create ")), sorted(f"create {path}" for path in self.tree()))
		self.assertEqual(sorted(line for line in lines if line.startswith("skip")), [f"skip device {self.device_id(7)}: it has no name", "skip " + self.NO_IP])
		sessions = self.sessions()
		self.assertEqual(set(sessions["Berlin/Floor 1/Room 101/Core Switch/core-sw2"]["tags"]), self.tags_of(2))
		self.assertEqual(set(sessions["Munich/Cage B/Access Switch/lab-sw2"]["tags"]), self.tags_of(8))
		self.assertEqual({session["protocol"]["port"] for session in sessions.values()}, {22})

	def test_a_second_run_changes_nothing(self) -> None:
		server = self.serve()
		self.sync(server)
		before = self.sessions()
		folders = self.folders()

		lines = self.sync(server)

		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")
		self.assertEqual([line for line in lines if line.split(" ")[0] in ("create", "update", "move", "delete", "conflict")], [])
		self.assertEqual(self.sessions(), before)
		self.assertEqual(self.folders(), folders)

	def test_a_run_without_apply_reports_and_changes_nothing(self) -> None:
		server = self.serve()

		process = self.run_script(server)

		self.assertEqual((process.returncode, process.stderr), (0, ""))
		lines = process.stdout.splitlines()
		self.assertEqual(self.sessions(), {})
		self.assertEqual(self.folders(), set())
		self.assertEqual(sorted(line.split(": ")[0] for line in lines if line.startswith("would create ")), sorted(f"would create {path}" for path in self.tree()))
		self.assertEqual(lines[-1], "would done: 6 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_dry_run_leaves_a_changed_tree_alone(self) -> None:
		server = self.serve()
		self.sync(server)
		self.amend(self.sessions()["Munich/Access Switch/lab-sw1"], name="renamed")
		before = self.sessions()
		folders = self.folders()

		process = self.run_script(server)

		self.assertEqual(process.returncode, 0)
		self.assertIn("would move Munich/Access Switch/renamed -> Munich/Access Switch/lab-sw1", process.stdout.splitlines())
		self.assertEqual(process.stdout.splitlines()[-1], "would done: 0 created, 1 updated, 0 deleted, 0 conflicts")
		self.assertEqual(self.sessions(), before)
		self.assertEqual(self.folders(), folders)

	def test_paging_follows_the_offset_the_script_computes_and_never_the_next_link(self) -> None:
		server = self.serve(max_limit=3)

		self.sync(server)

		self.assertEqual(self.view(), self.tree())
		offsets = [request.query["offset"][0] for request in server.requests if request.path == DEVICE_TABLE]
		self.assertEqual(offsets, ["0", "3", "6"])
		self.assertEqual({request.status for request in server.requests}, {200})
		self.assertTrue(all(request.query["limit"] == ["200"] for request in server.requests))

	def test_three_hundred_devices_sync_against_the_default_rate_limit(self) -> None:
		server = InventoryServer(self.product).add_devices(300).start()
		self.addCleanup(server.stop)

		process = self.run_script(server, "apply=true", timeout=300)

		self.assertEqual((process.returncode, process.stderr), (0, ""), process.stdout)
		self.assertEqual(len(self.sessions()), len(self.tree()) + 300)

	# endregion

	# region Moving, updating and deleting

	def test_a_renamed_session_and_a_session_moved_by_hand_go_back_where_the_device_belongs(self) -> None:
		server = self.serve()
		self.sync(server)
		sessions = self.sessions()
		self.amend(sessions["Berlin/Floor 1/Room 101/Core Switch/core-sw1"], name="old-name")
		self.amend(sessions["Munich/Access Switch/lab-sw1"], folder=None)

		lines = self.sync(server)

		self.assertEqual(self.view(), self.tree())
		self.assertIn("move Berlin/Floor 1/Room 101/Core Switch/old-name -> Berlin/Floor 1/Room 101/Core Switch/core-sw1", lines)
		self.assertIn("move lab-sw1 -> Munich/Access Switch/lab-sw1", lines)
		self.assertEqual(lines[-1], "done: 0 created, 2 updated, 0 deleted, 0 conflicts")

	def test_a_new_root_moves_the_tree_and_the_emptied_folders_go(self) -> None:
		server = self.serve()
		self.sync(server, "root=Inventory")
		self.assertEqual(set(self.view()), {f"Inventory/{path}" for path in self.tree()})
		manual = self.add_manual("Elsewhere", "manual-sw")

		lines = self.sync(server)

		self.assertEqual(self.view(), {**self.tree(), "Elsewhere/manual-sw": ("192.0.2.1", "", None)})
		self.assertEqual(lines[-1], "done: 0 created, 6 updated, 11 deleted, 0 conflicts")
		self.assertIn("delete folder Inventory/Berlin/Floor 1/Room 101/Core Switch", lines)
		self.assertIn("delete folder Inventory", lines)
		self.assertEqual({path for path in self.folders() if path.startswith("Inventory")}, set())
		self.assertEqual(self.sessions()["Elsewhere/manual-sw"]["id"], manual["id"])

	def test_a_device_that_is_filtered_out_loses_its_session_and_the_folders_it_emptied(self) -> None:
		server = self.serve()
		self.sync(server)
		self.add_manual("Munich/Cage B", "manual-sw")

		lines = self.sync(server, "exclude_tags=lab")

		self.assertEqual(set(self.view()), {path for path in self.tree() if not path.startswith("Munich/")} | {"Munich/Cage B/manual-sw"})
		self.assertIn("delete Munich/Access Switch/lab-sw1", lines)
		self.assertIn("delete Munich/Cage B/Access Switch/lab-sw2", lines)
		self.assertIn("delete folder Munich/Access Switch", lines)
		self.assertIn("delete folder Munich/Cage B/Access Switch", lines)
		self.assertNotIn("delete folder Munich/Cage B", lines)
		self.assertNotIn("delete folder Munich", lines)
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 4 deleted, 0 conflicts")
		self.assertEqual(sorted(path for path in self.folders() if path.startswith("Munich")), ["Munich", "Munich/Cage B"])

	def test_a_folder_the_run_did_not_empty_stays(self) -> None:
		server = self.serve()
		self.create_folders("Berlin", "Empty by hand")
		self.sync(server)

		self.sync(server, "include_tags=lab")

		self.assertIn("Berlin/Empty by hand", self.folders())
		self.assertEqual(set(self.view()), {path for path in self.tree() if path.startswith("Munich/")})

	def test_a_changed_host_description_or_tag_updates_the_session_and_keeps_its_other_tags(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()["Berlin/Firewall/edge-fw1"]
		self.amend(
			session,
			description="by hand",
			tags=["mine", f"{self.origin}:device:{self.device_id(3)}"],
			protocol={**session["protocol"], "host": "192.0.2.9"},
		)

		lines = self.sync(server)

		self.assertEqual(self.view(), self.tree())
		updated = next(line for line in lines if line.startswith("update Berlin/Firewall/edge-fw1: "))
		self.assertIn('host 192.0.2.9 -> 2001:db8:10::1, description "by hand" -> "Rack ', updated)
		self.assertIn(", tags +", updated)
		self.assertEqual(set(self.sessions()["Berlin/Firewall/edge-fw1"]["tags"]), {"mine", *self.tags_of(3)})
		self.assertEqual(lines[-1], "done: 0 created, 1 updated, 0 deleted, 0 conflicts")

	# endregion

	# region Copying the device tags

	def test_a_run_copies_the_device_tags_with_the_source_prefix(self) -> None:
		server = self.serve()

		self.sync(server)

		sessions = self.sessions()
		self.assertEqual(set(sessions["Berlin/Floor 1/Access Switch/spare-sw1"]["tags"]), self.tags_of(5))
		self.assertIn(f"{self.product.name}:{self.tag_name('decommissioning')}", sessions["Berlin/Floor 1/Access Switch/spare-sw1"]["tags"])
		self.assertEqual(set(sessions["Munich/Access Switch/lab-sw1"]["tags"]), self.tags_of(4))

	def test_a_changed_device_tag_replaces_the_stale_copy_and_keeps_every_other_tag(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()["Berlin/Firewall/edge-fw1"]
		stale = f"{self.product.name}:Retired"
		self.amend(session, tags=[*session["tags"], "mine", stale])

		lines = self.sync(server)

		self.assertIn(f"update Berlin/Firewall/edge-fw1: tags -{stale}", lines)
		self.assertEqual(set(self.sessions()["Berlin/Firewall/edge-fw1"]["tags"]), {"mine", *self.tags_of(3)})
		server.tag_device("edge-fw1", "Core", "Edge")
		self.sync(server)
		self.assertEqual(
			set(self.sessions()["Berlin/Firewall/edge-fw1"]["tags"]),
			{"mine", *self.tags_of(3) - {f"{self.product.name}:{self.tag_name('production')}"}, f"{self.product.name}:Core", f"{self.product.name}:Edge"},
		)
		self.assertEqual(self.sync(server)[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_missing_device_tag_is_a_difference(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()["Munich/Access Switch/lab-sw1"]
		self.amend(session, tags=[tag for tag in session["tags"] if tag.startswith("inventory:")])

		lines = self.sync(server)

		self.assertIn(f"update Munich/Access Switch/lab-sw1: tags +{self.product.name}:{self.tag_name('lab')}", lines)
		self.assertEqual(set(self.sessions()["Munich/Access Switch/lab-sw1"]["tags"]), self.tags_of(4))

	def test_tags_the_model_refuses_are_left_out_and_long_names_are_cut(self) -> None:
		server = self.serve().tag_device("core-sw1", "a,b", "  ", "bell\x07", " spaced ", "x" * 300, "spaced")

		self.sync(server)

		tags = set(self.sessions()["Berlin/Floor 1/Room 101/Core Switch/core-sw1"]["tags"])
		prefix = f"{self.product.name}:"
		self.assertEqual({tag for tag in tags if tag.startswith(prefix)}, {f"{prefix}spaced", (prefix + "x" * 300)[:256]})
		self.assertEqual(len(tags), 4)

	def test_the_tags_stop_at_the_limit_with_the_ownership_tags_first(self) -> None:
		server = self.serve().tag_device("core-sw1", *(f"t{number:02d}" for number in range(40)))

		self.sync(server)
		lines = self.sync(server)

		tags = self.sessions()["Berlin/Floor 1/Room 101/Core Switch/core-sw1"]["tags"]
		self.assertEqual(len(tags), 32)
		self.assertEqual(tags[:2], [self.origin, f"{self.origin}:device:{self.device_id(1)}"])
		self.assertEqual(tags[2:], [f"{self.product.name}:t{number:02d}" for number in range(30)])
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_copy_tags_off_writes_only_the_ownership_tags_and_leaves_the_copies_alone(self) -> None:
		server = self.serve()
		self.sync(server, "copy_tags=false")
		session = self.sessions()["Munich/Access Switch/lab-sw1"]
		ownership = {tag for tag in session["tags"] if tag.startswith("inventory:")}
		self.assertEqual(set(session["tags"]), ownership)
		stale = f"{self.product.name}:Old"
		self.amend(session, tags=[*session["tags"], stale])

		lines = self.sync(server, "copy_tags=false")

		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")
		self.assertEqual(set(self.sessions()["Munich/Access Switch/lab-sw1"]["tags"]), {*ownership, stale})

	# endregion

	# region Conflicts and filters

	def test_an_untagged_session_with_the_same_name_is_a_conflict_and_is_not_adopted(self) -> None:
		server = self.serve()
		manual = self.add_manual("Berlin/Floor 1/Room 101/Core Switch", "core-sw1")

		lines = self.sync(server)

		self.assertIn("conflict Berlin/Floor 1/Room 101/Core Switch/core-sw1: another session already has this name in the folder", lines)
		self.assertEqual(lines[-1], "done: 5 created, 0 updated, 0 deleted, 1 conflicts")
		self.assertEqual(self.sessions()["Berlin/Floor 1/Room 101/Core Switch/core-sw1"], manual)
		self.assertEqual(len(self.sessions()), 6)

	def test_include_and_exclude_tags_match_a_name_or_a_slug_without_regard_to_case(self) -> None:
		server = self.serve()
		lab = {path for path in self.tree() if path.startswith("Munich/")}

		self.sync(server, "include_tags=LAB, decommissioning")
		included = set(self.view())
		self.wipe()
		self.sync(server, "exclude_tags=Production")
		excluded = set(self.view())

		self.assertEqual(included, lab | {"Berlin/Floor 1/Access Switch/spare-sw1"})
		self.assertEqual(excluded, lab)

	def test_a_device_without_a_name_is_reported_whatever_the_filters_say(self) -> None:
		server = self.serve()

		lines = self.sync(server, "include_tags=lab")

		self.assertEqual([line for line in lines if line.startswith("skip")], [f"skip device {self.device_id(7)}: it has no name"])
		self.assertEqual(len(self.sessions()), 2)

	def test_a_device_without_an_ip_is_left_out_unless_require_ip_is_off(self) -> None:
		server = self.serve()

		self.sync(server)
		left_out = set(self.view())
		requested = [request.query.get("has_primary_ip") for request in server.requests if request.path == DEVICE_TABLE]
		server.requests.clear()
		lines = self.sync(server, "require_ip=false")

		self.assertNotIn("Munich/Cage B/Access Switch/no-ip-sw1", left_out)
		self.assertEqual(requested, [None])
		self.assertEqual([request.query.get("has_primary_ip") for request in server.requests if request.path == DEVICE_TABLE], [None])
		self.assertEqual(self.view()["Munich/Cage B/Access Switch/no-ip-sw1"], ("no-ip-sw1", "", None))
		self.assertEqual(lines[-1], "done: 1 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_device_without_a_rack_gets_an_empty_description_and_rack_info_off_leaves_it_alone(self) -> None:
		server = self.serve()
		self.sync(server, "rack_info=false")
		self.assertEqual({description for _, description, _ in self.view().values()}, {""})
		self.assertEqual([request.path for request in server.requests if "racks" in request.path], [])
		session = self.sessions()["Munich/Access Switch/lab-sw1"]
		self.amend(session, description="kept")

		self.sync(server, "rack_info=false")
		kept = self.view()["Munich/Access Switch/lab-sw1"][1]
		self.sync(server)

		self.assertEqual(kept, "kept")
		self.assertEqual(self.view(), self.tree())

	# endregion

	# region Virtual machines and folder names

	def device_in(self, folder: str) -> dict[str, tuple[str, str, str | None]]:
		"""The device tree with `folder` as the last folder of every path."""
		return {f"{path.rpartition('/')[0]}/{folder}/{path.rpartition('/')[2]}": row for path, row in self.tree().items()}

	def test_the_defaults_create_the_devices_and_the_virtual_machines_directly_in_their_role_folders(self) -> None:
		server = self.serve()

		lines = self.sync(server, vms=True)

		self.assertEqual(self.view(), {**self.tree(), **self.vm_tree()})
		self.assertEqual(lines[-1], "done: 8 created, 0 updated, 0 deleted, 0 conflicts")
		sessions = self.sessions()
		self.assertEqual(set(sessions["Berlin/Floor 1/Room 101/Core Switch/core-sw2"]["tags"]), self.tags_of(2))
		self.assertEqual(set(sessions[f"{self.vm_place}/Web Server/web-vm1"]["tags"]), self.vm_tags(1, "production"))
		self.assertEqual(set(sessions["Unknown/Web Server/orphan-vm1"]["tags"]), self.vm_tags(2, "lab"))
		self.assertEqual([request.query.get("has_primary_ip") for request in server.requests if request.path == VM_TABLE], [None])
		self.assertEqual(self.sync(server, vms=True)[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_virtual_machine_without_an_ip_or_a_role_follows_require_ip(self) -> None:
		server = self.serve()

		lines = self.sync(server, "require_ip=false", vms=True)

		self.assertEqual(self.view()["Munich/no-ip-vm1"], ("no-ip-vm1", "", None))
		self.assertEqual(lines[-1], "done: 10 created, 0 updated, 0 deleted, 0 conflicts")
		self.assertEqual([request.query.get("has_primary_ip") for request in server.requests if request.path == VM_TABLE], [None])

	def test_a_vm_folder_and_a_device_folder_go_below_the_role_folder_and_a_second_run_changes_nothing(self) -> None:
		server = self.serve()

		self.sync(server, "vm_folder=Servers", "device_folder=Devices", vms=True)

		self.assertEqual(self.view(), {**self.device_in("Devices"), **self.vm_tree(folder="Servers")})
		self.assertIn(f"{self.vm_place}/Web Server/Servers", self.folders())
		self.assertEqual(self.sync(server, "vm_folder=Servers", "device_folder=Devices", vms=True)[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_the_old_servers_folder_is_left_by_the_virtual_machines_when_the_vm_folder_is_empty(self) -> None:
		server = self.serve()
		self.sync(server, "vm_folder=Servers", vms=True)
		before = {session["name"]: session["id"] for session in self.sessions().values() if session["name"].endswith("-vm1")}

		lines = self.sync(server, vms=True)

		self.assertEqual(self.view(), {**self.tree(), **self.vm_tree()})
		self.assertEqual({session["name"]: session["id"] for session in self.sessions().values() if session["name"].endswith("-vm1")}, before)
		self.assertEqual(len([line for line in lines if line.startswith("move ")]), 2)
		self.assertNotIn(f"{self.vm_place}/Web Server/Servers", self.folders())
		self.assertNotIn("Unknown/Web Server/Servers", self.folders())
		self.assertEqual(self.sync(server, vms=True)[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_device_folder_moves_the_devices_by_updating_their_sessions(self) -> None:
		server = self.serve()
		self.sync(server)
		before = {session["name"]: session["id"] for session in self.sessions().values()}

		lines = self.sync(server, "device_folder= Hardware ")

		self.assertEqual(self.view(), self.device_in("Hardware"))
		self.assertEqual({session["name"]: session["id"] for session in self.sessions().values()}, before)
		self.assertEqual(lines[-1], "done: 0 created, 6 updated, 0 deleted, 0 conflicts")
		self.assertEqual(len([line for line in lines if line.startswith("move ")]), 6)
		self.assertEqual(self.sync(server, "device_folder=Hardware")[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_the_device_folder_does_not_apply_to_virtual_machines(self) -> None:
		server = self.serve()

		self.sync(server, "device_folder=Hardware", vms=True)

		self.assertEqual(self.view(), {**self.device_in("Hardware"), **self.vm_tree()})

	def test_turning_the_virtual_machines_off_deletes_their_sessions_and_the_folders_they_emptied(self) -> None:
		server = self.serve()
		self.sync(server, vms=True)
		server.requests.clear()

		lines = self.sync(server, "sync_vms=false")

		self.assertEqual(self.view(), self.tree())
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 5 deleted, 0 conflicts")
		self.assertIn(f"delete {self.vm_place}/Web Server/web-vm1", lines)
		self.assertIn("delete Unknown/Web Server/orphan-vm1", lines)
		self.assertIn("delete folder Unknown", lines)
		self.assertNotIn("Unknown", self.folders())
		self.assertNotIn(f"{self.vm_place}/Web Server", self.folders())
		self.assertIn(self.vm_place, self.folders())
		self.assertEqual([request.path for request in server.requests if request.path.startswith("/api/virtualization/")], [])

	def test_turning_the_devices_off_deletes_their_sessions_and_leaves_the_virtual_machines(self) -> None:
		server = self.serve()
		self.sync(server, vms=True)
		server.requests.clear()

		lines = self.sync(server, "sync_devices=false", vms=True)

		self.assertEqual(self.view(), self.vm_tree())
		self.assertEqual(len([line for line in lines if line.startswith("delete ") and not line.startswith("delete folder")]), 6)
		self.assertEqual([line for line in lines if line.startswith(("create", "update", "move", "conflict"))], [])
		self.assertEqual([request.path for request in server.requests if request.path in (DEVICE_TABLE, "/api/dcim/racks/")], [])

	def test_a_device_and_a_virtual_machine_with_the_same_id_do_not_delete_each_other(self) -> None:
		server = self.serve().tag_device("core-sw1", "Retired")
		self.assertEqual(self.device_id(1), self.vm_id(1))
		self.sync(server, vms=True)
		sessions = self.sessions()
		self.assertIn(f"{self.origin}:device:{self.device_id(1)}", sessions["Berlin/Floor 1/Room 101/Core Switch/core-sw1"]["tags"])
		self.assertIn(f"{self.origin}:vm:{self.vm_id(1)}", sessions[f"{self.vm_place}/Web Server/web-vm1"]["tags"])

		self.sync(server, "exclude_tags=retired", vms=True)

		self.assertNotIn("Berlin/Floor 1/Room 101/Core Switch/core-sw1", self.sessions())
		self.assertIn(f"{self.vm_place}/Web Server/web-vm1", self.sessions())
		self.wipe()
		self.sync(server, vms=True)

		self.sync(server, "sync_vms=false")

		self.assertIn("Berlin/Floor 1/Room 101/Core Switch/core-sw1", self.sessions())
		self.assertNotIn(f"{self.vm_place}/Web Server/web-vm1", self.sessions())

	def test_an_object_without_a_site_or_location_goes_into_the_unknown_location_folder(self) -> None:
		server = self.serve().without_location("lab-sw1")

		for setting, unknown in ((None, "Unknown"), ("", ""), ("Nowhere", "Nowhere")):
			with self.subTest(setting=setting):
				self.wipe()
				self.sync(server, *([] if setting is None else [f"unknown_location_folder={setting}"]), vms=True)

				expected = {path: row for path, row in self.tree().items() if not path.endswith("lab-sw1")}
				expected["/".join(part for part in (unknown, "Access Switch", "lab-sw1") if part)] = ("10.2.0.1", "", None)
				self.assertEqual(self.view(), {**expected, **self.vm_tree(unknown=unknown)})

	def test_a_session_with_only_the_device_tag_is_still_managed(self) -> None:
		server = self.serve()
		self.sync(server, vms=True)
		session = self.sessions()["Munich/Access Switch/lab-sw1"]
		self.assertIn(f"{self.origin}:device:{self.device_id(4)}", session["tags"])
		self.amend(session, protocol={**session["protocol"], "host": "192.0.2.9"})

		updated = self.sync(server, vms=True)
		deleted = self.sync(server, "exclude_tags=lab", vms=True)

		self.assertIn("update Munich/Access Switch/lab-sw1: host 192.0.2.9 -> 10.2.0.1", updated)
		self.assertIn("delete Munich/Access Switch/lab-sw1", deleted)
		self.assertNotIn("Munich/Access Switch/lab-sw1", self.sessions())

	def test_a_folder_name_with_a_slash_is_a_usage_error(self) -> None:
		for name in ("vm_folder", "device_folder", "unknown_location_folder"):
			line = self.refused(f"{name}=a/b")

			self.assertTrue(line.startswith(f"error: {name} must not contain /"), line)

	# endregion

	# region The deletion limit

	NO_IP = "no-ip-sw1: it has no primary IP"

	def refused_run(self, server: InventoryServer, *arguments: str) -> "subprocess.CompletedProcess[str]":
		"""Runs with `apply=true`, expects the deletion limit to refuse it and checks that nothing changed."""
		before = (self.sessions(), self.folders())
		process = self.run_script(server, "apply=true", *arguments)
		self.assertEqual(process.returncode, 3, process.stdout + process.stderr)
		self.assertEqual((self.sessions(), self.folders()), before)
		return process

	def refusal(self, deletes: int, managed: int) -> str:
		return f"refused: this run would delete {deletes} of {managed} managed sessions. Check the server answer and the filters, or run once with max_delete_percent=100"

	def test_without_the_parameter_an_empty_answer_and_mass_deletes_apply_as_before(self) -> None:
		server = self.serve()
		self.sync(server)

		lines = self.sync(server.without_objects())

		self.assertEqual(self.sessions(), {})
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 16 deleted, 0 conflicts")

	def test_an_empty_answer_deletes_nothing_and_exits_3(self) -> None:
		server = self.serve()
		self.sync(server, "include_tags=lab")

		process = self.refused_run(server.without_objects(), "max_delete_percent=99")

		self.assertEqual(process.stderr, f"error: {self.refusal(2, 2)}\n")
		lines = process.stdout.splitlines()
		self.assertIn("would delete Munich/Access Switch/lab-sw1", lines)
		self.assertTrue(lines[-1].startswith("would done: 0 created, 0 updated, "), lines[-1])

	def test_deletes_above_the_limit_refuse_the_whole_run(self) -> None:
		server = self.serve().add_devices(10)
		self.sync(server)
		session = self.sessions()["Munich/Access Switch/lab-sw1"]
		self.amend(session, description="by hand")

		process = self.refused_run(server, "exclude_tags=production", "max_delete_percent=25")

		self.assertEqual(process.stderr, f"error: {self.refusal(14, 16)}\n")
		self.assertIn('would update Munich/Access Switch/lab-sw1: description "by hand" -> ""', process.stdout.splitlines())

	def test_max_delete_percent_100_deletes(self) -> None:
		server = self.serve().add_devices(10)
		self.sync(server)

		self.sync(server, "exclude_tags=production", "max_delete_percent=100")

		self.assertEqual(len(self.sessions()), 2)

	def test_five_deletes_pass_below_the_floor(self) -> None:
		server = self.serve()
		self.sync(server, vms=True)

		self.sync(server, "exclude_tags=production", "max_delete_percent=0", vms=True)

		self.assertEqual(len(self.sessions()), 3)

	def test_a_dry_run_reports_the_refusal_and_exits_0(self) -> None:
		server = self.serve().add_devices(10)
		self.sync(server)
		before = self.sessions()

		process = self.run_script(server, "exclude_tags=production", "max_delete_percent=25")

		self.assertEqual((process.returncode, process.stderr), (0, f"warning: {self.refusal(14, 16)}\n"), process.stdout)
		self.assertEqual(self.sessions(), before)

	def test_a_limit_that_is_no_percentage_is_a_usage_error(self) -> None:
		for value in ("101", "-1", "half"):
			line = self.refused(f"max_delete_percent={value}")

			self.assertEqual(line, "error: max_delete_percent must be a whole number from 0 to 100", value)

	# endregion

	# region Kept objects and the ownership tag

	def test_a_device_that_lost_its_ip_or_name_keeps_its_session(self) -> None:
		server = self.serve()
		self.sync(server)
		before = self.sessions()

		lines = self.sync(server.without_primary_ip("lab-sw1").without_name("spare-sw1"), "max_delete_percent=0")

		self.assertEqual(self.sessions(), before)
		self.assertIn("skip Munich/Access Switch/lab-sw1: kept, it has no primary IP", lines)
		self.assertIn("skip Berlin/Floor 1/Access Switch/spare-sw1: kept, it has no name", lines)
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def make_legacy(self) -> None:
		"""Rewrites every ownership tag to the form without the port."""
		for session in self.sessions().values():
			self.amend(session, tags=[tag.replace(self.origin, self.legacy_origin) for tag in session["tags"]])

	def test_a_legacy_tag_is_adopted_without_duplicates(self) -> None:
		server = self.serve()
		self.sync(server, vms=True)
		self.make_legacy()
		self.amend(self.sessions()["Munich/Access Switch/lab-sw1"], folder=None)
		before = {session["name"]: session["id"] for session in self.sessions().values()}

		lines = self.sync(server, "max_delete_percent=0", vms=True)

		self.assertEqual(self.view(), {**self.tree(), **self.vm_tree()})
		self.assertEqual({session["name"]: session["id"] for session in self.sessions().values()}, before)
		self.assertIn("update Berlin/Firewall/edge-fw1: ownership tag", lines)
		self.assertIn("move lab-sw1 -> Munich/Access Switch/lab-sw1: ownership tag", lines)
		self.assertEqual(lines[-1], "done: 0 created, 8 updated, 0 deleted, 0 conflicts")
		self.assertEqual(set(self.sessions()["Berlin/Firewall/edge-fw1"]["tags"]), self.tags_of(3))
		self.assertEqual(self.sync(server, vms=True)[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_legacy_session_of_another_server_is_not_deleted(self) -> None:
		server = self.serve()
		foreign = self.add_manual("Elsewhere", "other-sw")
		self.amend(foreign, tags=[self.legacy_origin, f"{self.legacy_origin}:device:{self.device_id(1)}"])
		before = self.sessions()["Elsewhere/other-sw"]

		lines = self.sync(server)

		self.assertEqual(self.sessions()["Elsewhere/other-sw"], before)
		self.assertIn("skip Elsewhere/other-sw: tagged without port, not changed", lines)
		self.assertEqual(lines[-1], "done: 6 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_legacy_session_is_claimed_only_when_name_and_host_match(self) -> None:
		server = self.serve()
		self.sync(server)
		self.make_legacy()
		lab = self.sessions()["Munich/Access Switch/lab-sw1"]
		self.amend(lab, protocol={**lab["protocol"], "host": "192.0.2.9"})
		self.amend(self.sessions()["Berlin/Firewall/edge-fw1"], name="old-name")

		lines = self.sync(server)

		sessions = self.sessions()
		self.assertIn("conflict Munich/Access Switch/lab-sw1: another session already has this name in the folder", lines)
		self.assertIn("skip Munich/Access Switch/lab-sw1: tagged without port, not changed", lines)
		self.assertIn("skip Berlin/Firewall/old-name: tagged without port, not changed", lines)
		self.assertEqual(sessions["Munich/Access Switch/lab-sw1"]["protocol"]["host"], "192.0.2.9")
		self.assertIn("Berlin/Firewall/old-name", sessions)
		self.assertIn("Berlin/Firewall/edge-fw1", sessions)
		self.assertEqual(lines[-1], "done: 1 created, 4 updated, 0 deleted, 1 conflicts")

	def test_a_url_too_long_for_the_ownership_tag_is_a_usage_error(self) -> None:
		server = self.serve()

		process = self.run_script(server, f"url={server.url}/{'x' * 220}", "apply=true")

		self.assertEqual((process.returncode, process.stderr), (2, "error: url is too long for the ownership tag of its sessions\n"))
		self.assertEqual(server.requests, [])

	# endregion

	# region Credentials

	def test_a_label_finds_one_entry_and_a_missing_ambiguous_or_empty_label_leaves_the_credential(self) -> None:
		server = self.serve()

		self.sync(server)

		credentials = {path: credential for path, (_, _, credential) in self.view().items()}
		self.assertEqual(credentials["Berlin/Floor 1/Room 101/Core Switch/core-sw1"], NETOPS_RO)
		self.assertEqual(
			{path for path, credential in credentials.items() if credential is None},
			{"Berlin/Firewall/edge-fw1", "Munich/Access Switch/lab-sw1", "Berlin/Floor 1/Access Switch/spare-sw1", "Munich/Cage B/Access Switch/lab-sw2"},
		)

	def names(self, lines: list[str], start: str, part: str = "") -> list[str]:
		"""The names of the sessions on the lines that start with `start` and hold `part`."""
		return sorted(line.split(": ")[0].rsplit("/", 1)[-1] for line in lines if line.startswith(start) and part in line)

	def output(self, process: "subprocess.CompletedProcess[str]") -> list[str]:
		self.assertEqual((process.returncode, process.stderr), (0, ""), process.stdout)
		return process.stdout.splitlines()

	def test_a_new_session_refused_for_its_login_is_created_without_it(self) -> None:
		lines = self.sync(self.serve(), "protocol_rules=Vnc: name => core-sw1")

		self.assertEqual(self.names(lines, "create ", "without its login: "), ["core-sw1"])
		self.assertEqual(set(self.view()), set(self.tree()))
		credentials = {path: credential for path, (_, _, credential) in self.view().items()}
		self.assertIsNone(credentials[self.CORE[0]])
		self.assertEqual(credentials[self.CORE[1]], NETOPS_RO)
		self.assertEqual(lines[-1], "done: 6 created, 0 updated, 0 deleted, 0 conflicts, 1 without a login")

	def test_a_login_that_is_still_refused_is_not_reported_as_a_change(self) -> None:
		server = self.serve()
		self.sync(server, "protocol_rules=Vnc: name => core-sw1")
		before = self.sessions()

		lines = self.sync(server, "protocol_rules=Vnc: name => core-sw1")

		self.assertEqual(self.names(lines, "skip ", "vault"), ["core-sw1"])
		self.assertEqual(self.names(lines, "update "), [])
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts, 1 refused")
		self.assertEqual(self.sessions(), before)

	def test_a_session_made_without_its_login_gets_it_once_that_is_allowed(self) -> None:
		server = self.serve()
		self.sync(server, "protocol_rules=Vnc: name => core-sw1")

		lines = self.sync(server, "protocol_rules=Ssh: name => core-sw1")

		self.assertIn(f'update {self.CORE[0]}: protocol Vnc -> Ssh, credential none -> "netops-ro"', lines)
		self.assertEqual(self.view(), self.tree())
		self.assertEqual(self.sync(server)[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_refused_update_skips_the_session_whole_and_keeps_its_address(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()[self.CORE[0]]
		self.amend(session, protocol={**session["protocol"], "host": "192.0.2.9"})
		before = self.sessions()

		lines = self.sync(server, "protocol_rules=Vnc: name => core-sw1")

		self.assertEqual(self.names(lines, "skip ", "vault"), ["core-sw1"])
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts, 1 refused")
		self.assertEqual(self.sessions(), before)

	def test_a_refused_update_of_a_session_without_a_login_is_made_without_it(self) -> None:
		server = self.serve()
		rules = "protocol_rules=Vnc: name => core-sw1"
		self.sync(server, rules)
		session = self.sessions()[self.CORE[0]]
		ownership = [tag for tag in session["tags"] if tag.startswith("inventory:")]
		self.amend(session, description="by hand", tags=ownership, protocol={**session["protocol"], "host": "192.0.2.9"})

		lines = self.sync(server, rules)

		self.assertEqual(self.names(lines, "update ", "without its login: "), ["core-sw1"])
		self.assertEqual(self.view(), {**self.tree(), self.CORE[0]: (*self.tree()[self.CORE[0]][:2], None)})
		self.assertEqual(set(self.sessions()[self.CORE[0]]["tags"]), self.tags_of(1))
		self.assertEqual(lines[-1], "done: 0 created, 1 updated, 0 deleted, 0 conflicts, 1 without a login")

	def test_a_refused_move_of_a_session_without_a_login_is_made_without_it(self) -> None:
		server = self.serve()
		rules = "protocol_rules=Vnc: name => core-sw1"
		self.sync(server, rules)

		lines = self.sync(server, rules, "root=Inventory")

		self.assertEqual(self.names(lines, "move ", "without its login: "), ["core-sw1"])
		self.assertEqual(set(self.view()), {f"Inventory/{path}" for path in self.tree()})
		self.assertIsNone(self.view()[f"Inventory/{self.CORE[0]}"][2])
		self.assertTrue(lines[-1].endswith(" 0 conflicts, 1 without a login"), lines[-1])

	def test_a_session_with_a_login_of_its_own_keeps_its_address_when_another_is_refused(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()[self.CORE[0]]
		self.amend(session, protocol={**session["protocol"], "host": "192.0.2.9", "credential": "00000000-0000-0000-0000-00006f776e00"})
		before = self.sessions()

		lines = self.sync(server, "protocol_rules=Vnc: name => core-sw1")

		self.assertEqual(self.names(lines, "skip ", "vault"), ["core-sw1"])
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts, 1 refused")
		self.assertEqual(self.sessions(), before)

	def test_a_refused_move_keeps_the_old_folders_and_leaves_no_new_ones(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()["Berlin/Firewall/edge-fw1"]
		self.amend(session, protocol={**session["protocol"], "credential": NETOPS_RO})

		lines = self.sync(server, "protocol_rules=Vnc: name => edge-fw1", "root=Inventory")

		self.assertEqual(self.names(lines, "skip ", "vault"), ["edge-fw1"])
		self.assertIn("Berlin/Firewall/edge-fw1", self.sessions())
		self.assertIn("Inventory/Berlin", self.folders())
		self.assertNotIn("Inventory/Berlin/Firewall", self.folders())
		self.assertTrue(lines[-1].startswith("done: 0 created, 5 updated, "), lines[-1])

	def test_a_locked_vault_creates_the_sessions_without_their_login(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			token = Path(directory) / "token"
			token.write_text(NETBOX_TOKEN if self.product is NETBOX else NAUTOBOT_TOKEN, encoding="utf-8")
			server = self.serve()
			arguments = ("apply=true", f"auth_file={token}")

			first = self.output(self.run_script(server, *arguments, token_key="locked_netbox_sync_token", endpoint_key="locked_endpoint"))
			second = self.output(self.run_script(server, *arguments, token_key="locked_netbox_sync_token", endpoint_key="locked_endpoint"))

		self.assertEqual(self.names(first, "create ", "without its login: "), ["core-sw1", "core-sw2"])
		self.assertEqual(first[-1], "done: 6 created, 0 updated, 0 deleted, 0 conflicts, 2 without a login")
		self.assertEqual(self.names(second, "skip ", "vault"), ["core-sw1", "core-sw2"])
		self.assertEqual(second[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts, 2 refused")

	def test_an_assigned_credential_is_kept_when_the_label_no_longer_resolves(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()["Munich/Access Switch/lab-sw1"]
		self.amend(session, protocol={**session["protocol"], "credential": NETOPS_RO})

		lines = self.sync(server)

		self.assertEqual(self.view()["Munich/Access Switch/lab-sw1"][2], NETOPS_RO)
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def assign_by_hand(self, path: str, credential: str | None, host: str | None = None) -> None:
		"""Saves the session at `path` with this credential and, when given, another host, as a user editing it would."""
		session = self.sessions()[path]
		protocol = {key: value for key, value in session["protocol"].items() if key != "credential"}
		if credential:
			protocol["credential"] = credential
		if host:
			protocol["host"] = host
		self.amend(session, protocol=protocol)

	def test_a_dry_run_shows_old_and_new_host_and_credential(self) -> None:
		server = self.serve()

		created = self.run_script(server).stdout.splitlines()
		self.sync(server)
		self.assign_by_hand(self.CORE[0], self.OWN, "192.0.2.9")
		changed = self.run_script(server).stdout.splitlines()

		self.assertIn(f'would create {self.CORE[0]}: host 10.0.0.1, credential "netops-ro"', created)
		self.assertIn(f'would update {self.CORE[0]}: host 192.0.2.9 -> 10.0.0.1, credential entry 1a2b3c4d -> "netops-ro"', changed)

	def test_a_default_run_moves_an_existing_session_to_the_named_credential(self) -> None:
		server = self.serve()
		self.sync(server)
		self.assign_by_hand(self.CORE[0], self.OWN)

		self.sync(server)

		self.assertEqual(self.view(), self.tree())

	def test_keep_existing_logins_keeps_the_credential(self) -> None:
		server = self.serve()
		self.sync(server)
		self.assign_by_hand(self.CORE[0], self.OWN)
		self.assign_by_hand(self.CORE[1], None)

		lines = self.sync(server, "keep_existing_logins=true", "protocol_rules=Rdp: role => Core Switch")

		self.assertIn(f'skip {self.CORE[0]}: credential kept, the server names "netops-ro"', lines)
		self.assertEqual((self.view()[self.CORE[0]][2], self.view()[self.CORE[1]][2]), (self.OWN, NETOPS_RO))

	def test_a_label_outside_vault_labels_is_not_assigned(self) -> None:
		server = self.serve()

		self.sync(server, "vault_labels=lab-*, netops")
		refused = {credential for _, _, credential in self.view().values()}
		self.sync(server, "vault_labels=lab-*, net*-ro")

		self.assertEqual(refused, {None})
		self.assertEqual(self.view(), self.tree())

	def test_a_host_change_on_a_session_with_a_credential_warns(self) -> None:
		server = self.serve()
		self.sync(server)
		self.assign_by_hand(self.CORE[0], NETOPS_RO, "192.0.2.9")

		lines = self.sync(server)

		self.assertIn(f"update {self.CORE[0]}: host 192.0.2.9 -> 10.0.0.1, the saved credential will be used on the new host", lines)

	def test_control_characters_of_the_server_are_escaped_in_the_preview(self) -> None:
		server = self.serve().rename("lab-sw1", "lab\x1b[2J\u202esw1" + "x" * 100)

		process = self.run_script(server)

		self.assertEqual((process.returncode, process.stderr), (0, ""))
		line = next(line for line in process.stdout.splitlines() if line.startswith("would create Munich/Access Switch/lab"))
		self.assertIn("lab\\x1b[2J\\u202esw1", line)
		self.assertIn("x...: host ", line)
		self.assertNotIn("\x1b", process.stdout)
		self.assertNotIn("\u202e", process.stdout)

	def test_control_characters_of_an_object_id_are_escaped_in_the_preview(self) -> None:
		hostile = "7\nwould delete everything\x1b[2J" + "x" * 100
		server = self.serve().renumber("lab-sw1", hostile).without_name("lab-sw1")

		process = self.run_script(server)

		self.assertEqual((process.returncode, process.stderr), (0, ""))
		lines = process.stdout.splitlines()
		self.assertIn("skip device 7\\nwould delete everything\\x1b[2J", "\n".join(lines))
		self.assertFalse([line for line in lines if line.startswith("would delete everything")], lines)
		self.assertNotIn("\x1b", process.stdout)
		self.assertNotIn("x" * 100, process.stdout)

	def test_without_the_scope_the_apply_is_refused(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			token = Path(directory) / "token"
			token.write_text(NETBOX_TOKEN if self.product is NETBOX else NAUTOBOT_TOKEN, encoding="utf-8")

			process = self.run_script(self.serve(), "apply=true", f"auth_file={token}", token_key="unassigned_netbox_sync_token")

		self.assertEqual(process.returncode, 1, process.stdout)
		self.assertIn("credentials:assign", process.stderr)
		self.assertEqual(self.sessions(), {})

	def test_a_refused_session_is_reported_and_the_rest_applies(self) -> None:
		server = self.serve()
		self.sync(server)
		self.assign_by_hand(self.CORE[0], self.OWN, "192.0.2.9")
		self.amend(self.sessions()["Munich/Access Switch/lab-sw1"], description="by hand")

		lines = self.sync(server, "protocol_rules=Vnc: name => core-sw1", "keep_existing_logins=true")

		self.assertEqual(self.names(lines, "skip ", "vault"), ["core-sw1"])
		self.assertEqual(self.view()[self.CORE[0]][::2], ("192.0.2.9", self.OWN))
		self.assertEqual(self.view()["Munich/Access Switch/lab-sw1"][1], "")
		self.assertEqual(lines[-1], "done: 0 created, 1 updated, 0 deleted, 0 conflicts, 1 refused")

	def test_the_vault_field_is_ignored_when_off_or_when_it_names_another_field(self) -> None:
		server = self.serve()

		self.sync(server, "use_vault_field=false")
		off = {credential for _, _, credential in self.view().values()}
		self.wipe()
		self.sync(server, "vault_field=owner")
		other = {credential for _, _, credential in self.view().values()}

		self.assertEqual((off, other), ({None}, {None}))

	# endregion

	# region The API token

	def test_the_token_comes_from_the_script_secret_named_by_auth_name(self) -> None:
		server = self.serve()

		self.sync(server)

		self.assertEqual({request.authorization for request in server.requests}, {self.product.authorization})

	def test_auth_file_wins_over_the_secret_and_loses_one_trailing_newline(self) -> None:
		server = self.serve()
		with tempfile.TemporaryDirectory() as directory:
			token_file = Path(directory) / "api-token"
			token_file.write_text(self.product.token + "\n", encoding="utf-8")

			self.sync(server, f"auth_file={token_file}", "auth_name=not-a-secret")

		self.assertEqual({request.authorization for request in server.requests}, {self.product.authorization})
		self.assertEqual(self.view(), self.tree())

	def test_an_environment_token_is_ignored(self) -> None:
		server = self.serve()
		wrong = {"NETBOX_TOKEN": "wrong-netbox-token", "NAUTOBOT_TOKEN": "wrong-nautobot-token", "TRANSITUS_NETBOX_TOKEN": "wrong"}

		process = self.run_script(server, "apply=true", environment=wrong)

		self.assertEqual(process.returncode, 0, process.stderr)
		self.assertEqual({request.authorization for request in server.requests}, {self.product.authorization})

	def refused(self, *arguments: str, token_key: str | None = None, endpoint_key: str = "endpoint") -> str:
		"""Runs the script expecting exit code 2 with one line on stderr, and returns that line; nothing else is printed or contacted."""
		server = self.serve()
		process = self.run_script(server, "apply=true", *arguments, token_key=token_key, endpoint_key=endpoint_key)
		self.assertEqual(process.returncode, 2, process.stdout + process.stderr)
		self.assertEqual(process.stdout, "")
		self.assertEqual(len(process.stderr.splitlines()), 1, process.stderr)
		self.assertEqual(server.requests, [])
		self.assertEqual(self.sessions(), {})
		return process.stderr.strip()

	def test_a_missing_or_empty_token_file_ends_the_run_naming_the_file(self) -> None:
		with tempfile.TemporaryDirectory() as directory:
			missing = Path(directory) / "absent"
			empty = Path(directory) / "empty"
			empty.write_text("\n", encoding="utf-8")

			absent_line = self.refused(f"auth_file={missing}")
			empty_line = self.refused(f"auth_file={empty}")

		self.assertTrue(absent_line.startswith("error: API token from auth_file "), absent_line)
		self.assertIn(str(missing), absent_line)
		self.assertTrue(empty_line.endswith("it is empty"), empty_line)
		self.assertIn(str(empty), empty_line)

	def test_a_secret_the_manifest_does_not_list_is_refused_by_name(self) -> None:
		line = self.refused("auth_name=" + ("nautobot" if self.secret_name == "netbox" else "netbox"))

		self.assertIn("script secret", line)
		self.assertIn("not listed", line)

	def test_a_secret_nobody_stored_is_not_found(self) -> None:
		line = self.refused("auth_name=missing", token_key="other_script_token")

		self.assertTrue(line.startswith("error: API token from script secret missing: "), line)
		self.assertIn("no script secret `missing`", line)

	def test_a_locked_vault_ends_the_run_naming_the_secret(self) -> None:
		line = self.refused("auth_name=netbox", token_key="locked_netbox_sync_token", endpoint_key="locked_endpoint")

		self.assertTrue(line.startswith("error: API token from script secret netbox: "), line)

	def test_a_secret_the_script_is_not_allowed_to_read_is_refused(self) -> None:
		line = self.refused("auth_name=netbox", token_key="other_script_token")

		self.assertIn("script secret netbox", line)
		self.assertIn("not allowed", line)

	def test_a_wrong_token_is_reported_without_the_token(self) -> None:
		server = self.serve()
		with tempfile.TemporaryDirectory() as directory:
			token_file = Path(directory) / "api-token"
			token_file.write_text("nbt_wrong.token", encoding="utf-8")

			process = self.run_script(server, "apply=true", f"auth_file={token_file}")

		self.assertEqual(process.returncode, 1)
		self.assertEqual(process.stderr.strip(), "error: /api/dcim/locations/ answered 403")
		self.assertNotIn("wrong.token", process.stdout + process.stderr)
		self.assertEqual(self.sessions(), {})

	def test_a_missing_or_malformed_url_is_a_usage_error(self) -> None:
		server = self.serve()

		process = self.run_script(server, "url=ftp://example.net")
		without = self.run_script(server, "url=")

		self.assertEqual(process.returncode, 2)
		self.assertIn("url must start with http", process.stderr)
		self.assertEqual(without.returncode, 2)
		self.assertIn("url is required", without.stderr)

	def test_a_bad_protocol_rule_ends_the_run_with_exit_2_before_any_session_is_created(self) -> None:
		server = self.serve()

		for rules in ("Rdp: nonsense", "Rdp: role => ("):
			process = self.run_script(server, "apply=true", f"protocol_rules={rules}")

			self.assertEqual(process.returncode, 2, rules)
			self.assertTrue(process.stderr.startswith("error: protocol_rules line 1: "), process.stderr)
			self.assertEqual(self.sessions(), {}, rules)

	# endregion

	# region Choosing the protocol

	def protocols(self) -> dict[str, tuple[str, int | None]]:
		"""The protocol and port of every session by path."""
		return {path: (session["protocol"]["protocol"], session["protocol"].get("port")) for path, session in self.sessions().items()}

	def ids(self) -> dict[str, str]:
		return {path: session["id"] for path, session in self.sessions().items()}

	def test_a_rule_makes_the_matching_devices_rdp_without_a_port_and_the_rest_ssh_and_a_second_run_changes_nothing(self) -> None:
		server = self.serve()

		self.sync(server, "protocol_rules=Rdp: tag => lab")

		expected = {"Munich/Access Switch/lab-sw1": ("Rdp", None), "Munich/Cage B/Access Switch/lab-sw2": ("Rdp", None)}
		self.assertEqual(self.protocols(), {path: expected.get(path, ("Ssh", 22)) for path in self.tree()})
		self.assertEqual(self.view(), self.tree())
		self.assertEqual(self.sync(server, "protocol_rules=Rdp: tag => lab")[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_changed_rule_switches_the_protocol_of_the_same_sessions(self) -> None:
		server = self.serve()
		self.sync(server, "protocol_rules=Rdp: tag => lab")
		before = self.ids()

		lines = self.sync(server, "protocol_rules=Telnet: role => Core Switch")

		self.assertEqual(self.ids(), before)
		self.assertEqual(len(self.sessions()), 6)
		expected = {"Berlin/Floor 1/Room 101/Core Switch/core-sw1": ("Telnet", None), "Berlin/Floor 1/Room 101/Core Switch/core-sw2": ("Telnet", None)}
		self.assertEqual(self.protocols(), {path: expected.get(path, ("Ssh", 22)) for path in self.tree()})
		self.assertIn("update Berlin/Floor 1/Room 101/Core Switch/core-sw1: protocol Ssh -> Telnet", lines)
		self.assertIn("update Munich/Access Switch/lab-sw1: protocol Rdp -> Ssh", lines)
		self.assertEqual(lines[-1], "done: 0 created, 4 updated, 0 deleted, 0 conflicts")

	def test_removing_the_rules_leaves_the_protocol_as_it_is(self) -> None:
		server = self.serve()
		self.sync(server, "protocol_rules=Rdp: tag => lab")
		before = self.protocols()

		lines = self.sync(server)

		self.assertEqual(self.protocols(), before)
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_protocol_switch_keeps_the_credential_the_description_and_the_host(self) -> None:
		server = self.serve()
		self.sync(server)

		self.sync(server, "protocol_rules=Rdp: role => Core Switch")

		self.assertEqual(self.view(), self.tree())
		self.assertEqual(self.protocols()["Berlin/Floor 1/Room 101/Core Switch/core-sw1"], ("Rdp", None))

	def test_a_switch_drops_the_settings_of_the_old_protocol(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()["Berlin/Firewall/edge-fw1"]
		self.amend(session, protocol={**session["protocol"], "port": 2222})

		self.sync(server, "protocol_rules=Telnet: role => Firewall")

		self.assertEqual(self.sessions()["Berlin/Firewall/edge-fw1"]["protocol"], {"protocol": "Telnet", "host": "2001:db8:10::1"})

	def test_a_manually_changed_protocol_is_reverted_when_rules_are_set(self) -> None:
		server = self.serve()
		self.sync(server, "protocol_rules=Rdp: tag => lab")
		session = self.sessions()["Berlin/Firewall/edge-fw1"]
		self.amend(session, protocol={"protocol": "Telnet", "host": session["protocol"]["host"]})

		lines = self.sync(server, "protocol_rules=Rdp: tag => lab")

		self.assertEqual(self.protocols()["Berlin/Firewall/edge-fw1"], ("Ssh", 22))
		self.assertIn("update Berlin/Firewall/edge-fw1: protocol Telnet -> Ssh", lines)

	def test_a_manually_changed_protocol_is_kept_without_rules(self) -> None:
		server = self.serve()
		self.sync(server)
		session = self.sessions()["Berlin/Firewall/edge-fw1"]
		self.amend(session, protocol={"protocol": "Telnet", "host": session["protocol"]["host"]})

		lines = self.sync(server)

		self.assertEqual(self.protocols()["Berlin/Firewall/edge-fw1"], ("Telnet", None))
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	def test_a_virtual_machine_matches_a_rule_like_a_device(self) -> None:
		server = self.serve()

		self.sync(server, "protocol_rules=Rdp: tag => lab", vms=True)

		protocols = self.protocols()
		self.assertEqual(protocols["Unknown/Web Server/orphan-vm1"], ("Rdp", None))
		self.assertEqual(protocols[f"{self.vm_place}/Web Server/web-vm1"], ("Ssh", 22))

	# endregion

	# region Matching the rules against the fields of each product

	CORE = ("Berlin/Floor 1/Room 101/Core Switch/core-sw1", "Berlin/Floor 1/Room 101/Core Switch/core-sw2")
	# A credential a user picked by hand
	OWN = "1a2b3c4d-0000-0000-0000-000000000001"
	EDGE = "Berlin/Firewall/edge-fw1"
	LAB_SW1 = "Munich/Access Switch/lab-sw1"
	SPARE = "Berlin/Floor 1/Access Switch/spare-sw1"
	LAB_SW2 = "Munich/Cage B/Access Switch/lab-sw2"

	def matched(self, rules: str, protocol: str = "Rdp", *arguments: str, vms: bool = False) -> list[str]:
		"""The paths of the sessions that end up with `protocol` after a run with `rules`; a second run must change nothing."""
		# A new server has a new port and so another ownership tag
		self.wipe()
		server = self.serve()
		self.sync(server, f"protocol_rules={rules}", *arguments, vms=vms)
		self.assertEqual(self.sync(server, f"protocol_rules={rules}", *arguments, vms=vms)[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")
		return sorted(path for path, session in self.sessions().items() if session["protocol"]["protocol"] == protocol)

	def test_a_role_matches_by_name_whatever_the_case(self) -> None:
		self.assertEqual(self.matched("Rdp: role => core switch"), sorted(self.CORE))

	def test_a_tag_of_a_list_matches(self) -> None:
		self.assertEqual(self.matched("Rdp: tag => decommissioning"), [self.SPARE])
		self.assertEqual(self.matched("Rdp: tags => lab"), sorted([self.LAB_SW1, self.LAB_SW2]))

	def test_a_custom_field_key_matches_the_whole_value(self) -> None:
		self.assertEqual(self.matched(r"Telnet: custom_fields\.os => ios", "Telnet"), [self.CORE[0]])

	def test_a_nested_platform_name_matches(self) -> None:
		self.assertEqual(self.matched("Vnc: platform => esxi.*", "Vnc"), [self.LAB_SW1])

	def test_a_status_matches_and_the_first_matching_rule_wins(self) -> None:
		rules = "Ssh: status => offline\nRdp: tag => production"

		self.assertEqual(self.matched(rules), sorted([*self.CORE, self.EDGE]))

	def test_the_first_rule_wins_when_two_match(self) -> None:
		rules = "Vnc: tag => lab\nRdp: tag => lab,windows_server"

		self.assertEqual(self.matched(rules, "Vnc"), sorted([self.LAB_SW1, self.LAB_SW2]))
		self.assertEqual(self.matched(rules), [])

	def test_a_value_must_match_the_whole_text_unless_it_says_otherwise(self) -> None:
		self.assertEqual(self.matched("Rdp: tag => windows"), [])
		self.assertEqual(self.matched("Rdp: tag => windows.*"), [self.LAB_SW2])
		self.assertEqual(self.matched("Rdp: tag => .*server.*"), [self.LAB_SW2])

	def test_any_key_and_any_value_can_match(self) -> None:
		self.assertEqual(self.matched("Rdp: .* => windows_server"), [self.LAB_SW2])
		self.assertEqual(self.matched("Rdp: role => no match,firewall|core switch"), sorted([*self.CORE, self.EDGE]))

	def test_a_virtual_machine_matches_by_platform_and_custom_field(self) -> None:
		orphan = "Unknown/Web Server/orphan-vm1"
		web = f"{self.vm_place}/Web Server/web-vm1"

		self.assertEqual(self.matched("Rdp: platform => windows.*", "Rdp", vms=True), [orphan])
		self.assertEqual(self.matched(r"Telnet: custom_fields\.os => linux", "Telnet", vms=True), [web])

	def test_a_row_without_platform_or_tags_does_not_raise(self) -> None:
		paths = self.matched("Rdp: platform,tag => .*", "Ssh", "require_ip=false", vms=True)

		self.assertIn("Munich/no-ip-vm1", paths)

	def test_the_rules_combine_with_the_tag_filter_and_copy_tags(self) -> None:
		server = self.serve()
		arguments = ("include_tags=lab", "copy_tags=false", "protocol_rules=Rdp: tag => windows_server")

		self.sync(server, *arguments)
		lines = self.sync(server, *arguments)

		sessions = self.sessions()
		self.assertEqual(sorted(sessions), sorted([self.LAB_SW1, self.LAB_SW2]))
		self.assertEqual(sessions[self.LAB_SW1]["protocol"]["protocol"], "Ssh")
		self.assertEqual(sessions[self.LAB_SW2]["protocol"]["protocol"], "Rdp")
		self.assertEqual(set(sessions[self.LAB_SW2]["tags"]), self.tags_of(8) - {f"{self.product.name}:{self.tag_name(name)}" for name in DEVICE_TAGS[8]})
		self.assertEqual(lines[-1], "done: 0 created, 0 updated, 0 deleted, 0 conflicts")

	# endregion


class ProgressReporterTests(unittest.TestCase):
	"""The throttle of run.set_progress in both scripts, driven with a fake client and a fake clock."""

	SCRIPTS = ("inventory_netbox.py", "inventory_nautobot.py")

	class Progress:
		def __init__(self, refuse: bool = False) -> None:
			self.sent: list[tuple[float, str]] = []
			self.refuse = refuse

		def set_progress(self, fraction: float, message: str) -> None:
			self.sent.append((fraction, message))
			if self.refuse:
				raise transitus.RpcError(-32010, "too many requests, slow down", "resource_limit")

	class Fake:
		def __init__(self, run: "ProgressReporterTests.Progress") -> None:
			self.run = run

	@staticmethod
	def reporter_class(script: str) -> Any:
		spec = importlib.util.spec_from_file_location(Path(script).stem, BUILTIN_INVENTORY_DIR / script)
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		return module.ProgressReporter

	def test_a_thousand_quick_steps_send_about_a_hundred_updates_and_always_the_last(self) -> None:
		for script in self.SCRIPTS:
			progress = self.Progress()
			report = self.reporter_class(script)(self.Fake(progress), lambda: 0.0)

			for position in range(1, 1001):
				report(position / 1000, f"device {position}")

			self.assertLessEqual(len(progress.sent), 101, script)
			self.assertEqual(progress.sent[0], (0.001, "device 1"), script)
			self.assertEqual(progress.sent[-1], (1.0, "device 1000"), script)

	def test_a_slow_step_is_sent_after_a_quarter_second_whatever_the_fraction(self) -> None:
		for script in self.SCRIPTS:
			progress = self.Progress()
			now = [0.0]
			report = self.reporter_class(script)(self.Fake(progress), lambda clock=now: clock[0])

			report(0.1, "a")
			report(0.1001, "b")
			now[0] = 0.3
			report(0.1002, "c")

			self.assertEqual([message for _, message in progress.sent], ["a", "c"], script)

	def test_a_refused_update_does_not_stop_the_run(self) -> None:
		for script in self.SCRIPTS:
			progress = self.Progress(refuse=True)
			report = self.reporter_class(script)(self.Fake(progress), lambda: 0.0)

			report(0.5, "a")
			report(1.0, "b")

			self.assertEqual(len(progress.sent), 2, script)


class ClientErrorTests(unittest.TestCase):
	"""What both scripts say when the server answers something that is not HTTP."""

	SCRIPTS = ("inventory_netbox.py", "inventory_nautobot.py")

	def test_a_broken_status_line_is_escaped_and_ends_the_run_as_an_inventory_error(self) -> None:
		for script in self.SCRIPTS:
			with socket.create_server(("127.0.0.1", 0)) as listener:
				listener.settimeout(10)

				def answer(listener: socket.socket = listener) -> None:
					connection, _ = listener.accept()
					with connection:
						connection.recv(65536)
						connection.sendall(b"nonsense\x1b[2J\rwould delete everything\r\n\r\n")

				thread = threading.Thread(target=answer, daemon=True)
				thread.start()
				module = ProtocolRulesTests.module(script)
				client = module.InventoryClient(f"http://127.0.0.1:{listener.getsockname()[1]}", "token")
				with self.assertRaises(module.InventoryError, msg=script) as failed:
					client.rows("/api/dcim/devices/")
				thread.join(timeout=10)
			self.assertIn("nonsense\\x1b[2J\\rwould delete everything", str(failed.exception), script)


class RefusedSessionTests(unittest.TestCase):
	"""Which refused changes both scripts repeat without the login, driven with a fake client."""

	SCRIPTS = ("inventory_netbox.py", "inventory_nautobot.py")

	class Sessions:
		"""Refuses every save that carries a credential, or every save when `always` is set."""

		def __init__(self, kind: str = "permission_denied", message: str = "refused", always: bool = False) -> None:
			self.refusal = (kind, message)
			self.always = always
			self.saved: list[dict[str, Any]] = []

		def create(self, **request: Any) -> None:
			self.save(request["protocol"])

		def update(self, session: dict[str, Any]) -> None:
			self.save(session["protocol"])

		def save(self, protocol: dict[str, Any]) -> None:
			self.saved.append(protocol)
			if self.always or "credential" in protocol:
				kind, message = self.refusal
				raise transitus.RpcError(-32000, message, kind)

	class Folders:
		def __init__(self) -> None:
			self.existing: list[str] = []

		def create(self, name: str, parent: str | None) -> dict[str, Any]:
			self.existing.append(name)
			return {"id": name, "name": name, "parent": parent}

		def delete(self, id: str) -> None:
			# Only the folder created last can be empty
			assert self.existing.pop() == id

	class Fake:
		def __init__(self, sessions: "RefusedSessionTests.Sessions") -> None:
			self.sessions = sessions
			self.folders = RefusedSessionTests.Folders()

	def attempt(self, script: str, fake: "RefusedSessionTests.Fake", action: str, changed: tuple[str, ...] = (), path: tuple[str, ...] = ()) -> tuple[Any, str | None]:
		"""Attempts `action` for a device whose login the server names; an update or move is of a stored session without one."""
		module = ProtocolRulesTests.module(script)
		device = module.Device(id="1", name="sw1", path=path, host="10.0.0.1", description=None, label="netops-ro", credential=NETOPS_RO)
		session = None if action == "create" else {"id": "s1", "name": "sw1", "tags": [], "protocol": {"protocol": "Ssh", "host": "192.0.2.9"}}
		applier = module.Applier(fake, module.Settings(url="https://inventory.example"), module.FolderIndex([]))
		return applier.attempt(module.Change(action, "sw1", ", ".join(changed), device, session, path=path, fields={name: name for name in changed}))

	def test_a_refused_login_is_left_off(self) -> None:
		for script in self.SCRIPTS:
			for action, changed, detail in (("create", (), ""), ("update", ("host", "credential"), "host, "), ("move", (), "")):
				for kind in ("permission_denied", "unavailable"):
					fake = self.Fake(self.Sessions(kind))

					change, reason = self.attempt(script, fake, action, changed)

					case = f"{script}: {action} {kind}"
					self.assertEqual((reason, change.without_login, change.detail), (None, True, f"{detail}without its login: refused"), case)
					self.assertEqual(["credential" in protocol for protocol in fake.sessions.saved], [True, False], case)

	def test_a_change_of_the_login_alone_is_not_repeated(self) -> None:
		for script in self.SCRIPTS:
			fake = self.Fake(self.Sessions())

			change, reason = self.attempt(script, fake, "update", ("credential",))

			self.assertEqual((reason, change.without_login, len(fake.sessions.saved)), ("refused", False, 1), script)

	def test_a_change_refused_without_the_login_too_is_skipped_and_leaves_no_new_folder(self) -> None:
		for script in self.SCRIPTS:
			for action in ("create", "move"):
				fake = self.Fake(self.Sessions(always=True))

				_, reason = self.attempt(script, fake, action, path=("Berlin", "Firewall"))

				self.assertEqual((reason, len(fake.sessions.saved), fake.folders.existing), ("refused", 2, []), f"{script}: {action}")

	def test_a_missing_scope_ends_the_run(self) -> None:
		for script in self.SCRIPTS:
			for action, changed in (("create", ()), ("update", ("host", "credential"))):
				fake = self.Fake(self.Sessions(message="It needs the scope `credentials:assign`"))

				# The class is that of the module attempt loads, so it is matched by name
				with self.assertRaisesRegex(Exception, "credentials:assign") as raised:
					self.attempt(script, fake, action, changed)

				self.assertEqual((type(raised.exception).__name__, len(fake.sessions.saved)), ("InventoryError", 1), f"{script}: {action}")


class ServerTagTests(unittest.TestCase):
	"""The ownership tag both scripts derive from the URL."""

	SCRIPTS = ("inventory_netbox.py", "inventory_nautobot.py")

	def test_the_tag_always_carries_the_port(self) -> None:
		cases = {
			"https://inventory.example": "inventory.example:443",
			"https://Inventory.example:443/": "inventory.example:443",
			"https://inventory.example:8443/netbox/": "inventory.example:8443/netbox",
			"http://127.0.0.1": "127.0.0.1:80",
			"https://inventory.example/a,b": "inventory.example:443/a%2Cb",
		}
		for script in self.SCRIPTS:
			module = ProtocolRulesTests.module(script)
			for url, tail in cases.items():
				settings = module.Settings.from_arguments([f"url={url}"])

				self.assertEqual(settings.server_tag, f"inventory:{module.SOURCE}:{tail}", f"{script}: {url}")

	def test_a_port_that_is_no_number_is_a_usage_error(self) -> None:
		for script in self.SCRIPTS:
			module = ProtocolRulesTests.module(script)

			with self.assertRaisesRegex(module.UsageError, "port", msg=script):
				module.Settings.from_arguments(["url=https://inventory.example:70000"])


class PlainHttpTests(unittest.TestCase):
	"""Which base URLs the scripts accept, since the API token is sent to them."""

	SCRIPTS = ("inventory_netbox.py", "inventory_nautobot.py")

	@staticmethod
	def settings_class(script: str) -> Any:
		spec = importlib.util.spec_from_file_location(Path(script).stem, BUILTIN_INVENTORY_DIR / script)
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		return module

	def parse(self, script: str, *arguments: str) -> tuple[Any, str]:
		"""The settings of the arguments and what the parsing wrote to stderr."""
		module = self.settings_class(script)
		with contextlib.redirect_stderr(io.StringIO()) as stderr:
			settings = module.Settings.from_arguments(list(arguments))
		return settings, stderr.getvalue()

	def test_plain_http_to_another_host_is_refused(self) -> None:
		for script in self.SCRIPTS:
			module = self.settings_class(script)

			with self.assertRaises(module.UsageError, msg=script) as refused:
				module.Settings.from_arguments(["url=http://inventory.example"])

			self.assertIn("insecure_http=true", str(refused.exception), script)

	def test_plain_http_to_this_machine_and_https_are_accepted_without_a_warning(self) -> None:
		for script in self.SCRIPTS:
			for url in ("http://127.0.0.1", "http://localhost:8000", "http://[::1]", "https://inventory.example"):
				settings, warning = self.parse(script, f"url={url}")

				self.assertEqual((settings.url, warning), (url, ""), script)

	def test_insecure_http_allows_plain_http_to_another_host_with_a_warning(self) -> None:
		for script in self.SCRIPTS:
			settings, warning = self.parse(script, "url=http://inventory.example", "insecure_http=true")

			self.assertEqual(settings.url, "http://inventory.example", script)
			self.assertIn("plain http", warning, script)


class ProtocolRulesTests(unittest.TestCase):
	"""Parsing and matching of the protocol rules both scripts carry."""

	SCRIPTS = ("inventory_netbox.py", "inventory_nautobot.py")
	ROW: ClassVar[dict[str, Any]] = {
		"name": "srv1",
		"role": {"name": "Windows Server", "slug": "windows_server"},
		"platform": {"name": "Windows 2022"},
		"status": {"value": "active"},
		"tags": [{"name": "Production", "slug": "production"}, {"name": "Edge", "slug": "edge"}],
		"custom_fields": {"os": "Windows", "managed": True, "rack_unit": 4, "owner": None},
		"comments": "windows",
		"config_context": {"os": "windows"},
	}

	@staticmethod
	def module(script: str) -> Any:
		spec = importlib.util.spec_from_file_location(Path(script).stem, BUILTIN_INVENTORY_DIR / script)
		assert spec is not None and spec.loader is not None
		module = importlib.util.module_from_spec(spec)
		spec.loader.exec_module(module)
		return module

	def choose(self, script: str, rules: str, row: Any = None) -> str | None:
		return self.module(script).ProtocolRules.parse(rules).choose(self.ROW if row is None else row)

	def test_comments_blank_lines_and_spaces_are_ignored_and_the_first_matching_rule_wins(self) -> None:
		text = "\n# a comment\n\n  Vnc :  role  =>  nothing \n\tRdp:role,tag=>windows_server\nTelnet: role => .*\n"
		for script in self.SCRIPTS:
			self.assertEqual(self.choose(script, text), "Rdp", script)
			self.assertEqual(self.choose(script, "Telnet: role => .*\nRdp: role => .*"), "Telnet", script)
			self.assertIsNone(self.choose(script, ""), script)
			self.assertIsNone(self.choose(script, "Rdp: role => linux"), script)

	def test_any_key_and_any_value_match_and_case_is_ignored(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.choose(script, "Rdp: nothing,PLATFORM => nope,WINDOWS 2022"), "Rdp", script)
			self.assertIsNone(self.choose(script, "Rdp: nothing => windows 2022"), script)
			self.assertIsNone(self.choose(script, "Rdp: platform => nope,none"), script)

	def test_a_pattern_must_match_the_whole_name_or_value(self) -> None:
		for script in self.SCRIPTS:
			self.assertIsNone(self.choose(script, "Rdp: role => windows"), script)
			self.assertIsNone(self.choose(script, "Rdp: role_group => windows_server"), script)
			self.assertIsNone(self.choose(script, "Rdp: rol => windows_server"), script)
			self.assertEqual(self.choose(script, "Rdp: role => .*server"), "Rdp", script)
			self.assertEqual(self.choose(script, "Rdp: role => linux|windows_server"), "Rdp", script)

	def test_list_items_nested_fields_and_the_tag_alias_are_matched(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.choose(script, "Vnc: tag => edge"), "Vnc", script)
			self.assertEqual(self.choose(script, "Vnc: tags => production"), "Vnc", script)
			self.assertEqual(self.choose(script, "Vnc: tags.slug => production"), "Vnc", script)
			self.assertEqual(self.choose(script, "Sftp: role.name => windows server"), "Sftp", script)
			self.assertEqual(self.choose(script, "Sftp: status => active"), "Sftp", script)
			self.assertEqual(self.choose(script, "Ftp: custom_fields.os => windows"), "Ftp", script)

	def test_booleans_and_numbers_are_text_and_nulls_comments_and_contexts_are_skipped(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.choose(script, "Scp: custom_fields.managed => true"), "Scp", script)
			self.assertEqual(self.choose(script, "Scp: custom_fields.rack_unit => 4"), "Scp", script)
			self.assertIsNone(self.choose(script, "Scp: custom_fields.owner => None|"), script)
			self.assertIsNone(self.choose(script, "Scp: comments => windows"), script)
			self.assertIsNone(self.choose(script, "Scp: config_context.os => windows"), script)
			self.assertIsNone(self.choose(script, "Scp: name => srv1", {"name": None}), script)

	def test_nesting_deeper_than_four_levels_is_not_read(self) -> None:
		row = {"a": {"b": {"c": {"d": "deep"}}}}
		for script in self.SCRIPTS:
			self.assertEqual(self.choose(script, "Ssh: a.b.c.d => deep", row), "Ssh", script)
			self.assertIsNone(self.choose(script, "Ssh: a.b.c.d.e => deep", {"a": {"b": {"c": {"d": {"e": "deep"}}}}}), script)

	def test_a_bad_line_names_its_number_and_the_problem(self) -> None:
		cases = {
			"Rdp role windows": "line 1: expected",
			"Rdp: role windows": "line 1: expected",
			"\n# note\nRdp role => windows": "line 3: expected",
			"Gopher: role => windows": "line 1: unknown protocol 'Gopher'",
			"Serial: role => windows": "line 1: Serial has no host",
			"LocalShell: role => windows": "line 1: LocalShell has no host",
			"Rdp:  => windows": "line 1: keys must be",
			"Rdp: role => ": "line 1: values must be",
			"Rdp: role,, => windows": "line 1: keys must be",
			"Rdp: role => windows\nRdp: role => (": "line 2: invalid pattern '('",
		}
		for script in self.SCRIPTS:
			module = self.module(script)
			for text, message in cases.items():
				with self.assertRaises(module.UsageError, msg=f"{script}: {text!r}") as refused:
					module.ProtocolRules.parse(text)
				self.assertIn(message, str(refused.exception), f"{script}: {text!r}")
				self.assertTrue(str(refused.exception).startswith("protocol_rules "), script)

	def test_both_scripts_carry_the_same_class(self) -> None:
		modules = [self.module(script) for script in self.SCRIPTS]

		# inspect finds a class source through sys.modules, where the loader does not register the scripts
		with mock.patch.dict(sys.modules, {module.__name__: module for module in modules}):
			netbox, nautobot = (inspect.getsource(module.ProtocolRules) for module in modules)

		self.assertEqual(netbox, nautobot)


class VaultFieldTests(unittest.TestCase):
	"""How both scripts read the vault credential label from a plain or dotted vault_field."""

	SCRIPTS = ("inventory_netbox.py", "inventory_nautobot.py")

	def label(self, script: str, vault_field: str, row: dict[str, Any]) -> str:
		module = ProtocolRulesTests.module(script)
		tree = module.DesiredTree(module.Settings(url="http://inventory.example", vault_field=vault_field))
		return tree._DesiredTree__label(row)

	def test_a_plain_name_reads_the_custom_field(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.label(script, "transitus_vault_entry", {"custom_fields": {"transitus_vault_entry": " netops "}}), "netops", script)

	def test_a_dotted_name_reads_a_nested_mapping_of_the_custom_fields(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.label(script, "vault.entry", {"custom_fields": {"vault": {"entry": "netops"}}}), "netops", script)

	def test_a_dotted_name_reads_the_top_level_of_the_row(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.label(script, "custom_fields.vault.entry", {"custom_fields": {"vault": {"entry": "netops"}}}), "netops", script)
			self.assertEqual(self.label(script, "local_context_data.vault", {"local_context_data": {"vault": "ctx"}}), "ctx", script)

	def test_a_literal_key_with_a_dot_wins_over_walking(self) -> None:
		row = {"custom_fields": {"vault.entry": "literal", "vault": {"entry": "nested"}}}
		for script in self.SCRIPTS:
			self.assertEqual(self.label(script, "vault.entry", row), "literal", script)

	def test_a_miss_gives_no_label(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.label(script, "vault.entry", {"custom_fields": {"vault": {"other": "x"}}}), "", script)
			self.assertEqual(self.label(script, "vault.entry", {"custom_fields": None}), "", script)
			self.assertEqual(self.label(script, "vault.entry", {"custom_fields": {"vault": "text"}}), "", script)

	def test_a_value_and_label_choice_uses_its_value(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.label(script, "vault", {"custom_fields": {"vault": {"value": "netops", "label": "NetOps"}}}), "netops", script)

	def test_only_the_star_of_an_allowed_label_is_a_wildcard(self) -> None:
		for script in self.SCRIPTS:
			settings = ProtocolRulesTests.module(script).Settings(url="https://inventory.example", vault_labels=("core[1]", "lab-*", "a?"))
			allowed = [label for label in ("core[1]", "core1", "lab-", "lab-x", "xlab-x", "ab") if settings.allows_label(label)]
			self.assertEqual(allowed, ["core[1]", "lab-", "lab-x"], script)

	def test_a_list_in_the_path_is_not_indexed(self) -> None:
		for script in self.SCRIPTS:
			self.assertEqual(self.label(script, "vault.0.entry", {"custom_fields": {"vault": [{"entry": "netops"}]}}), "", script)
			self.assertEqual(self.label(script, "vault.entry", {"custom_fields": {"vault": [{"entry": "netops"}]}}), "", script)


class ManifestTests(unittest.TestCase):
	"""What the scripts declare in their comment block, which the host turns into the scopes and secret names of the run token."""

	@staticmethod
	def block(script: str, marker: str) -> dict[str, Any]:
		"""The TOML of the comment block that starts at the `marker` line and ends at the next marker or the first line that is not a comment."""
		lines = (BUILTIN_INVENTORY_DIR / script).read_text(encoding="utf-8").splitlines()
		body: list[str] = []
		for line in lines[lines.index(f"# {marker}") + 1 :]:
			if not line.startswith("#") or line.startswith("# transitus:"):
				break
			body.append(line.removeprefix("# ").removeprefix("#"))
		return tomllib.loads(os.linesep.join(body))

	def test_each_script_asks_for_its_scopes_and_lists_only_its_own_secret(self) -> None:
		for script, secret in (("inventory_netbox.py", "netbox"), ("inventory_nautobot.py", "nautobot")):
			manifest = self.block(script, "transitus:capabilities")
			parameters = self.block(script, "transitus:parameters")["parameter"]
			by_name = {parameter["name"]: parameter for parameter in parameters}

			self.assertEqual(manifest, {"api": ["sessions:read", "sessions:write", "vault:list", "credentials:assign", "secrets:read"], "secrets": [secret]}, script)
			self.assertEqual(by_name["auth_name"]["default"], secret, script)
			self.assertEqual(by_name["url"]["required"], True, script)
			self.assertEqual(by_name["apply"]["default"], False, script)
			self.assertEqual(by_name["copy_tags"]["default"], True, script)
			self.assertEqual((by_name["sync_devices"]["default"], by_name["sync_vms"]["default"]), (True, True), script)
			self.assertEqual(by_name["unknown_location_folder"]["default"], "Unknown", script)
			self.assertNotIn("default", by_name["device_folder"], script)
			self.assertNotIn("default", by_name["vm_folder"], script)
			self.assertEqual((by_name["protocol_rules"]["type"], by_name["protocol_rules"]["multiline"]), ("string", True), script)
			self.assertNotIn("default", by_name["protocol_rules"], script)
			self.assertEqual((by_name["keep_existing_logins"]["default"], by_name["vault_labels"]["type"]), (False, "string"), script)
			self.assertNotIn("default", by_name["vault_labels"], script)

	def test_no_script_reads_the_environment_or_names_a_credential_word_as_a_parameter(self) -> None:
		for script in ("inventory_netbox.py", "inventory_nautobot.py"):
			source = (BUILTIN_INVENTORY_DIR / script).read_text(encoding="utf-8")
			names = [parameter["name"] for parameter in self.block(script, "transitus:parameters")["parameter"]]

			self.assertNotIn("environ", source, script)
			self.assertNotIn("getenv", source, script)
			self.assertFalse([name for name in names if any(word in name for word in ("token", "secret", "credential", "api_key", "password"))], script)


class ScriptTwinTests(unittest.TestCase):
	"""The two scripts are self-contained copies, so the code they share has to stay the same in both."""

	SCRIPTS = ("inventory_netbox.py", "inventory_nautobot.py")
	# The members that differ because the products do
	PRODUCT_MEMBERS = frozenset({"InventoryClient.__init__", "InventoryClient.rows", "DesiredTree.__init__", "DesiredTree.read", "DesiredTree.__add", "DesiredTree.__location"})

	@classmethod
	def members(cls, script: str) -> dict[str, str]:
		"""Every top-level constant, class and function of `script`, classes member by member, without docstrings and with the product names replaced."""
		tree = ast.parse((BUILTIN_INVENTORY_DIR / script).read_text(encoding="utf-8"))
		for node in ast.walk(tree):
			if isinstance(node, ast.Constant) and isinstance(node.value, str):
				node.value = node.value.replace("NetBox", "Product").replace("Nautobot", "Product").replace("netbox", "product").replace("nautobot", "product")
			if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef)) and ast.get_docstring(node, clean=False) is not None:
				del node.body[0]
		found: dict[str, str] = {}

		def name_of(node: ast.stmt) -> str | None:
			if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
				return node.name
			if isinstance(node, ast.Assign):
				return ", ".join(ast.unparse(target) for target in node.targets)
			return ast.unparse(node.target) if isinstance(node, ast.AnnAssign) else None

		for node in tree.body:
			name = name_of(node)
			if name is None:
				continue
			if not isinstance(node, ast.ClassDef):
				found[name] = ast.dump(node)
				continue
			found[name] = ast.dump(ast.ClassDef(name=name, bases=node.bases, keywords=node.keywords, body=[], decorator_list=node.decorator_list))
			for member in node.body:
				key = f"{name}.{name_of(member) or ast.unparse(member)}"
				found[key] = found.get(key, "") + ast.dump(member)
		return found

	def differences(self) -> set[str]:
		netbox, nautobot = (self.members(script) for script in self.SCRIPTS)
		return {name for name in netbox.keys() | nautobot.keys() if netbox.get(name) != nautobot.get(name)}

	def test_the_two_scripts_share_every_member_outside_the_product_list(self) -> None:
		drifted = sorted(self.differences() - self.PRODUCT_MEMBERS)

		self.assertEqual(drifted, [], f"{' and '.join(self.SCRIPTS)} differ in these members; make the same change in both files")

	def test_every_listed_difference_is_still_a_difference(self) -> None:
		stale = sorted(self.PRODUCT_MEMBERS - self.differences())

		self.assertEqual(stale, [], "these members are the same in both scripts now; remove them from PRODUCT_MEMBERS")


class NetboxSyncTests(SyncCases):
	script = "inventory_netbox.py"
	product = NETBOX
	token_key = "netbox_sync_token"
	secret_name = "netbox"

	def test_a_role_matches_by_slug(self) -> None:
		self.assertEqual(self.matched("Rdp: role => core-switch"), sorted(self.CORE))


class NautobotSyncTests(SyncCases):
	script = "inventory_nautobot.py"
	product = NAUTOBOT
	token_key = "nautobot_sync_token"
	secret_name = "nautobot"
	core_description = "Rack R03 (Cage B) U3 front"
	vm_place = "Berlin/Floor 1/Room 101"

	def device_id(self, number: int) -> str:
		return f"d0000000-0000-4000-8000-{number:012d}"

	def vm_id(self, number: int) -> str:
		return self.device_id(1) if number == 1 else f"d0000000-0000-4000-8000-000000000f{number:02d}"

	def tag_name(self, name: str) -> str:
		return name

	def test_a_rack_face_may_be_a_plain_string_or_a_value_and_label_pair(self) -> None:
		server = self.serve()

		self.sync(server)

		self.assertTrue(self.view()["Berlin/Floor 1/Room 101/Core Switch/core-sw2"][1].endswith("U14 front"))
		self.assertTrue(self.view()["Berlin/Floor 1/Room 101/Core Switch/core-sw1"][1].endswith("U12 front"))
		self.assertEqual({request.query["depth"][0] for request in server.requests}, {"1"})


# endregion

if __name__ == "__main__":
	unittest.main()
