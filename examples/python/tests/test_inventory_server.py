"""Tests of the inventory stub server and of the fixtures it serves (crates/transitus-script/tests/fixtures/inventory).

Run from the examples/python directory with the other client tests.
"""

# region Imports

# Python native packages
import json
import unittest
import urllib.error
import urllib.request
from typing import Any

# Local packages
import test_client
from inventory_server import FIXTURES, NAUTOBOT, NAUTOBOT_TOKEN, NETBOX, NETBOX_TOKEN, WRONG_NEXT_HOST, InventoryServer, Product

# endregion

# region Classes


def fetch(server: InventoryServer, path: str, authorization: str | None = None) -> tuple[int, Any]:
	"""One GET against the stub with an optional Authorization header; returns the status and the decoded body."""
	request = urllib.request.Request(server.url + path)
	if authorization is not None:
		request.add_header("Authorization", authorization)
	try:
		with urllib.request.urlopen(request, timeout=10) as response:
			return response.status, json.load(response)
	except urllib.error.HTTPError as error:
		with error:
			return error.code, json.load(error)


def devices_of(product: Product) -> list[dict[str, Any]]:
	result: list[dict[str, Any]] = json.loads((FIXTURES / product.name / "devices.json").read_text(encoding="utf-8"))["results"]
	return result


class StubServerTests(unittest.TestCase):
	def serve(self, product: Product, max_limit: int = 1000) -> InventoryServer:
		server = InventoryServer(product, max_limit).start()
		self.addCleanup(server.stop)
		return server

	def test_devices_come_in_pages_that_add_up_to_the_fixture_and_next_never_points_at_the_server(self) -> None:
		for product in (NETBOX, NAUTOBOT):
			server = self.serve(product, max_limit=5)
			names: list[str | None] = []
			offset = 0
			pages = 0
			while True:
				status, body = fetch(server, f"/api/dcim/devices/?limit=200&offset={offset}", product.authorization)
				self.assertEqual(status, 200)
				pages += 1
				self.assertLessEqual(len(body["results"]), 5, "limit is capped at what the server allows")
				names += [device["name"] for device in body["results"]]
				if body["next"] is None:
					break
				self.assertTrue(body["next"].startswith(WRONG_NEXT_HOST), body["next"])
				offset += len(body["results"])

			self.assertEqual(names, [device["name"] for device in devices_of(product)], product.name)
			self.assertEqual(body["count"], len(names))
			self.assertEqual(pages, 2, f"{product.name}: the fixture spans two pages of five")

	def test_a_missing_wrong_or_misspelled_token_is_refused_with_403(self) -> None:
		cases = [
			(NETBOX, None),
			(NETBOX, f"Bearer {NAUTOBOT_TOKEN}"),
			(NETBOX, f"Token {NETBOX_TOKEN}"),
			(NAUTOBOT, None),
			(NAUTOBOT, f"Token {NETBOX_TOKEN}"),
			(NAUTOBOT, f"Bearer {NAUTOBOT_TOKEN}"),
		]
		for product, authorization in cases:
			server = self.serve(product)

			status, _ = fetch(server, "/api/dcim/devices/", authorization)

			self.assertEqual(status, 403, f"{product.name} {authorization}")
			self.assertEqual(server.requests[-1].status, 403)

	def test_the_accepted_tokens_are_a_bearer_v2_token_for_netbox_and_a_token_for_nautobot(self) -> None:
		self.assertTrue(NETBOX_TOKEN.startswith("nbt_"))
		self.assertEqual(NETBOX.authorization, f"Bearer {NETBOX_TOKEN}")
		self.assertEqual(NAUTOBOT.authorization, f"Token {NAUTOBOT_TOKEN}")
		for product in (NETBOX, NAUTOBOT):
			server = self.serve(product)

			status, _ = fetch(server, "/api/dcim/devices/", product.authorization)

			self.assertEqual(status, 200, product.name)

	def test_has_primary_ip_leaves_out_the_device_without_one(self) -> None:
		for product in (NETBOX, NAUTOBOT):
			server = self.serve(product)

			_, everything = fetch(server, "/api/dcim/devices/", product.authorization)
			_, with_ip = fetch(server, "/api/dcim/devices/?has_primary_ip=true", product.authorization)

			self.assertEqual(with_ip["count"], everything["count"] - 1, product.name)
			self.assertNotIn("no-ip-sw1", [device["name"] for device in with_ip["results"]])

	def test_requests_are_recorded_with_their_query_and_header(self) -> None:
		server = self.serve(NAUTOBOT)

		fetch(server, "/api/dcim/locations/?depth=1&limit=2&offset=2", NAUTOBOT.authorization)

		recorded = server.requests[-1]
		self.assertEqual((recorded.path, recorded.status, recorded.authorization), ("/api/dcim/locations/", 200, NAUTOBOT.authorization))
		self.assertEqual(recorded.query, {"depth": ["1"], "limit": ["2"], "offset": ["2"]})

	def test_unknown_tables_and_bad_paging_are_errors(self) -> None:
		server = self.serve(NETBOX)

		self.assertEqual(fetch(server, "/api/dcim/interfaces/", NETBOX.authorization)[0], 404)
		self.assertEqual(fetch(server, "/api/other/devices/", NETBOX.authorization)[0], 404)
		self.assertEqual(fetch(server, "/api/dcim/devices/?limit=x", NETBOX.authorization)[0], 400)
		self.assertEqual(fetch(server, "/api/dcim/devices/?offset=-1", NETBOX.authorization)[0], 400)

	def test_nautobot_serves_no_sites(self) -> None:
		server = self.serve(NAUTOBOT)

		self.assertEqual(fetch(server, "/api/dcim/sites/", NAUTOBOT.authorization)[0], 404)

	def test_virtual_machines_and_clusters_are_served_under_virtualization_only(self) -> None:
		for product, tables in ((NETBOX, ["virtual-machines"]), (NAUTOBOT, ["virtual-machines", "clusters"])):
			server = self.serve(product, max_limit=2)
			for table in tables:
				status, body = fetch(server, f"/api/virtualization/{table}/?limit=200", product.authorization)

				self.assertEqual((status, len(body["results"]), body["count"]), (200, 2, 3), f"{product.name} {table}")
				self.assertTrue(body["next"].startswith(f"{WRONG_NEXT_HOST}/api/virtualization/{table}/"), body["next"])
				self.assertEqual(fetch(server, f"/api/dcim/{table}/", product.authorization)[0], 404)
			self.assertEqual(fetch(server, "/api/virtualization/devices/", product.authorization)[0], 404)

	def test_has_primary_ip_leaves_out_the_virtual_machine_without_one(self) -> None:
		for product in (NETBOX, NAUTOBOT):
			server = self.serve(product)

			_, with_ip = fetch(server, "/api/virtualization/virtual-machines/?has_primary_ip=true", product.authorization)

			self.assertEqual([vm["name"] for vm in with_ip["results"]], ["web-vm1", "orphan-vm1"], product.name)


class FixtureShapeTests(unittest.TestCase):
	"""The cases the inventory sync tests rely on, so editing a fixture cannot silently drop one."""

	def test_each_product_has_nested_locations_two_roles_and_more_than_five_devices(self) -> None:
		for product in (NETBOX, NAUTOBOT):
			locations = json.loads((FIXTURES / product.name / "locations.json").read_text(encoding="utf-8"))["results"]
			devices = devices_of(product)

			self.assertTrue(any(location["parent"] is not None for location in locations), product.name)
			self.assertGreaterEqual(len({device["role"]["name"] for device in devices}), 2, product.name)
			self.assertGreater(len(devices), 5, product.name)

	def test_each_product_has_the_device_shapes_the_conventions_name(self) -> None:
		for product in (NETBOX, NAUTOBOT):
			devices = devices_of(product)
			tags = {tag["name"].lower() for device in devices for tag in device["tags"]}
			labels = [device["custom_fields"]["transitus_vault_entry"] for device in devices]

			self.assertTrue(any(device["name"] is None for device in devices), f"{product.name}: a device without a name")
			self.assertTrue(any(not (device["primary_ip4"] or device["primary_ip6"]) for device in devices), f"{product.name}: a device without an IP")
			self.assertTrue(any(device["rack"] is None for device in devices), f"{product.name}: a device without a rack")
			self.assertTrue(any(device["primary_ip4"] is None and device["primary_ip6"] for device in devices), f"{product.name}: an IPv6 only device")
			self.assertTrue({"production", "lab", "decommissioning"} <= tags, product.name)
			self.assertIn("netops-ro", labels, f"{product.name}: a label that finds one entry")
			self.assertIn("shared", labels, f"{product.name}: a label that finds two entries")
			self.assertIn("no-such-entry", labels, f"{product.name}: a label that finds none")
			self.assertIn("", labels, f"{product.name}: an empty field")

	def test_each_product_serves_the_tables_the_scripts_read(self) -> None:
		for product, tables in (
			(NETBOX, {"devices", "locations", "racks", "sites", "virtual-machines"}),
			(NAUTOBOT, {"devices", "locations", "racks", "virtual-machines", "clusters"}),
		):
			self.assertEqual({path.stem for path in (FIXTURES / product.name).glob("*.json")}, tables, product.name)


class FixtureTokenTests(test_client.ServerTestCase):
	def test_the_stub_tokens_are_the_script_secrets_of_the_fixture_vault(self) -> None:
		self.assertEqual(self.server.info["script_secrets"], {"netbox": NETBOX_TOKEN, "nautobot": NAUTOBOT_TOKEN})


# endregion

if __name__ == "__main__":
	unittest.main()
