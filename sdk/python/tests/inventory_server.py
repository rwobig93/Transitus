"""A loopback stand-in for the NetBox and Nautobot REST APIs the built-in inventory sync scripts read.

It serves the canned JSON of crates/transitus-script/tests/fixtures/inventory/<product>/ at /api/dcim/<name>/ (devices, locations, racks and, for NetBox, sites)
and at /api/virtualization/<name>/ (virtual-machines and, for Nautobot, clusters)
with `limit` and `offset` paging, refuses a request whose Authorization header is not the one the product expects, and records every request.

Like the real servers it answers a wrong or missing token with 403, caps `limit` at the page size the server allows, and puts a `next` link in a page that
names another host, so a client that follows `next` instead of computing `offset` fails.
"""

# region Imports

# Python native packages
import copy
import json
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import TracebackType
from typing import Any, Self
from urllib.parse import parse_qs, urlsplit

# endregion

# region Globals

FIXTURES = Path(__file__).resolve().parents[3] / "crates" / "transitus-script" / "tests" / "fixtures" / "inventory"

# The values crates/transitus-script/examples/rpc_fixture.rs serves as the `netbox` and `nautobot` script secrets
NETBOX_TOKEN = "nbt_fixturekey01.0123456789abcdef0123456789abcdef01234567"
NAUTOBOT_TOKEN = "0123456789abcdef0123456789abcdef01234567"

# The host of every `next` link: it never resolves, as behind a proxy that rewrites the scheme and host
WRONG_NEXT_HOST = "https://inventory.invalid"
DEFAULT_LIMIT = 50
# The API app of each table; every table that is not listed is a dcim table
APPS = {"virtual-machines": "virtualization", "clusters": "virtualization"}

# endregion

# region Classes


@dataclass(frozen=True)
class Product:
	"""What differs between the two products: the fixture folder, the token it accepts and the Authorization scheme it needs for that token."""

	name: str
	token: str
	scheme: str

	@property
	def authorization(self) -> str:
		return f"{self.scheme} {self.token}"


NETBOX = Product("netbox", NETBOX_TOKEN, "Bearer")
NAUTOBOT = Product("nautobot", NAUTOBOT_TOKEN, "Token")


@dataclass(frozen=True)
class RecordedRequest:
	path: str
	query: dict[str, list[str]]
	authorization: str | None
	status: int


class InventoryServer:
	"""Serves one product's fixtures on 127.0.0.1 until stopped; usable as a context manager."""

	def __init__(self, product: Product, max_limit: int = 1000) -> None:
		self.product = product
		self.max_limit = max_limit
		self.requests: list[RecordedRequest] = []
		self.__tables = {path.stem: json.loads(path.read_text(encoding="utf-8"))["results"] for path in sorted((FIXTURES / product.name).glob("*.json"))}
		self.__server = ThreadingHTTPServer(("127.0.0.1", 0), self.__handler())
		self.__thread = threading.Thread(target=self.__server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)

	@property
	def url(self) -> str:
		return f"http://127.0.0.1:{self.__server.server_address[1]}"

	def start(self) -> Self:
		self.__thread.start()
		return self

	def stop(self) -> None:
		self.__server.shutdown()
		self.__server.server_close()
		self.__thread.join(timeout=10)

	def __enter__(self) -> Self:
		return self.start()

	def __exit__(self, kind: type[BaseException] | None, error: BaseException | None, trace: TracebackType | None) -> None:
		self.stop()

	def add_devices(self, count: int) -> Self:
		"""Appends `count` devices cloned from the first one, each with its own id, name and primary IP, to the devices table."""
		devices = self.__tables["devices"]
		template = devices[0]
		for number in range(1, count + 1):
			clone = copy.deepcopy(template)
			identity: Any = number + 1000 if isinstance(template["id"], int) else f"d0000000-0000-4000-8000-{number + 1000:012d}"
			address = f"10.{100 + number // 65536}.{number // 256 % 256}.{number % 256}"
			clone.update(id=identity, name=f"bulk-{number:04d}", display=f"bulk-{number:04d}")
			for key in ("primary_ip", "primary_ip4"):
				if isinstance(clone.get(key), dict):
					clone[key].update(address=f"{address}/24", display=f"{address}/24")
					for field in ("name", "host"):
						if field in clone[key]:
							clone[key][field] = address if field == "host" else f"{address}/24"
			devices.append(clone)
		return self

	def tag_device(self, name: str, *tags: str) -> Self:
		"""Replaces the tags of the device called `name` with tags of these names, shaped like the first tag of the first device."""
		devices = self.__tables["devices"]
		template = devices[0]["tags"][0]
		device = next(row for row in devices if row["name"] == name)
		device["tags"] = [{**template, "name": tag, **({"slug": tag.lower()} if "slug" in template else {}), "display": tag} for tag in tags]
		return self

	def without_location(self, name: str) -> Self:
		"""Clears the site and the location of the device called `name`."""
		device = next(row for row in self.__tables["devices"] if row["name"] == name)
		for key in ("site", "location"):
			if key in device:
				device[key] = None
		return self

	def without_primary_ip(self, name: str) -> Self:
		"""Clears the primary IP of the device called `name`."""
		device = next(row for row in self.__tables["devices"] if row["name"] == name)
		for key in ("primary_ip", "primary_ip4", "primary_ip6"):
			if key in device:
				device[key] = None
		return self

	def without_name(self, name: str) -> Self:
		"""Clears the name of the device called `name`."""
		next(row for row in self.__tables["devices"] if row["name"] == name)["name"] = None
		return self

	def renumber(self, name: str, identity: str) -> Self:
		"""Gives the device called `name` this id."""
		next(row for row in self.__tables["devices"] if row["name"] == name)["id"] = identity
		return self

	def rename(self, name: str, new: str) -> Self:
		"""Renames the device called `name`."""
		next(row for row in self.__tables["devices"] if row["name"] == name)["name"] = new
		return self

	def without_objects(self) -> Self:
		"""Answers the device and virtual machine lists with no rows."""
		for table in ("devices", "virtual-machines"):
			self.__tables[table].clear()
		return self

	def page(self, table: str, query: dict[str, list[str]]) -> dict[str, Any] | None:
		"""The response body for a table and query, or None when the table is unknown. Raises ValueError for a bad limit or offset."""
		rows = self.__tables.get(table)
		if rows is None:
			return None
		if query.get("has_primary_ip") == ["true"]:
			rows = [row for row in rows if row.get("primary_ip4") or row.get("primary_ip6") or row.get("primary_ip")]
		limit = int(query.get("limit", [str(DEFAULT_LIMIT)])[0])
		offset = int(query.get("offset", ["0"])[0])
		if limit < 0 or offset < 0:
			raise ValueError("negative paging")
		limit = min(limit, self.max_limit) if limit else self.max_limit
		link = f"{WRONG_NEXT_HOST}/api/{APPS.get(table, 'dcim')}/{table}/?limit={limit}&offset="
		return {
			"count": len(rows),
			"next": f"{link}{offset + limit}" if offset + limit < len(rows) else None,
			"previous": f"{link}{max(offset - limit, 0)}" if offset else None,
			"results": rows[offset : offset + limit],
		}

	def __handler(self) -> type[BaseHTTPRequestHandler]:
		server = self

		class Handler(BaseHTTPRequestHandler):
			def do_GET(self) -> None:
				target = urlsplit(self.path)
				query = parse_qs(target.query)
				authorization = self.headers.get("Authorization")
				status, body = self.__answer(target.path, query, authorization)
				server.requests.append(RecordedRequest(target.path, query, authorization, status))
				payload = json.dumps(body).encode("utf-8")
				self.send_response(status)
				self.send_header("Content-Type", "application/json")
				self.send_header("Content-Length", str(len(payload)))
				self.end_headers()
				self.wfile.write(payload)

			def __answer(self, path: str, query: dict[str, list[str]], authorization: str | None) -> tuple[int, dict[str, Any]]:
				if authorization != server.product.authorization:
					return 403, {"detail": "Invalid token" if authorization else "Authentication credentials were not provided."}
				prefix, _, table = path.removesuffix("/").rpartition("/")
				if prefix != f"/api/{APPS.get(table, 'dcim')}":
					return 404, {"detail": "Not found."}
				try:
					body = server.page(table, query)
				except ValueError:
					return 400, {"detail": "Invalid paging."}
				return (404, {"detail": "Not found."}) if body is None else (200, body)

			def log_message(self, format: str, *args: Any) -> None:
				pass

		return Handler


# endregion
