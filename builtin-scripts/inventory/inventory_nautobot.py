# transitus:capabilities
# api = ["sessions:read", "sessions:write", "vault:list", "credentials:assign", "secrets:read"]
# secrets = ["nautobot"]
# transitus:parameters
# description = "Sync the sessions and folders of this profile with the Nautobot inventory (preview first, then apply)"
# ask = "missing"
# result_window = "auto"
#
# [[parameter]]
# name = "url"
# type = "string"
# label = "Nautobot URL"
# description = "Base URL of the server, for example https://nautobot.example.net"
# required = true
# [[parameter]]
# name = "auth_file"
# type = "string"
# label = "Token file"
# description = "Path of a file that holds the API token; wins over the vault script secret"
# [[parameter]]
# name = "auth_name"
# type = "string"
# label = "Token secret"
# description = "Name of the vault script secret that holds the API token; the manifest secrets line must list it"
# default = "nautobot"
# [[parameter]]
# name = "root"
# type = "string"
# label = "Root folder"
# description = "Name of a folder to put the tree under; empty puts the tree at the top level"
# [[parameter]]
# name = "sync_devices"
# type = "boolean"
# label = "Sync devices"
# description = "Keep a session for each device; off deletes the sessions this script made for devices on the next run"
# default = true
# [[parameter]]
# name = "sync_vms"
# type = "boolean"
# label = "Sync virtual machines"
# description = "Keep a session for each virtual machine; off deletes the sessions this script made for virtual machines on the next run"
# default = true
# [[parameter]]
# name = "device_folder"
# type = "string"
# label = "Device folder"
# description = "Name of a folder to create below the role folder of each device; empty puts devices directly in the role folder"
# [[parameter]]
# name = "vm_folder"
# type = "string"
# label = "Virtual machine folder"
# description = "Name of a folder to create below the role folder of each virtual machine; empty puts them directly in the role folder"
# [[parameter]]
# name = "unknown_location_folder"
# type = "string"
# label = "Unknown location folder"
# description = "Name of the folder for a device or virtual machine with no site or location; empty puts it at the top of the tree"
# default = "Unknown"
# [[parameter]]
# name = "include_tags"
# type = "string"
# label = "Include tags"
# description = "Comma-separated tags; a device or virtual machine needs at least one. Empty takes everything."
# [[parameter]]
# name = "exclude_tags"
# type = "string"
# label = "Exclude tags"
# description = "Comma-separated tags; a device or virtual machine with any of them is left out"
# [[parameter]]
# name = "require_ip"
# type = "boolean"
# label = "Require a primary IP"
# description = "Leave out devices and virtual machines without a primary IP"
# default = true
# [[parameter]]
# name = "rack_info"
# type = "boolean"
# label = "Rack in the description"
# description = "Keep the session description in step with the rack of the device"
# default = true
# [[parameter]]
# name = "copy_tags"
# type = "boolean"
# label = "Copy tags"
# description = "Put the tags of the device or virtual machine on the session as nautobot:<tag name>, and keep them in step on later runs"
# default = true
# [[parameter]]
# name = "use_vault_field"
# type = "boolean"
# label = "Assign vault credentials"
# description = "Assign the vault credential named by a custom field of the device or virtual machine"
# default = true
# [[parameter]]
# name = "vault_field"
# type = "string"
# label = "Vault custom field"
# description = "Key of the custom field that holds the vault credential label, as defined on the server (without the custom_fields prefix); a dotted path such as vault.entry reads a nested value"
# default = "transitus_vault_entry"
# [[parameter]]
# name = "vault_labels"
# type = "string"
# label = "Allowed credential labels"
# description = "Comma-separated labels of the vault entries the server may name, * stands for any text; empty allows every label"
# [[parameter]]
# name = "keep_existing_logins"
# type = "boolean"
# label = "Keep existing logins"
# description = "Never replace the credential a session already has"
# default = false
# [[parameter]]
# name = "insecure_http"
# type = "boolean"
# label = "Allow plain http"
# description = "Send the API token over an http:// URL that is not on this machine; the token then travels in clear text"
# default = false
# [[parameter]]
# name = "protocol_rules"
# type = "string"
# label = "Protocol rules"
# multiline = true
# description = "One rule per line: PROTOCOL: keys => values, for example Rdp: role,tag => windows. Regexes match a whole value in any case; the first match wins, no match gives SSH. Empty keeps every protocol."
# [[parameter]]
# name = "max_delete_percent"
# type = "integer"
# label = "Deletion limit (percent)"
# description = "Refuse an apply run that would delete more than this share of the managed sessions, or any when the server returns nothing; 100 means no limit, 25 suits scheduled runs"
# min = 0
# max = 100
# default = 100
# [[parameter]]
# name = "apply"
# type = "boolean"
# label = "Save the changes"
# description = "Without it the script only reports what it would change"
# default = false

"""Keeps a folder tree of saved sessions in step with the devices of a Nautobot server.

The rules (parameters, folder tree, ownership, output) are in docs/user/inventory-sync-reference.md. A run without `apply=true` only reports.

The API token comes from the file `auth_file` names, or else from the vault script secret `auth_name`. Store the token in the Credentials window
and add this script to the secret's allowed scripts there; a renamed or moved script must be allowed again. The token is never printed, logged
or put in the result. Copy this file, edit the manifest, the defaults below and the tree to your needs, and run it from the scripts folder.
"""

# region Imports

# Python native packages
import http.client
import ipaddress
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Self, cast
from urllib.parse import urlencode, urlsplit

# Local packages
from transitus import ErrorKind, RpcError, TransitusClient

if TYPE_CHECKING:
	from transitus.api import ResultRow, ResultStatus, Session

# endregion

# region Globals

Row = dict[str, Any]

SOURCE = "nautobot"
PAGE_SIZE = 200
REQUEST_TIMEOUT = 30
LABELS_PER_LOOKUP = 256
LABEL_CHARS = 128
TAG_CHARS = 256
MAX_TAGS = 32
# The longest object id a server gives (a UUID), for the room an ownership tag needs
ID_CHARS = 36
# A run with a deletion limit still deletes this many sessions, whatever share they are
DELETE_FLOOR = 5
# The scope that lets the run use the credentials it finds
ASSIGN_SCOPE = "credentials:assign"
# The folder id of the top level, which the API spells as no folder
TOP = ""

# endregion


# region Classes


class UsageError(Exception):
	"""A parameter or the token is wrong; the run ends with exit code 2."""


class InventoryError(Exception):
	"""The server could not be read; the run ends with exit code 1."""


class RefusedError(Exception):
	"""The run would delete more than the deletion limit allows; nothing is changed and it ends with exit code 3."""


@dataclass(frozen=True)
class ProtocolRules:
	"""Rules that pick the protocol of a device or virtual machine from its fields.

	One rule per line, `PROTOCOL: keys => values`; blank lines and lines that start with `#` are ignored. Keys and values are comma-separated regular
	expressions (use `|` inside one, a comma always separates). A rule matches when any key matches a field path of the row and any value matches the
	text found there, both as a whole and in any case. The first matching rule wins.
	"""

	PROTOCOLS = ("Ssh", "Telnet", "Rdp", "Vnc", "Sftp", "Scp", "Ftp")
	HOSTLESS = ("Serial", "LocalShell")
	SKIPPED_FIELDS = frozenset({"config_context", "local_context_data", "comments"})
	LABEL_SUFFIXES = (".name", ".slug", ".value", ".label", ".display")
	MAX_DEPTH = 4

	rules: tuple[tuple[str, tuple["re.Pattern[str]", ...], tuple["re.Pattern[str]", ...]], ...] = ()

	@classmethod
	def parse(cls, text: str) -> Self:
		rules = []
		for number, line in enumerate(text.splitlines(), start=1):
			line = line.strip()
			if not line or line.startswith("#"):
				continue
			protocol, colon, rest = line.partition(":")
			keys, arrow, values = rest.partition("=>")
			if not colon or not arrow:
				raise UsageError(f"protocol_rules line {number}: expected PROTOCOL: keys => values")
			protocol = protocol.strip()
			if protocol in cls.HOSTLESS:
				raise UsageError(f"protocol_rules line {number}: {protocol} has no host, so a device cannot get it")
			if protocol not in cls.PROTOCOLS:
				raise UsageError(f"protocol_rules line {number}: unknown protocol {protocol!r}, use one of {', '.join(cls.PROTOCOLS)}")
			rules.append((protocol, cls.__patterns(number, "keys", keys), cls.__patterns(number, "values", values)))
		return cls(tuple(rules))

	@staticmethod
	def __patterns(number: int, what: str, text: str) -> tuple["re.Pattern[str]", ...]:
		patterns = []
		for part in text.split(","):
			part = part.strip()
			if not part:
				raise UsageError(f"protocol_rules line {number}: {what} must be a comma-separated list without empty entries")
			try:
				patterns.append(re.compile(part, re.IGNORECASE))
			except re.error as error:
				raise UsageError(f"protocol_rules line {number}: invalid pattern {part!r}: {error}") from None
		return tuple(patterns)

	def choose(self, row: Mapping[str, Any]) -> str | None:
		"""The protocol of the first rule that matches `row`, or None."""
		if not self.rules:
			return None
		fields = list(self.__fields(row, "", 1))
		for protocol, keys, values in self.rules:
			for names, value in fields:
				if any(key.fullmatch(name) for key in keys for name in names) and any(pattern.fullmatch(value) for pattern in values):
					return protocol
		return None

	@classmethod
	def __fields(cls, node: Any, path: str, depth: int) -> Iterable[tuple[tuple[str, ...], str]]:
		"""The scalars of `node` with the names each answers to; a list shares the path of its items."""
		if isinstance(node, Mapping):
			if depth > cls.MAX_DEPTH:
				return
			for name, child in node.items():
				if name not in cls.SKIPPED_FIELDS:
					yield from cls.__fields(child, f"{path}.{name}" if path else str(name), depth + 1)
		elif isinstance(node, list):
			for child in node:
				yield from cls.__fields(child, path, depth)
		elif node is not None and path:
			yield cls.__names(path), str(node).lower() if isinstance(node, bool) else str(node)

	@classmethod
	def __names(cls, path: str) -> tuple[str, ...]:
		names = [path]
		for suffix in cls.LABEL_SUFFIXES:
			if path.endswith(suffix):
				names.append(path.removesuffix(suffix))
				break
		return tuple((*names, "tag") if "tags" in names else names)


@dataclass(frozen=True)
class Settings:
	"""The parameters of the run, with the defaults the manifest above declares."""

	url: str
	auth_file: str = ""
	auth_name: str = "nautobot"
	root: str = ""
	sync_devices: bool = True
	sync_vms: bool = True
	device_folder: str = ""
	vm_folder: str = ""
	unknown_location_folder: str = "Unknown"
	include_tags: frozenset[str] = frozenset()
	exclude_tags: frozenset[str] = frozenset()
	require_ip: bool = True
	rack_info: bool = True
	copy_tags: bool = True
	use_vault_field: bool = True
	vault_field: str = "transitus_vault_entry"
	insecure_http: bool = False
	protocol_rules: ProtocolRules = ProtocolRules()
	max_delete_percent: int = 100
	vault_labels: tuple[str, ...] = ()
	keep_existing_logins: bool = False
	apply: bool = False

	@classmethod
	def from_arguments(cls, arguments: Sequence[str]) -> Self:
		values = dict(argument.split("=", 1) for argument in arguments if "=" in argument)
		url = values.get("url", "").strip()
		if not url:
			raise UsageError("url is required, for example url=https://nautobot.example.net")
		if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).hostname:
			raise UsageError("url must start with http:// or https:// and name a host")
		insecure_http = values.get("insecure_http", "").strip().lower() == "true"
		if urlsplit(url).scheme == "http" and not cls.__is_loopback(urlsplit(url).hostname or ""):
			if not insecure_http:
				raise UsageError("url must use https:// because the API token would travel in clear text; use insecure_http=true to allow http:// anyway")
			print("warning: sending the API token over plain http", file=sys.stderr)

		def flag(name: str, default: bool) -> bool:
			return values[name].strip().lower() == "true" if name in values else default

		def tags(name: str) -> frozenset[str]:
			return frozenset(tag.strip().lower() for tag in values.get(name, "").split(",") if tag.strip())

		def folder(name: str, default: str) -> str:
			value = values.get(name, default).strip()
			if "/" in value:
				raise UsageError(f"{name} must not contain /, which separates the folders of a path")
			return value

		limit = values.get("max_delete_percent", "").strip() or str(cls.max_delete_percent)
		if not (limit.isascii() and limit.isdigit() and int(limit) <= 100):
			raise UsageError("max_delete_percent must be a whole number from 0 to 100")

		settings = cls(
			url=url.rstrip("/"),
			auth_file=values.get("auth_file", "").strip(),
			auth_name=values.get("auth_name", cls.auth_name).strip(),
			root=values.get("root", "").strip(),
			sync_devices=flag("sync_devices", cls.sync_devices),
			sync_vms=flag("sync_vms", cls.sync_vms),
			device_folder=folder("device_folder", cls.device_folder),
			vm_folder=folder("vm_folder", cls.vm_folder),
			unknown_location_folder=folder("unknown_location_folder", cls.unknown_location_folder),
			include_tags=tags("include_tags"),
			exclude_tags=tags("exclude_tags"),
			require_ip=flag("require_ip", cls.require_ip),
			rack_info=flag("rack_info", cls.rack_info),
			copy_tags=flag("copy_tags", cls.copy_tags),
			use_vault_field=flag("use_vault_field", cls.use_vault_field),
			vault_field=values.get("vault_field", cls.vault_field).strip(),
			insecure_http=insecure_http,
			protocol_rules=ProtocolRules.parse(values.get("protocol_rules", "")),
			max_delete_percent=int(limit),
			vault_labels=tuple(label.strip() for label in values.get("vault_labels", "").split(",") if label.strip()),
			keep_existing_logins=flag("keep_existing_logins", cls.keep_existing_logins),
			apply=flag("apply", cls.apply),
		)
		try:
			tag = settings.server_tag
		except ValueError:
			raise UsageError("url has a port that is not a number from 0 to 65535") from None
		if len(tag) + len(":device:") + ID_CHARS > TAG_CHARS:
			raise UsageError("url is too long for the ownership tag of its sessions")
		return settings

	def allows_label(self, label: str) -> bool:
		"""Whether the server may name the vault entry `label`; `*` in an allowed label stands for any text."""
		patterns = (".*".join(map(re.escape, allowed.split("*"))) for allowed in self.vault_labels)
		return not self.vault_labels or any(re.fullmatch(pattern, label, re.DOTALL) for pattern in patterns)

	@staticmethod
	def __is_loopback(host: str) -> bool:
		if host.lower() == "localhost":
			return True
		try:
			return ipaddress.ip_address(host).is_loopback
		except ValueError:
			return False

	@property
	def host(self) -> str:
		return urlsplit(self.url).hostname or ""

	@property
	def root_path(self) -> tuple[str, ...]:
		return (self.root,) if self.root else ()

	@property
	def legacy_server_tag(self) -> str:
		"""The tag of earlier versions, which two servers on one host shared."""
		return f"inventory:{SOURCE}:{self.host}"

	@property
	def server_tag(self) -> str:
		url = urlsplit(self.url)
		port = url.port if url.port is not None else 443 if url.scheme == "https" else 80
		# A tag holds no comma
		return f"{self.legacy_server_tag}:{port}{url.path.rstrip('/').replace(',', '%2C')}"

	def device_tag(self, device_id: str) -> str:
		return f"{self.server_tag}:device:{device_id}"

	def vm_tag(self, vm_id: str) -> str:
		return f"{self.server_tag}:vm:{vm_id}"

	def owner_tag(self, device: "Device") -> str:
		return self.vm_tag(device.id) if device.kind == "vm" else self.device_tag(device.id)

	def session_tags(self, device: "Device", existing: Sequence[str] = ()) -> list[str]:
		"""The tags a session of `device` ends up with: its own, the ownership tags, and the device tags as far as MAX_TAGS allows.

		The run owns the tags that start with `SOURCE:`; a stale one is dropped and no other tag is touched.
		"""
		kept = [tag for tag in existing if not (self.copy_tags and tag.startswith(f"{SOURCE}:"))]
		base = [*kept, *(tag for tag in (self.server_tag, self.owner_tag(device)) if tag not in kept)]
		if not self.copy_tags:
			return base
		return [*base, *(tag for tag in device.tags if tag not in base)][: max(MAX_TAGS, len(base))]


class ApiToken:
	"""Reads the API token from `auth_file`, else from the script secret `auth_name`, and from nowhere else."""

	def __init__(self, settings: Settings) -> None:
		self.__settings = settings

	def read(self, transitus: TransitusClient) -> str:
		if self.__settings.auth_file:
			source = f"auth_file {self.__settings.auth_file}"
			token = self.__from_file()
		elif self.__settings.auth_name:
			source = f"script secret {self.__settings.auth_name}"
			token = self.__from_secret(transitus)
		else:
			raise UsageError("API token: set auth_file or auth_name")
		return self.__checked(source, token)

	def __from_file(self) -> str:
		try:
			text = Path(self.__settings.auth_file).read_text(encoding="utf-8")
		except OSError as error:
			raise UsageError(f"API token from auth_file {self.__settings.auth_file}: {error.strerror or 'cannot be read'}") from None
		except UnicodeDecodeError:
			raise UsageError(f"API token from auth_file {self.__settings.auth_file}: not text") from None
		return text.removesuffix("\n").removesuffix("\r")

	def __from_secret(self, transitus: TransitusClient) -> str:
		try:
			return transitus.secrets.get(name=self.__settings.auth_name)["value"]
		except RpcError as error:
			raise UsageError(f"API token from script secret {self.__settings.auth_name}: {error.message}") from None

	@staticmethod
	def __checked(source: str, token: str) -> str:
		if not token:
			raise UsageError(f"API token from {source}: it is empty")
		if any(character.isspace() for character in token):
			raise UsageError(f"API token from {source}: it holds white space")
		return token


class _NoRedirect(urllib.request.HTTPRedirectHandler):
	"""Refuses redirects, so the token is only ever sent to the server the URL names."""

	def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
		return None


class InventoryClient:
	"""Reads lists of the Nautobot REST API over HTTPS with the token; the token stays in this object."""

	def __init__(self, base_url: str, token: str) -> None:
		self.__authorization = f"Token {token}"
		self.__base_url = base_url
		self.__opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect)

	def rows(self, path: str, query: Mapping[str, str] | None = None) -> list[Row]:
		"""Every row of a list, read page by page with an offset computed from the rows read so far."""
		rows: list[Row] = []
		while True:
			page = self.__get(path, {**(query or {}), "depth": "1", "limit": str(PAGE_SIZE), "offset": str(len(rows))})
			results = page["results"]
			rows.extend(results)
			if not results or len(rows) >= page["count"]:
				return rows

	def __get(self, path: str, query: Mapping[str, str]) -> Row:
		request = urllib.request.Request(f"{self.__base_url}{path}?{urlencode(query)}", headers={"Authorization": self.__authorization, "Accept": "application/json"})
		try:
			with self.__opener.open(request, timeout=REQUEST_TIMEOUT) as response:
				page = json.load(response)
		except urllib.error.HTTPError as error:
			raise InventoryError(f"{path} answered {error.code}") from None
		except (OSError, ValueError, http.client.HTTPException) as error:
			raise InventoryError(f"{path} could not be read: {shown(str(error), None)}") from None
		if not isinstance(page, dict) or not isinstance(page.get("results"), list) or not isinstance(page.get("count"), int):
			raise InventoryError(f"{path} did not answer a list")
		return page


@dataclass(frozen=True)
class Device:
	"""A device or virtual machine that belongs in the tree. `description` is None when the run leaves the description alone."""

	id: str
	name: str
	path: tuple[str, ...]
	host: str
	description: str | None
	label: str
	credential: str | None = None
	tags: tuple[str, ...] = ()
	kind: Literal["device", "vm"] = "device"
	protocol: str | None = None

	@property
	def key(self) -> tuple[str, str]:
		"""What identifies the object on the server: the same number can be a device and a virtual machine."""
		return self.kind, self.id


class DesiredTree:
	"""The devices of the server that pass the filters, each with its place in the tree, and the devices left out."""

	def __init__(self, settings: Settings) -> None:
		self.__settings = settings
		self.devices: list[Device] = []
		self.skipped: list[str] = []
		# The objects the server returned that have no session of their own here, with the reason; their sessions are kept
		self.unusable: dict[tuple[str, str], str] = {}
		self.returned = 0
		self.__clusters: dict[str, Row] = {}

	@classmethod
	def read(cls, settings: Settings, client: InventoryClient) -> Self:
		tree = cls(settings)
		locations = {str(row["id"]): row for row in client.rows("/api/dcim/locations/")}
		if settings.sync_devices:
			racks = {str(row["id"]): row for row in client.rows("/api/dcim/racks/")} if settings.rack_info else {}
			for row in client.rows("/api/dcim/devices/"):
				tree.__add(row, "device", locations, racks)
		if settings.sync_vms:
			# A virtual machine has no location of its own; it is the location of its cluster
			tree.__clusters = {str(row["id"]): row for row in client.rows("/api/virtualization/clusters/")}
			for row in client.rows("/api/virtualization/virtual-machines/"):
				tree.__add(row, "vm", locations, {})
		return tree

	def __add(self, row: Row, kind: Literal["device", "vm"], locations: Mapping[str, Row], racks: Mapping[str, Row]) -> None:
		self.returned += 1
		key = (kind, str(row["id"]))
		name = (row.get("name") or "").strip()
		tags = {value.lower() for tag in row.get("tags") or [] for value in (tag.get("name"), tag.get("slug")) if value}
		filtered = bool((self.__settings.include_tags and not tags & self.__settings.include_tags) or tags & self.__settings.exclude_tags)
		if not name:
			self.skipped.append(f"{kind} {shown(key[1])}: it has no name")
			if not filtered:
				self.unusable[key] = "it has no name"
			return
		if filtered:
			return
		address = self.__address(row)
		if address is None and self.__settings.require_ip:
			self.skipped.append(f"{shown(name)}: it has no primary IP")
			self.unusable[key] = "it has no primary IP"
			return
		role = (row.get("role") or row.get("device_role") or {}).get("name")
		place = [part for part in self.__location_chain(self.__location(row, kind), locations) if part]
		self.__append(row, kind, name, place, role, address, racks, self.__protocol(row))

	def __location(self, row: Row, kind: Literal["device", "vm"]) -> Row | None:
		if kind == "device":
			return cast("Row | None", row.get("location"))
		cluster = row.get("cluster") or {}
		return cast("Row | None", (self.__clusters.get(str(cluster.get("id"))) or cluster).get("location"))

	def __append(
		self, row: Row, kind: Literal["device", "vm"], name: str, place: list[str], role: str | None, address: str | None, racks: Mapping[str, Row], protocol: str | None
	) -> None:
		"""Adds the object below its location, or below the unknown location folder when it has none, then its role and the folder of its kind."""
		settings = self.__settings
		if not place and settings.unknown_location_folder:
			place = [settings.unknown_location_folder]
		path = tuple(part for part in (*place, role, settings.device_folder if kind == "device" else settings.vm_folder) if part)
		self.devices.append(
			Device(
				id=str(row["id"]),
				name=name,
				path=path,
				host=address or name,
				description=self.__rack_line(row, racks) if settings.rack_info else None,
				label=self.__label(row),
				tags=self.__device_tags(row) if settings.copy_tags else (),
				kind=kind,
				protocol=protocol,
			)
		)

	def __protocol(self, row: Row) -> str | None:
		"""The protocol the rules give the row; with rules set a row that matches none is managed as SSH, with no rules the protocol is left alone."""
		rules = self.__settings.protocol_rules
		return (rules.choose(row) or "Ssh") if rules.rules else None

	@staticmethod
	def __device_tags(row: Row) -> tuple[str, ...]:
		"""The `SOURCE:name` form of each tag name, without the ones the tag model refuses (empty, comma, control character)."""
		names = (str(tag.get("name") or "").strip() for tag in row.get("tags") or [])
		valid = (name for name in names if name and "," not in name and not any(ord(character) < 32 or ord(character) == 127 for character in name))
		return tuple(dict.fromkeys(f"{SOURCE}:{name}"[:TAG_CHARS] for name in valid))

	@staticmethod
	def __address(row: Row) -> str | None:
		for key in ("primary_ip", "primary_ip4", "primary_ip6"):
			if row.get(key) and row[key].get("address"):
				return str(row[key]["address"]).split("/", 1)[0]
		return None

	@staticmethod
	def __location_chain(location: Row | None, locations: Mapping[str, Row]) -> list[str]:
		chain: list[str] = []
		seen: set[str] = set()
		while location and str(location["id"]) not in seen:
			seen.add(str(location["id"]))
			chain.append(location["name"])
			location = locations.get(str(location["id"]), location).get("parent")
		return chain[::-1]

	@staticmethod
	def __rack_line(row: Row, racks: Mapping[str, Row]) -> str:
		reference = row.get("rack")
		if not reference:
			return ""
		rack = racks.get(str(reference["id"]), reference)
		parts = [f"Rack {rack['name']}"]
		place = next((nested["name"] for key in ("location", "rack_group", "group") if (nested := rack.get(key))), None)
		if place:
			parts.append(f"({place})")
		if row.get("position") is not None:
			parts.append(f"U{row['position']:g}")
		face = row.get("face")
		face = face.get("value") if isinstance(face, dict) else face
		if face:
			parts.append(str(face))
		return " ".join(parts)

	def __label(self, row: Row) -> str:
		if not self.__settings.use_vault_field:
			return ""
		path = self.__settings.vault_field
		fields = row.get("custom_fields") or {}
		value = fields.get(path) if isinstance(fields, Mapping) else None
		for source in (row, fields):
			if value is None:
				value = self.__dig(source, path)
		if isinstance(value, Mapping):
			value = value.get("value")
		return value.strip() if isinstance(value, str) else ""

	@staticmethod
	def __dig(source: Any, path: str) -> Any:
		"""The value at a dotted `path` of nested mappings, or None; lists are not indexed."""
		if isinstance(source, Mapping) and path in source:
			return source[path]
		for key in path.split("."):
			if not isinstance(source, Mapping):
				return None
			source = source.get(key)
		return source


class CredentialLookup:
	"""Resolves vault credential labels with `vault.find`, which needs no unlocked vault and never returns a secret."""

	def __init__(self, transitus: TransitusClient, settings: Settings) -> None:
		self.__transitus = transitus
		self.__settings = settings

	def assign(self, devices: Sequence[Device]) -> tuple[list[Device], Counter[str]]:
		"""The devices with the credential their label found, and how many devices ended as found, missing, ambiguous, unavailable or not allowed.

		A label the settings do not allow is not looked up.
		"""
		labels = sorted({device.label for device in devices if device.label and self.__settings.allows_label(device.label)})
		askable = [label for label in labels if len(label) <= LABEL_CHARS and label.isprintable()]
		found: dict[str, Row] = {}
		for start in range(0, len(askable), LABELS_PER_LOOKUP):
			for match in self.__transitus.vault.find(labels=askable[start : start + LABELS_PER_LOOKUP])["matches"]:
				found[match["label"]] = cast(Row, match)
		outcomes: Counter[str] = Counter()
		assigned: list[Device] = []
		for device in devices:
			answer = found.get(device.label, {})
			credential = answer.get("id")
			if device.label and not self.__settings.allows_label(device.label):
				outcomes["not allowed"] += 1
			elif device.label:
				outcomes["found" if credential else answer.get("reason") or "missing"] += 1
			assigned.append(replace(device, credential=credential))
		return assigned, outcomes


@dataclass
class Change:
	"""One step of a run. `action` is create, update, move, delete, conflict or skip."""

	action: str
	subject: str
	detail: str = ""
	device: Device | None = None
	session: Row | None = None
	folder: str | None = None
	path: tuple[str, ...] = ()
	without_login: bool = False
	# What differs from the stored session, by field, with the old and the new value
	fields: Mapping[str, str] = field(default_factory=dict)
	# The host changes and the session keeps the credential saved on it
	reuses_login: bool = False

	def line(self, apply: bool) -> str:
		prefix = "would " if not apply and self.action in ("create", "update", "move", "delete") else ""
		detail = ", ".join(filter(None, (self.detail, "the saved credential will be used on the new host" if self.reuses_login else "")))
		return f"{prefix}{self.action} {self.subject}" + (f": {detail}" if detail else "")


class FolderIndex:
	"""The folders of the store by id and by place; a folder id of TOP is the top level."""

	def __init__(self, folders: Iterable[Row]) -> None:
		self.__names: dict[str, str] = {}
		self.__parents: dict[str, str] = {}
		self.__places: dict[tuple[str, str], str] = {}
		for folder in folders:
			self.add(folder)

	def add(self, folder: Row) -> None:
		self.__names[folder["id"]] = folder["name"]
		self.__parents[folder["id"]] = folder.get("parent") or TOP
		self.__places.setdefault((folder.get("parent") or TOP, folder["name"]), folder["id"])

	def find(self, path: Sequence[str]) -> str | None:
		"""The folder at `path`, TOP for an empty path, or None when it does not exist."""
		current: str | None = TOP
		for name in path:
			current = self.__places.get((current, name)) if current is not None else None
		return current

	def path_of(self, folder: str) -> tuple[str, ...]:
		names: list[str] = []
		while folder != TOP:
			names.append(self.__names[folder])
			folder = self.__parents[folder]
		return tuple(reversed(names))

	def remove(self, folder: str) -> None:
		place = (self.__parents.pop(folder), self.__names.pop(folder))
		if self.__places.get(place) == folder:
			del self.__places[place]

	def parent_of(self, folder: str) -> str:
		return self.__parents[folder]

	def lineage(self, folder: str) -> Iterable[str]:
		"""`folder` and the folders above it, without the top level."""
		while folder != TOP:
			yield folder
			folder = self.__parents[folder]

	def children(self) -> Counter[str]:
		return Counter(self.__parents.values())


class ProgressReporter:
	"""Sends run progress at most every `MIN_STEP` of the fraction or `MIN_INTERVAL` seconds, and always the last; a refused update never stops the run."""

	MIN_STEP = 0.01
	MIN_INTERVAL = 0.25

	def __init__(self, transitus: TransitusClient, clock: Callable[[], float] = time.monotonic) -> None:
		self.__transitus = transitus
		self.__clock = clock
		self.__sent_fraction: float | None = None
		self.__sent_at = 0.0

	def __call__(self, fraction: float, message: str) -> None:
		now = self.__clock()
		due = self.__sent_fraction is None or fraction >= 1 or fraction - self.__sent_fraction >= self.MIN_STEP or now - self.__sent_at >= self.MIN_INTERVAL
		if not due:
			return
		self.__sent_fraction, self.__sent_at = fraction, now
		try:
			self.__transitus.run.set_progress(fraction=fraction, message=message[:200])
		except RpcError:
			pass


class Planner:
	"""Decides, from the desired tree and what the store holds, which sessions and folders a run creates, changes and deletes.

	A session belongs to the run only when it carries the tag of its device or virtual machine. The planner never touches any other session or folder.
	A session with a tag of an earlier version, without the port, is taken over only when its name and host are those of its object.
	A kind the run does not read (its sync parameter is off) has no wanted objects, so its sessions are deleted.
	"""

	def __init__(self, settings: Settings, folders: FolderIndex, sessions: Sequence[Row]) -> None:
		self.__settings = settings
		self.__folders = folders
		self.__sessions = sessions
		self.__prefixes = {"device": f"{settings.server_tag}:device:", "vm": f"{settings.server_tag}:vm:"}
		legacy = settings.legacy_server_tag
		self.__legacy_prefixes = {"device": f"{legacy}:device:", "vm": f"{legacy}:vm:"}
		# The server tag of this host with a port, on this or another port
		self.__ported = re.compile(re.escape(legacy) + r":\d+(?:[/:]|$)")
		# The sessions taken over from an earlier version, by id
		self.__claims: dict[str, tuple[str, str]] = {}
		self.__managed = 0

	def __tagged(self, session: Row, prefixes: Mapping[str, str]) -> list[tuple[str, str]]:
		return [(kind, tag.removeprefix(prefix)) for tag in session["tags"] for kind, prefix in prefixes.items() if tag.startswith(prefix)]

	def __owners(self, session: Row) -> list[tuple[str, str]]:
		"""The (kind, id) of every object whose tag the session carries, or that the run takes it over for."""
		claim = self.__claims.get(session["id"])
		return [claim] if claim else self.__tagged(session, self.__prefixes)

	def __is_legacy(self, tag: str) -> bool:
		return tag == self.__settings.legacy_server_tag or tag.startswith(tuple(self.__legacy_prefixes.values()))

	def __claim(self, devices: Sequence[Device], managed: dict[tuple[str, str], Row]) -> list[Row]:
		"""Adds to `managed` the sessions of an earlier version that can be told to be an object's, and returns the others."""
		wanted = {device.key: device for device in devices}
		candidates = [
			(session, owners)
			for session in self.__sessions
			if (owners := self.__tagged(session, self.__legacy_prefixes)) and not any(self.__ported.match(tag) for tag in session["tags"])
		]

		def elsewhere(candidate: tuple[Row, list[tuple[str, str]]]) -> bool:
			session, owners = candidate
			device = wanted.get(owners[0])
			return device is None or (session.get("folder") or TOP) != self.__folders.find(self.__settings.root_path + device.path)

		others: list[Row] = []
		# Of two sessions with the same tag the one already in its place is taken over
		for session, owners in sorted(candidates, key=elsewhere):
			for owner in owners:
				device = wanted.get(owner)
				if device and owner not in managed and (session["name"], session["protocol"].get("host")) == (device.name, device.host):
					managed[owner] = {**session, "tags": [tag for tag in session["tags"] if not self.__is_legacy(tag)]}
					self.__claims[session["id"]] = owner
					break
			else:
				others.append(session)
		return others

	def refusal(self, changes: Sequence[Change], returned: int) -> str | None:
		"""Why the deletion limit does not let the run apply `changes`, when the server `returned` that many objects."""
		limit, managed = self.__settings.max_delete_percent, self.__managed
		if limit >= 100 or not managed:
			return None
		deletes = sum(1 for change in changes if change.action == "delete" and change.session)
		if returned and (deletes <= DELETE_FLOOR or deletes * 100 <= limit * managed):
			return None
		return f"refused: this run would delete {deletes} of {managed} managed sessions. Check the server answer and the filters, or run once with max_delete_percent=100"

	def plan(self, devices: Sequence[Device], progress: Callable[[float, str], None], unusable: Mapping[tuple[str, str], str]) -> list[Change]:
		managed = {owner: session for session in self.__sessions for owner in self.__owners(session)}
		unclaimed = self.__claim(devices, managed)
		self.__managed = len({session["id"] for session in managed.values()})
		wanted = {device.key for device in devices}
		# A kept session holds its name like a wanted one
		held = wanted | unusable.keys()
		by_place: dict[tuple[str, str], list[Row]] = {}
		for session in self.__sessions:
			by_place.setdefault((session.get("folder") or TOP, session["name"]), []).append(session)
		occupancy = Counter(session.get("folder") or TOP for session in self.__sessions)
		needed: set[tuple[str, ...]] = set()
		vacated: set[str] = set()
		claimed: set[tuple[tuple[str, ...], str]] = set()
		changes: list[Change] = []
		labels = {device.credential: device.label for device in devices if device.credential}

		for position, device in enumerate(devices, 1):
			path = self.__settings.root_path + device.path
			subject = shown_path((*path, device.name))
			folder = self.__folders.find(path)
			current = managed.get(device.key)
			in_place = current is not None and (current.get("folder") or TOP) == folder and current["name"] == device.name
			others = [session for session in by_place.get((folder, device.name), []) if current is None or session["id"] != current["id"]] if folder is not None else []
			if (path, device.name) in claimed or (not in_place and any(self.__blocks(session, held) for session in others)):
				changes.append(Change("conflict", subject, "another session already has this name in the folder"))
			else:
				claimed.add((path, device.name))
				needed.update(path[:depth] for depth in range(1, len(path) + 1))
				if folder is not None:
					occupancy[folder] += 0 if in_place else 1
				if current is None:
					named = f', credential "{shown(device.label)}"' if device.credential else ""
					changes.append(Change("create", subject, f"host {shown(device.host)}{named}", device, path=path))
				else:
					saved = current["protocol"].get("credential")
					if self.__settings.keep_existing_logins and saved and device.credential and saved != device.credential:
						changes.append(Change("skip", subject, f'credential kept, the server names "{shown(device.label)}"'))
						device = replace(device, credential=None)
					fields = self.__differences(device, current, labels)
					reuses = "host" in fields and "credential" not in fields and saved not in (None, "none")
					if not in_place:
						old = self.__folders.path_of(current.get("folder") or TOP)
						vacated.add(current.get("folder") or TOP)
						occupancy[current.get("folder") or TOP] -= 1
						subject = f"{shown_path((*old, current['name']))} -> {subject}"
					if fields or not in_place:
						action = "update" if in_place else "move"
						changes.append(Change(action, subject, ", ".join(fields.values()), device, current, path=path, fields=fields, reuses_login=reuses))
			progress(position / len(devices), shown(device.name))

		seen: set[str] = set()
		for owner, session in managed.items():
			owners = self.__owners(session)
			if owner in wanted or session["id"] in seen or any(other in wanted for other in owners):
				continue
			seen.add(session["id"])
			place = session.get("folder") or TOP
			subject = shown_path((*self.__folders.path_of(place), session["name"]))
			if reason := next((unusable[other] for other in owners if other in unusable), None):
				changes.append(Change("skip", subject, f"kept, {reason}"))
				continue
			vacated.add(place)
			occupancy[place] -= 1
			changes.append(Change("delete", subject, session=session))
		for session in unclaimed:
			subject = shown_path((*self.__folders.path_of(session.get("folder") or TOP), session["name"]))
			changes.append(Change("skip", subject, "tagged without port, not changed"))
		changes.extend(self.__emptied(vacated, occupancy, needed))
		return changes

	def __blocks(self, session: Row, held: set[tuple[str, str]]) -> bool:
		"""Whether a session in the place of a device stops the device from using the name."""
		owners = self.__owners(session)
		return not owners or any(owner in held for owner in owners)

	def __differences(self, device: Device, session: Row, labels: Mapping[str, str]) -> dict[str, str]:
		"""What `device` changes of the stored session, each with the old and the new value; `labels` names the credentials this run found."""
		protocol = session["protocol"]
		differences: dict[str, str] = {}
		if protocol.get("host") != device.host:
			differences["host"] = f"host {shown(protocol.get('host') or '')} -> {shown(device.host)}"
		if device.protocol and protocol.get("protocol") != device.protocol:
			differences["protocol"] = f"protocol {protocol.get('protocol')} -> {device.protocol}"
		if device.description is not None and session.get("description", "") != device.description:
			differences["description"] = f'description "{shown(session.get("description", ""))}" -> "{shown(device.description)}"'
		if device.credential and protocol.get("credential") != device.credential:
			saved = protocol.get("credential")
			if saved in (None, "none"):
				old = "none"
			else:
				old = f'"{shown(labels[saved])}"' if saved in labels else f"entry {saved[:8]}"
			differences["credential"] = f'credential {old} -> "{shown(device.label)}"'
		tags = set(self.__settings.session_tags(device, session["tags"]))
		added, removed = tags - set(session["tags"]), set(session["tags"]) - tags
		if session["id"] in self.__claims:
			differences["ownership tag"] = "ownership tag"
			added -= {self.__settings.server_tag, self.__settings.owner_tag(device)}
		if added or removed:
			signed = [*(f"+{shown(tag)}" for tag in sorted(added)), *(f"-{shown(tag)}" for tag in sorted(removed))]
			differences["tags"] = f"tags {' '.join(signed)}"
		return differences

	def __emptied(self, vacated: set[str], occupancy: Counter[str], needed: set[tuple[str, ...]]) -> list[Change]:
		"""The folders under the root that the run left with no session and no subfolder, deepest first, and their emptied parents."""
		changes: list[Change] = []
		children = self.__folders.children()
		root = self.__settings.root_path
		pending = set(vacated)
		while pending:
			folder = max(pending, key=lambda candidate: len(self.__folders.path_of(candidate)))
			pending.discard(folder)
			path = self.__folders.path_of(folder)
			if folder == TOP or path[: len(root)] != root or len(path) <= len(root) or path in needed or occupancy[folder] > 0 or children[folder] > 0:
				continue
			changes.append(Change("delete", f"folder {shown_path(path)}", folder=folder))
			children[self.__folders.parent_of(folder)] -= 1
			pending.add(self.__folders.parent_of(folder))
		return changes


class Applier:
	"""Carries out the changes of a plan through the Transitus API."""

	def __init__(self, transitus: TransitusClient, settings: Settings, folders: FolderIndex) -> None:
		self.__transitus = transitus
		self.__settings = settings
		self.__folders = folders
		# The ids of the folders this run created, parents first
		self.__created: list[str] = []

	def run(self, change: Change) -> None:
		device, session = change.device, change.session
		if change.action == "create" and device:
			self.__create(device, change.path)
		elif change.action in ("update", "move") and device and session:
			self.__update(device, session, change.path)
		elif change.action == "delete" and change.folder:
			self.__transitus.folders.delete(id=change.folder)
		elif change.action == "delete" and session:
			self.__transitus.sessions.delete(id=session["id"])

	def attempt(self, change: Change) -> tuple[Change, str | None]:
		"""Carries out `change`; returns it as carried out, with the reason when Transitus refused it.

		A refused change is repeated once without the login when the session has none of its own to lose, so the rest of it still follows the server.
		The folders created for a change that stays refused are deleted again.
		"""
		created = len(self.__created)
		reason = self.__refusal(change)
		if reason is not None and change.device and self.__can_leave_out_login(change):
			fields = {name: text for name, text in change.fields.items() if name != "credential"}
			detail = ", ".join((*fields.values(), f"without its login: {shown(reason, None)}"))
			change = replace(change, device=replace(change.device, credential=None), detail=detail, fields=fields, without_login=True)
			reason = self.__refusal(change)
		if reason is not None:
			while len(self.__created) > created:
				folder = self.__created.pop()
				self.__transitus.folders.delete(id=folder)
				self.__folders.remove(folder)
		return change, reason

	@staticmethod
	def __can_leave_out_login(change: Change) -> bool:
		"""Whether `change` attaches a login to a session without one and does more than that."""
		if not change.device or not change.device.credential:
			return False
		if change.session is None:
			return True
		return not change.session["protocol"].get("credential") and (change.action != "update" or change.fields.keys() != {"credential"})

	def __refusal(self, change: Change) -> str | None:
		"""Carries out `change`; the reason when Transitus refuses the credential of its session, so the other sessions still sync."""
		try:
			self.run(change)
		except RpcError as error:
			if change.device is None or error.kind not in (ErrorKind.PERMISSION_DENIED, ErrorKind.UNAVAILABLE):
				raise
			if ASSIGN_SCOPE in error.message:
				raise InventoryError(error.message) from error
			return error.message
		return None

	def __folder(self, path: Sequence[str]) -> str | None:
		"""The id of the folder at `path`, created with its missing parents; None for the top level."""
		current = TOP
		for depth, name in enumerate(path, 1):
			known = self.__folders.find(path[:depth])
			if known is None:
				created = self.__transitus.folders.create(name=name, parent=current or None)
				self.__folders.add(cast(Row, created))
				self.__created.append(created["id"])
				known = created["id"]
			current = known
		return current or None

	@staticmethod
	def __protocol_of(device: Device, name: str, credential: str | None) -> Row:
		"""A fresh protocol dict; only SSH gets a port, the other protocols inherit their default."""
		protocol: Row = {"protocol": name, "host": device.host}
		if name == "Ssh":
			protocol["port"] = 22
		if credential:
			protocol["credential"] = credential
		return protocol

	def __create(self, device: Device, path: Sequence[str]) -> None:
		protocol = self.__protocol_of(device, device.protocol or "Ssh", device.credential)
		request: Row = {"name": device.name, "protocol": protocol, "tags": self.__settings.session_tags(device)}
		if (folder := self.__folder(path)) is not None:
			request["folder"] = folder
		if device.description:
			request["description"] = device.description
		self.__transitus.sessions.create(**request)

	def __update(self, device: Device, session: Row, path: Sequence[str]) -> None:
		if device.protocol and session["protocol"].get("protocol") != device.protocol:
			protocol = self.__protocol_of(device, device.protocol, device.credential or session["protocol"].get("credential"))
		else:
			protocol = {**session["protocol"], "host": device.host}
			if device.credential:
				protocol["credential"] = device.credential
		updated: Row = {**session, "name": device.name, "folder": self.__folder(path), "protocol": protocol, "tags": self.__settings.session_tags(device, session["tags"])}
		if device.description is not None:
			updated["description"] = device.description
		self.__transitus.sessions.update(session=cast("Session", updated))


@dataclass
class Report:
	"""What a run printed and found: the counts of the last line and the rows of the result."""

	changes: Sequence[Change]
	skipped: Sequence[str]
	credentials: Counter[str] = field(default_factory=Counter)
	refused: int = 0

	def count(self, *actions: str) -> int:
		return sum(1 for change in self.changes if change.action in actions)

	def done_line(self, apply: bool) -> str:
		line = f"{'' if apply else 'would '}done: {self.count('create')} created, {self.count('update', 'move')} updated, {self.count('delete')} deleted, {self.count('conflict')} conflicts"
		if self.without_login:
			line += f", {self.without_login} without a login"
		return line + (f", {self.refused} refused" if self.refused else "")

	@property
	def without_login(self) -> int:
		return sum(1 for change in self.changes if change.without_login)

	@property
	def reused_logins(self) -> int:
		return sum(1 for change in self.changes if change.reuses_login)

	def rows(self) -> "list[ResultRow]":
		rows = {
			"Created": self.count("create"),
			"Updated": self.count("update", "move"),
			"Deleted": self.count("delete"),
			"Conflicts": self.count("conflict"),
			"Skipped": len(self.skipped),
		}
		if self.without_login:
			rows["Without login"] = self.without_login
		if self.refused:
			rows["Refused"] = self.refused
		if self.reused_logins:
			rows["Credential sent to a new host"] = self.reused_logins
		rows.update({f"Credentials {outcome}": number for outcome, number in sorted(self.credentials.items())})
		return [{"label": label, "value": str(number)} for label, number in rows.items()]

	def publish(self, transitus: TransitusClient, apply: bool, status: "ResultStatus | None" = None) -> None:
		if status is None:
			status = "warning" if self.count("conflict") or self.without_login or self.refused or self.reused_logins else "success"
		transitus.run.set_result(summary=self.done_line(apply), status=status, rows=self.rows())


# endregion


# region Functions


def shown(text: str, limit: int | None = 80) -> str:
	"""`text` of the server or the store for an output line: control and bidirectional characters escaped, cut at `limit` characters."""
	cut = text if limit is None or len(text) <= limit else f"{text[:limit]}..."
	return "".join(character if character.isprintable() else character.encode("unicode_escape").decode("ascii") for character in cut)


def shown_path(parts: Iterable[str]) -> str:
	return "/".join(map(shown, parts))


def sync(settings: Settings, transitus: TransitusClient, client: InventoryClient) -> None:
	tree = DesiredTree.read(settings, client)
	devices, credentials = CredentialLookup(transitus, settings).assign(tree.devices) if settings.use_vault_field and tree.devices else (tree.devices, Counter[str]())
	folders = FolderIndex(cast("list[Row]", transitus.folders.list()))
	sessions = cast("list[Row]", transitus.sessions.list())

	planner = Planner(settings, folders, sessions)
	changes = planner.plan(devices, ProgressReporter(transitus), tree.unusable)
	# A refused run is reported like a dry run
	blocked = planner.refusal(changes, tree.returned)
	apply = settings.apply and blocked is None
	applier = Applier(transitus, settings, folders)
	for line in tree.skipped:
		print(f"skip {line}")
	done: list[Change] = []
	refused = 0
	# Folders that still hold a session because its change was refused
	occupied: set[str] = set()
	for change in changes:
		if change.folder in occupied:
			continue
		reason = None
		if apply:
			change, reason = applier.attempt(change)
		if reason is None:
			print(change.line(apply))
			done.append(change)
			continue
		print(f"skip {change.subject}: {shown(reason, None)}")
		refused += 1
		if change.session:
			occupied.update(folders.lineage(change.session.get("folder") or TOP))
	report = Report(done, tree.skipped, credentials, refused)
	print(report.done_line(apply))
	report.publish(transitus, apply, None if blocked is None else "error" if settings.apply else "warning")
	if blocked is None:
		return
	if settings.apply:
		raise RefusedError(blocked)
	print(f"warning: {blocked}", file=sys.stderr)


def main() -> None:
	try:
		settings = Settings.from_arguments(sys.argv[1:])
		with TransitusClient.connect() as transitus:
			token = ApiToken(settings).read(transitus)
			sync(settings, transitus, InventoryClient(settings.url, token))
	except UsageError as error:
		print(f"error: {error}", file=sys.stderr)
		sys.exit(2)
	except InventoryError as error:
		print(f"error: {error}", file=sys.stderr)
		sys.exit(1)
	except RefusedError as error:
		print(f"error: {error}", file=sys.stderr)
		sys.exit(3)


# endregion

if __name__ == "__main__":
	main()
