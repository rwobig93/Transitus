# region Imports

# Python native packages
import atexit
import os
import threading
from typing import TYPE_CHECKING, Any

# Local packages
from .client import TransitusClient
from .errors import ConnectionClosedError

if TYPE_CHECKING:
	from .api import (
		TransitusApi,
		TransitusBroadcast,
		TransitusButtonBars,
		TransitusExport,
		TransitusFolders,
		TransitusImport,
		TransitusProfiles,
		TransitusSecrets,
		TransitusSessions,
		TransitusTabs,
		TransitusVault,
	)

# endregion


# region Classes


class DefaultClient:
	"""The one connection of this process that `Sessions`, `Tabs` and the other namespace classes share.

	It connects on first use with `TransitusClient.connect()` (endpoint and token from the environment the script runner sets), closes at exit and
	serializes requests, so threads may share it. A forked child does not inherit it: it raises `ConnectionClosedError`.
	"""

	__lock = threading.RLock()
	__client: TransitusClient | None = None
	__pid = 0
	__registered = False

	@classmethod
	def get(cls) -> TransitusClient:
		"""The shared client, connecting first when nothing is connected yet."""
		with cls.__lock:
			if cls.__client is None:
				cls.__client = TransitusClient.connect()
				cls.__pid = os.getpid()
				if not cls.__registered:
					atexit.register(cls.close)
					cls.__registered = True
			elif cls.__pid != os.getpid():
				raise ConnectionClosedError("the shared connection belongs to the parent process; connect again in this process with TransitusClient.connect()")
			return cls.__client

	@classmethod
	def call(cls, method: str, params: dict[str, Any] | None = None) -> Any:
		with cls.__lock:
			return cls.get().call(method, params)

	@classmethod
	def is_connected(cls) -> bool:
		return cls.__client is not None

	@classmethod
	def close(cls) -> None:
		"""Closes the connection; the next use connects again."""
		with cls.__lock:
			client, cls.__client = cls.__client, None
			if client is not None and cls.__pid == os.getpid():
				client.close()


class NamespaceMeta(type):
	"""Turns `Sessions.list(...)` into the call `sessions.list` on the shared client."""

	def __getattr__(cls, function: str) -> Any:
		if function.startswith("_"):
			raise AttributeError(function)
		method = f"{cls._api_name}.{function}"

		def invoke(**params: Any) -> Any:
			return DefaultClient.call(method, params)

		return invoke


class DefaultNamespace(metaclass=NamespaceMeta):
	"""Base of the namespace classes; `_api_name` is the namespace on the server."""

	_api_name = ""


class Run(DefaultNamespace):
	"""The `run` namespace: the run's own binding, progress and result."""

	_api_name = "run"


class Ui(DefaultNamespace):
	"""The `ui` namespace: dialogs shown to the user."""

	_api_name = "ui"


# The typed view is the stub class of each namespace, so `Sessions.list()` checks like `client.sessions.list()`.
if TYPE_CHECKING:
	Api: TransitusApi
	Broadcast: TransitusBroadcast
	ButtonBars: TransitusButtonBars
	Export: TransitusExport
	Folders: TransitusFolders
	Import: TransitusImport
	Profiles: TransitusProfiles
	Secrets: TransitusSecrets
	Sessions: TransitusSessions
	Tabs: TransitusTabs
	Vault: TransitusVault
else:

	class Api(DefaultNamespace):
		_api_name = "api"

	class Broadcast(DefaultNamespace):
		_api_name = "broadcast"

	class ButtonBars(DefaultNamespace):
		_api_name = "button_bars"

	class Export(DefaultNamespace):
		_api_name = "export"

	class Folders(DefaultNamespace):
		_api_name = "folders"

	class Import(DefaultNamespace):
		_api_name = "import"

	class Profiles(DefaultNamespace):
		_api_name = "profiles"

	class Secrets(DefaultNamespace):
		_api_name = "secrets"

	class Sessions(DefaultNamespace):
		_api_name = "sessions"

	class Tabs(DefaultNamespace):
		_api_name = "tabs"

	class Vault(DefaultNamespace):
		_api_name = "vault"


# endregion
