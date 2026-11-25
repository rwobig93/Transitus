# region Imports

# Python native packages
import json
import keyword
import os
import stat
import sys
import time
from typing import TYPE_CHECKING, Any, Self

# Local packages
from ._transport import Channel, default_endpoint, open_channel
from .errors import ErrorKind, NotRunningError, RpcError, TransitusError
from .handles import HandleSlots

# endregion

# region Globals

ENDPOINT_ENV = "TRANSITUS_API_ENDPOINT"
TOKEN_FILE_ENV = "TRANSITUS_API_TOKEN_FILE"

# The server refuses a request over its per-connection rate with this code and error kind; the client waits and sends the request again.
RATE_LIMIT_CODE = -32010
RATE_LIMIT_KIND = ErrorKind.RESOURCE_LIMIT
RETRY_ATTEMPTS = 8
RETRY_FIRST_DELAY = 0.05
RETRY_MAX_DELAY = 1.0
# `connect` sends the authenticate request as id 1; later requests count on from it.
AUTHENTICATE_ID = 1

if TYPE_CHECKING:
	# Gives `client.sessions.create(...)` and the rest their types from the generated stubs (api.pyi).
	from .api import Transitus as _Namespaces
else:
	_Namespaces = object

# endregion


# region Classes


class _Namespace:
	"""One API namespace, such as `sessions`: attribute access names the function, calls take keyword parameters."""

	def __init__(self, client: "TransitusClient", name: str) -> None:
		self.__client = client
		self.__name = name

	def __getattr__(self, function: str) -> Any:
		if function.startswith("_"):
			raise AttributeError(function)
		method = f"{self.__name}.{function}"

		def invoke(**params: Any) -> Any:
			return self.__client.call(method, params)

		return invoke


class TransitusClient(_Namespaces):
	"""A connection to the local API of a running Transitus instance.

	Use `TransitusClient.connect()`, then call API functions as `client.<namespace>.<function>(**params)`, for example
	`client.sessions.create(folder=..., name=..., protocol=...)`; the stubs in `api.pyi` list them. A server error raises
	`RpcError`. One request runs at a time, so a client is not for concurrent use from several threads.

	The token is a secret: pass it in, or point `TRANSITUS_API_TOKEN_FILE` at a file only the current user can read.
	"""

	def __init__(self, channel: Channel, scopes: list[str]) -> None:
		self.__channel = channel
		self.__scopes = scopes
		self.__next_id = AUTHENTICATE_ID

	@property
	def scopes(self) -> list[str]:
		"""The scopes the token holds, as the server reported them."""
		return list(self.__scopes)

	@classmethod
	def connect(cls, endpoint: str | None = None, token: str | None = None) -> Self:
		"""Connects, checks the server is run by the current user, and authenticates.

		:param endpoint: pipe path or socket path; defaults to `TRANSITUS_API_ENDPOINT`, then the current user's endpoint.
		:param token: the bearer or scoped token; defaults to the contents of the file named by `TRANSITUS_API_TOKEN_FILE`.
		"""
		endpoint = endpoint or os.environ.get(ENDPOINT_ENV) or default_endpoint()
		token = token or cls.__token_from_file()
		channel = open_channel(endpoint)
		try:
			result = cls.__exchange(channel, AUTHENTICATE_ID, "rpc.authenticate", {"token": token})
		except BaseException:
			channel.close()
			raise
		return cls(channel, list(result["scopes"]))

	def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
		"""Calls `method` (such as `sessions.list`) and returns its result; raises `RpcError` on a server error.

		A request the server refuses for its rate limit (code -32010) is sent again after a growing pause (50 ms doubling to 1 s, 8 tries in all) before the error is raised.

		A secret the user typed (`ui.secret`, a `secret` form field) comes back as a `SecretHandle`, never as the secret.
		"""
		params = params or {}
		delay = RETRY_FIRST_DELAY
		for _ in range(RETRY_ATTEMPTS - 1):
			try:
				return self.__request(method, params)
			except RpcError as error:
				if error.code != RATE_LIMIT_CODE or error.kind != RATE_LIMIT_KIND:
					raise
			time.sleep(delay)
			delay = min(delay * 2, RETRY_MAX_DELAY)
		return self.__request(method, params)

	def close(self) -> None:
		self.__channel.close()

	def __enter__(self) -> Self:
		return self

	def __exit__(self, *_: object) -> None:
		self.close()

	def __getattr__(self, name: str) -> _Namespace:
		if name.startswith("_"):
			raise AttributeError(name)
		# A namespace named after a Python keyword is reached with a trailing underscore: `client.import_` is `import`.
		if name.endswith("_") and keyword.iskeyword(name[:-1]):
			name = name[:-1]
		return _Namespace(self, name)

	def __request(self, method: str, params: dict[str, Any]) -> Any:
		self.__next_id += 1
		return HandleSlots.wrap(method, params, self.__exchange(self.__channel, self.__next_id, method, params))

	@staticmethod
	def __exchange(channel: Channel, request_id: int, method: str, params: dict[str, Any]) -> Any:
		request = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
		channel.send_line(json.dumps(request, separators=(",", ":")).encode())
		response = json.loads(channel.read_line())
		error = response.get("error")
		if error is not None:
			raise RpcError.make(error["code"], error["message"], (error.get("data") or {}).get("kind"), method)
		if response.get("id") != request_id:
			raise TransitusError("the server sent a response for another request")
		return response.get("result")

	@staticmethod
	def __token_from_file() -> str:
		path = os.environ.get(TOKEN_FILE_ENV)
		if not path:
			raise NotRunningError(
				f"no token: pass token= or set {TOKEN_FILE_ENV} to a file holding it; a script gets both from the runner, so start it with `transitus-cli run-script` or from the scripts panel"
			)
		if sys.platform != "win32" and os.stat(path).st_mode & (stat.S_IRWXG | stat.S_IRWXO):
			raise TransitusError(f"{path} is readable by other users; make it owner-only (mode 0600)")
		with open(path, encoding="utf-8") as token_file:
			return token_file.read().strip()


# endregion
