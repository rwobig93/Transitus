# region Imports

# Python native packages
from enum import StrEnum
from typing import Self

# Local packages
from ._suggest import ApiNames

# endregion


# region Enums


class ErrorKind(StrEnum):
	"""The shared API error kinds (`error.data.kind`); compares equal to the raw string, so `error.kind == "not_found"` works."""

	INVALID_REQUEST = "invalid_request"
	UNKNOWN_METHOD = "unknown_method"
	NOT_FOUND = "not_found"
	PERMISSION_DENIED = "permission_denied"
	TIMEOUT = "timeout"
	CANCELLED = "cancelled"
	RESOURCE_LIMIT = "resource_limit"
	UNAVAILABLE = "unavailable"
	STORAGE = "storage"
	SCRIPT = "script"
	TAB_NOT_BOUND = "tab_not_bound"
	TAB_OUT_OF_SCOPE = "tab_out_of_scope"
	TAB_GONE = "tab_gone"
	TAB_BUSY = "tab_busy"
	# A kind a newer server sends that this package does not list; `RpcError.raw_kind` keeps the server's text.
	UNKNOWN = "unknown"

	@classmethod
	def _missing_(cls, value: object) -> Self:
		return cls.UNKNOWN


# endregion


# region Classes


class TransitusError(Exception):
	"""Base class of every error this package raises."""


class NotRunningError(TransitusError):
	"""No Transitus instance serves the local API at the endpoint."""


class UntrustedServerError(TransitusError):
	"""The endpoint is not provably served by the current user, so no token is sent to it."""


class ConnectionClosedError(TransitusError):
	"""The server closed the connection, for example after rejecting the token."""


class RpcError(TransitusError):
	"""The server answered a request with a JSON-RPC error; the subclasses below stand for the kinds a script usually handles."""

	def __init__(self, code: int, message: str, kind: str | None) -> None:
		super().__init__(f"{message} (code {code})")
		self.code = code
		self.message = message
		# The shared API error kind from `error.data.kind`; `None` when the server sent none.
		self.kind = ErrorKind(kind) if kind is not None else None
		self.raw_kind = kind

	@staticmethod
	def make(code: int, message: str, kind: str | None, method: str | None = None) -> "RpcError":
		"""The most specific error class for `kind`; a kind without a class gives a plain `RpcError`."""
		error_class = ERROR_CLASSES.get(ErrorKind(kind), RpcError) if kind is not None else RpcError
		if error_class is UnknownMethodError and method is not None:
			suggestion = ApiNames.suggest(method)
			if suggestion is not None:
				message = f"{message}; did you mean `{suggestion}`?"
		return error_class(code, message, kind)


class NotFoundError(RpcError):
	"""The session, folder, profile or other item asked for does not exist."""


class PermissionDeniedError(RpcError):
	"""The token lacks the scope the call needs, or the call is not allowed."""


class CancelledError(RpcError):
	"""The call was cancelled before it finished."""


class RpcTimeoutError(RpcError):
	"""The call ran out of time on the server; named apart from the builtin `TimeoutError`."""


class UnknownMethodError(RpcError):
	"""The server has no such method; the message names the closest one when there is one."""


class TabOutOfScopeError(RpcError):
	"""The token is bound to another tab, or lacks the scope to reach this one."""


class TabNotBoundError(RpcError):
	"""The call needs a tab and the token is bound to none."""


class TabGoneError(RpcError):
	"""The tab was closed."""


class TabBusyError(RpcError):
	"""Another command still runs in the tab."""


# endregion

# region Globals

ERROR_CLASSES: dict[ErrorKind, type[RpcError]] = {
	ErrorKind.NOT_FOUND: NotFoundError,
	ErrorKind.PERMISSION_DENIED: PermissionDeniedError,
	ErrorKind.CANCELLED: CancelledError,
	ErrorKind.TIMEOUT: RpcTimeoutError,
	ErrorKind.UNKNOWN_METHOD: UnknownMethodError,
	ErrorKind.TAB_OUT_OF_SCOPE: TabOutOfScopeError,
	ErrorKind.TAB_NOT_BOUND: TabNotBoundError,
	ErrorKind.TAB_GONE: TabGoneError,
	ErrorKind.TAB_BUSY: TabBusyError,
}

# endregion
