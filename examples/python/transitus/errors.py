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
	"""The server answered a request with a JSON-RPC error."""

	def __init__(self, code: int, message: str, kind: str | None) -> None:
		super().__init__(f"{message} (code {code})")
		self.code = code
		self.message = message
		# The shared API error kind (`not_found`, `permission_denied`, `timeout`, `tab_out_of_scope`, ...) from `error.data.kind`.
		self.kind = kind


# endregion
