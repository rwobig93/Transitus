"""Client for the local Transitus automation API (JSON-RPC over a per-user named pipe or Unix socket)."""

# region Imports

# Local packages
from .client import ENDPOINT_ENV, TOKEN_FILE_ENV, TransitusClient
from .errors import (
	CancelledError,
	ConnectionClosedError,
	ErrorKind,
	NotFoundError,
	NotRunningError,
	PermissionDeniedError,
	RpcError,
	RpcTimeoutError,
	TabBusyError,
	TabGoneError,
	TabNotBoundError,
	TabOutOfScopeError,
	TransitusError,
	UnknownMethodError,
	UntrustedServerError,
)
from .handles import SecretHandle

# endregion

__all__ = [
	"ENDPOINT_ENV",
	"TOKEN_FILE_ENV",
	"CancelledError",
	"ConnectionClosedError",
	"ErrorKind",
	"NotFoundError",
	"NotRunningError",
	"PermissionDeniedError",
	"RpcError",
	"RpcTimeoutError",
	"SecretHandle",
	"TabBusyError",
	"TabGoneError",
	"TabNotBoundError",
	"TabOutOfScopeError",
	"TransitusClient",
	"TransitusError",
	"UnknownMethodError",
	"UntrustedServerError",
]
