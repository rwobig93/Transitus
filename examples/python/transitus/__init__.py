"""Client for the local Transitus automation API (JSON-RPC over a per-user named pipe or Unix socket)."""

# region Imports

# Local packages
from .client import ENDPOINT_ENV, TOKEN_FILE_ENV, TransitusClient
from .errors import ConnectionClosedError, NotRunningError, RpcError, TransitusError, UntrustedServerError
from .handles import SecretHandle

# endregion

__all__ = [
	"ENDPOINT_ENV",
	"TOKEN_FILE_ENV",
	"ConnectionClosedError",
	"NotRunningError",
	"RpcError",
	"SecretHandle",
	"TransitusClient",
	"TransitusError",
	"UntrustedServerError",
]
