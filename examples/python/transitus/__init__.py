"""Client for the local Transitus automation API (JSON-RPC over a per-user named pipe or Unix socket)."""

# region Imports

# Local packages
from .client import ENDPOINT_ENV, TOKEN_FILE_ENV, TransitusClient
from .errors import ConnectionClosedError, NotRunningError, RpcError, TransitusError, UntrustedServerError

# endregion

__all__ = [
	"ENDPOINT_ENV",
	"TOKEN_FILE_ENV",
	"ConnectionClosedError",
	"NotRunningError",
	"RpcError",
	"TransitusClient",
	"TransitusError",
	"UntrustedServerError",
]
