"""Client for the local Transitus automation API (JSON-RPC over a per-user named pipe or Unix socket)."""

# region Imports

# Local packages
from ._default import Api, Broadcast, ButtonBars, Export, Folders, Import, Profiles, Run, Secrets, Sessions, Tabs, Vault
from .client import ENDPOINT_ENV, TOKEN_FILE_ENV, TransitusClient
from .dialogs import ChecklistResult, ChoiceResult, ConfirmResult, DialogResult, Field, FieldType, FormResult, Option, Outcome, TextResult, Ui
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
	"Api",
	"Broadcast",
	"ButtonBars",
	"CancelledError",
	"ChecklistResult",
	"ChoiceResult",
	"ConfirmResult",
	"ConnectionClosedError",
	"DialogResult",
	"ErrorKind",
	"Export",
	"Field",
	"FieldType",
	"Folders",
	"FormResult",
	"Import",
	"NotFoundError",
	"NotRunningError",
	"Option",
	"Outcome",
	"PermissionDeniedError",
	"Profiles",
	"RpcError",
	"RpcTimeoutError",
	"Run",
	"SecretHandle",
	"Secrets",
	"Sessions",
	"TabBusyError",
	"TabGoneError",
	"TabNotBoundError",
	"TabOutOfScopeError",
	"Tabs",
	"TextResult",
	"TransitusClient",
	"TransitusError",
	"Ui",
	"UnknownMethodError",
	"UntrustedServerError",
	"Vault",
]
