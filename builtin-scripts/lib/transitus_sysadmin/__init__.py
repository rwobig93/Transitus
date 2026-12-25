"""Shared layer of the built-in sysadmin scripts: command construction, validation, privilege, tab checks and the
probe, plan, dry-run, confirm, apply, verify, summary flow. Scripts only describe their task."""

# region Imports

# Local packages
from .batch import BatchedReads, BatchOutput, BatchRead, ToolCheck
from .command import Command, PrivilegeMode
from .errors import ApiVersionError, CancelledError, RefusedError, StepFailedError, SysadminError, TimeLimitError, ValidationError
from .facts import DistroFamily, HostFacts, HostProbe, PackageManager, TabFacts
from .formatting import Redactor, SizeFormatter, SizeParser, Table
from .output import tail
from .params import Params, ParamSet, ParamSpec, ParamType
from .plan import Plan, Step, StepResult, StepStatus
from .privilege import Privilege
from .protocols import RESULT_LIMITS, Choice, CommandResult, NullReporter, Remote, Reporter, ResultLimits, ResultRow, ResultSection, ResultStatus, RunResult, SecretRef, Ui
from .task import ExitCode, Outcome, RunReport, SysadminRunner, SysadminTask, TaskContext
from .validators import ValidatorKind, Validators

# endregion

# region Globals

API_VERSION = 1
# Versions a script may ask for; after a bump the previous one stays here for one release.
SUPPORTED_API_VERSIONS = frozenset({1})

# endregion


# region Functions


def require_api(version: int) -> None:
	"""Fails with a clear message when a script was written for a helper API this package does not provide."""
	if version not in SUPPORTED_API_VERSIONS:
		supported = ", ".join(str(supported_version) for supported_version in sorted(SUPPORTED_API_VERSIONS))
		raise ApiVersionError(f"this script needs transitus_sysadmin API {version}, but the installed helper provides {supported}; update Transitus or the script")


# endregion

__all__ = [
	"API_VERSION",
	"RESULT_LIMITS",
	"SUPPORTED_API_VERSIONS",
	"ApiVersionError",
	"BatchOutput",
	"BatchRead",
	"BatchedReads",
	"CancelledError",
	"Choice",
	"Command",
	"CommandResult",
	"DistroFamily",
	"ExitCode",
	"HostFacts",
	"HostProbe",
	"NullReporter",
	"Outcome",
	"PackageManager",
	"ParamSet",
	"ParamSpec",
	"ParamType",
	"Params",
	"Plan",
	"Privilege",
	"PrivilegeMode",
	"Redactor",
	"RefusedError",
	"Remote",
	"Reporter",
	"ResultLimits",
	"ResultRow",
	"ResultSection",
	"ResultStatus",
	"RunReport",
	"RunResult",
	"SecretRef",
	"SizeFormatter",
	"SizeParser",
	"Step",
	"StepFailedError",
	"StepResult",
	"StepStatus",
	"SysadminError",
	"SysadminRunner",
	"SysadminTask",
	"TabFacts",
	"Table",
	"TaskContext",
	"TimeLimitError",
	"ToolCheck",
	"Ui",
	"ValidationError",
	"ValidatorKind",
	"Validators",
	"require_api",
	"tail",
]
