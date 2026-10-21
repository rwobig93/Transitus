"""Errors of the sysadmin helper; the runner turns each kind into an exit code."""

# region Classes


class SysadminError(Exception):
	"""Base class of every error this package raises."""


class RefusedError(SysadminError):
	"""The run cannot or must not go on (wrong tab, unsupported host, no privilege, bad value); exit code 2."""


class ValidationError(RefusedError):
	"""A value failed its allowlist check, so it never reaches a command."""


class StepFailedError(SysadminError):
	"""A command or a step failed while the run was under way; exit code 1."""


class TimeLimitError(StepFailedError):
	"""A command ran out of its own time or the run's time budget."""


class CancelledError(SysadminError):
	"""The user closed a dialog or declined; nothing more is done; exit code 0."""


class ApiVersionError(SysadminError):
	"""A script needs a helper API version this package does not provide."""


# endregion
