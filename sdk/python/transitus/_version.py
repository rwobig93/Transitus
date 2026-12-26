# Single source of the package version; pyproject.toml carries the same number and a test keeps them equal.
__version__ = "1.0.0"

# (major, minor) of the automation API the bundled stubs (api.pyi) describe. A script's `require_api(1)` in the built-in script helpers checks
# the major component only; a new minor adds calls and never breaks a script.
API_VERSION = (1, 8)
