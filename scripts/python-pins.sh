# Tool versions shared by the Python scripts (sourced, not run): scripts/python-client-tests.sh and
# scripts/builtin-scripts-tests.sh. One pin per tool, so the two lanes can never check against different versions.
# Raise a pin only after checking the latest release on PyPI.
MYPY_VERSION="2.4.1"
RUFF_VERSION="0.17.4"
