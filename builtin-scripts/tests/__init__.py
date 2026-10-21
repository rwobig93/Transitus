"""Tests of the built-in sysadmin scripts and their helper package; unittest discovery runs them with
`python -m unittest discover -s builtin-scripts/tests -t builtin-scripts` (scripts/builtin-scripts-tests.sh)."""

# region Imports

# Python native packages
import sys
from pathlib import Path

# endregion

# region Globals

# The helper package and the `transitus` client it imports, when PYTHONPATH does not already name them.
_ROOT = Path(__file__).resolve().parents[1]
for _path in (_ROOT / "lib", _ROOT.parent / "examples" / "python"):
	if str(_path) not in sys.path:
		sys.path.insert(0, str(_path))

# endregion
