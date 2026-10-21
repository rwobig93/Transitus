"""Tests of the transitus_sysadmin helper package; unittest discovery runs them with
`python -m unittest discover -s builtin-scripts/tests/core -t builtin-scripts`."""

# region Imports

# Python native packages
import sys
from pathlib import Path

# endregion

# region Globals

# The helper package and the `transitus` client it imports, when PYTHONPATH does not already name them.
_ROOT = Path(__file__).resolve().parents[2]
for _path in (_ROOT / "lib", _ROOT.parent / "examples" / "python"):
	if str(_path) not in sys.path:
		sys.path.insert(0, str(_path))

# endregion
