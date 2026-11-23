"""Readers of command output for messages."""

# Local packages
from .validators import TerminalText

__all__ = ["tail"]


def tail(output: str, lines: int = 3, limit: int = 400, *, strip: bool = False) -> str:
	"""The last `lines` non-empty lines (each stripped with `strip`), joined by ` | `, cleaned and cut at `limit` characters; `no output` when empty."""
	kept = [line.strip() if strip else line for line in output.splitlines() if line.strip()][-lines:]
	return TerminalText.clean(" | ".join(kept), limit) or "no output"
