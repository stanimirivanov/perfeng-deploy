"""Install and inspect an approved checkout without dispatching target changes."""

from ._cli import main
from ._access import Connection, Target
from ._preflight import preflight

__all__ = ["main", "preflight", "Target", "Connection"]
