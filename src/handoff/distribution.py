"""Acquire public installer bytes from an independently provisioned Operations environment."""

import argparse
from collections.abc import Sequence
from pathlib import Path
import sys

from handoff.canonical_json import encode
from ._distribution import acquire, selection

__all__ = ["acquire", "selection", "main"]


def main(argv: Sequence[str] | None = None) -> int:
    """Verify the Operations handoff before opening the book or setting up the installer."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("session", type=Path)
    parser.add_argument("descriptor")
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args(argv)
    try:
        result = acquire(
            args.source,
            args.destination,
            enrollment=args.session / "enrollment",
            descriptor=args.descriptor,
        )
    except (ValueError, OSError):
        sys.stderr.write(
            "Operations: installer verification refused. Restore current approval and exact distribution, then retry into a new directory.\n"
        )
        return 1
    sys.stdout.buffer.write(encode(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
