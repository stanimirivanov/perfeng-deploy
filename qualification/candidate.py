"""Build the reviewed synthetic checkout candidate."""

import argparse
import sys
from pathlib import Path

from qualification import build_candidate


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", metavar="OUTPUT", help="new OCI layout directory")
    args = parser.parse_args()
    if not args.output:
        parser.error("OUTPUT must be a non-empty path")
    fixture = Path(__file__).with_name("input.json")
    try:
        descriptor = build_candidate(fixture, Path(args.output))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    sys.stdout.write(descriptor + "\n")
