"""Retain the tested installer and mechanism register beside a verified descriptor."""

import argparse
from pathlib import Path

from handoff.canonical_json import parse_json
from ._stage import stage_installer

__all__ = ["stage_installer"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("descriptor")
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    stage_installer(
        args.source,
        args.output,
        descriptor=args.descriptor,
        evidence=parse_json(args.evidence.read_bytes()),
    )
