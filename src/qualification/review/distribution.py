"""Retain the tested installer and mechanism register beside a verified descriptor."""

import argparse
from pathlib import Path

from handoff.canonical_json import parse_json
from handoff.errors import Refused
from ._stage import EvidenceRefused, stage_installer

__all__ = ["stage_installer"]


_REMEDY = (
    "Installer staging refused. Restore the passing offline-journey.json "
    "and tested installer inputs from the same workflow run, then retry.\n"
)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("descriptor")
    parser.add_argument("evidence", type=Path)
    args = parser.parse_args()
    try:
        evidence = parse_json(args.evidence.read_bytes())
    except (OSError, Refused):
        parser.exit(1, _REMEDY)
    try:
        stage_installer(
            args.source, args.output, descriptor=args.descriptor, evidence=evidence
        )
    except EvidenceRefused:
        parser.exit(1, _REMEDY)
