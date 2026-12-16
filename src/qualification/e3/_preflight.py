"""Keep the checkout rehearsal's preflight entry point on the shared probes."""

import argparse
import sys

from handoff.canonical_json import encode
from handoff.preflight import preflight as check


def preflight(args: argparse.Namespace) -> None:
    """Report the read-only result for existing rehearsal callers."""
    sys.stdout.buffer.write(encode(check(args)) + b"\n")
