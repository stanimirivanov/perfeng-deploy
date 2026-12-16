"""Keep the checkout rehearsal's preflight entry point on the shared probes."""

import argparse
import sys

from handoff.canonical_json import encode
from handoff.installer import preflight as check


def preflight(args: argparse.Namespace) -> None:
    """Report the read-only result for existing rehearsal callers."""
    sys.stdout.buffer.write(
        encode(check(args.session, target=args.fresh_target, writer=args.live_writer))
        + b"\n"
    )
