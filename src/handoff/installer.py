"""Acquire and check a signed disposable checkout in a private local session."""

from collections.abc import Sequence
import http.client
from importlib.metadata import version
import os
from pathlib import Path
import stat
import sys

from .canonical_json import encode
from .checkout_access import Hold, need
from .cli import Parser
from .delivery import acquire_approved
from .delivery.checkout import approved_checkout
from .errors import Refused
from .preflight import preflight


__all__ = ["main"]


def _parser() -> Parser:
    root = Parser(prog="perfeng-install", allow_abbrev=False, description=__doc__)
    root.add_argument("--version", action="version", version=version("perfeng-handoff"))
    commands = root.add_subparsers(dest="command", required=True)
    acquire = commands.add_parser("acquire-approved", allow_abbrev=False)
    acquire.add_argument("session", type=Path)
    acquire.add_argument("digest")
    acquire.add_argument("--anonymous", action="store_true", required=True)
    check = commands.add_parser("preflight", allow_abbrev=False)
    check.add_argument("session", type=Path)
    mode = check.add_mutually_exclusive_group()
    mode.add_argument("--fresh-target")
    mode.add_argument("--live-writer", type=Path)
    return root


def _session(path: Path) -> None:
    info = path.lstat() if path.exists() else None
    need(
        info
        and stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_mode & 0o777 == 0o700,
        "Operations: select your existing private session directory with mode 0700",
    )
    need(
        not (path / "anonymous").is_symlink(),
        "Operations: restore the original private acquisition directory",
    )


def _acquire(session: Path, digest: str) -> dict[str, str]:
    enrollment, output = session / "enrollment", session / "anonymous"
    if output.exists():
        approval = approved_checkout(output, digest, enrollment).approval
        return {"descriptor": approval.descriptor, "bundle": approval.bundle}
    return acquire_approved(enrollment, digest, output, None)


def main(argv: Sequence[str] | None = None) -> int:
    """Expose just anonymous acquisition and read-only preflight."""
    try:
        args = _parser().parse_args(argv)
        _session(args.session)
        if args.command == "acquire-approved":
            result = _acquire(args.session, args.digest)
        else:
            result = preflight(args, check_reader=True)
    except Hold as exc:
        sys.stderr.write(
            f"perfeng-install refused: {exc}. Retry after the owner resolves it.\n"
        )
        return 1
    except Refused as exc:
        sys.stderr.write(
            f"perfeng-install refused: {exc}. Operations: restore the approved inputs "
            "or public checkout access and repeat the same command.\n"
        )
        return 1
    except (OSError, http.client.HTTPException):
        sys.stderr.write(
            "perfeng-install refused: Operations: check private session access and public "
            "checkout connectivity, then repeat the same command.\n"
        )
        return 1
    sys.stdout.buffer.write(encode(result) + b"\n")
    return 0
