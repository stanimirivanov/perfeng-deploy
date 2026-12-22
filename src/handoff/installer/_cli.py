"""Acquire and check a signed disposable checkout in a private local session."""

from collections.abc import Sequence
import argparse
from dataclasses import dataclass
import re
import http.client
from importlib.metadata import version
import os
from pathlib import Path
import stat
import sys

from handoff.canonical_json import encode
from ._checks import need
from handoff._parser import Parser
from handoff.delivery import acquire_approved
from handoff.delivery.checkout import approved_checkout
from handoff.errors import Code, Refused, catalog
from ._preflight import preflight
from ._activation import activate
from ._handoff import retain
from ._worklist import worklist

from ._database import deliver
from ._foundations import foundation
from ._preparation import prepare
from ._migration import READS
from ._run import READS as RUN_READS, review_run

PREPARATION = ("database-roles", "keycloak-database")

FOUNDATIONS = ("deliver-seaweedfs", "sync-postgres", "sync-seaweedfs")

DATABASE = ("deliver-postgres-tls", "deliver-postgres-password")
ACTIVATION = (
    "compare-project",
    "preview-root",
    "create-root",
    "preview-root-sync",
    "sync-root",
)


@dataclass(frozen=True)
class Route:
    """Describe one installed dispatch without opening the session or running it."""

    operation: str
    effect: str
    arguments: tuple[str, ...]
    recovery: tuple[str, ...] = ()

    @classmethod
    def parse(cls, argv: Sequence[str]) -> "Route":
        """Resolve the installed parser and typed operands without dispatch."""
        return _parse(argv)[1]


def _path(value: str) -> Path:
    path = Path(value)
    need(
        path.is_absolute()
        and ".." not in path.parts
        and re.fullmatch(r"/[\w./-]+", value),
        "Operations: bind a single absolute session or kubeconfig path",
    )
    return path


def _parse(argv: Sequence[str] | None) -> tuple[argparse.Namespace, Route]:
    args = _parser().parse_args(argv)
    if (
        args.command
        in PREPARATION + FOUNDATIONS + DATABASE + ACTIVATION + READS + RUN_READS
    ):
        return args, _transition_route(args.command)
    if args.command == "acquire-approved":
        need(
            re.fullmatch("sha256:[0-9a-f]{64}", args.digest),
            "Operations: bind the approved descriptor digest",
        )
        route = Route(
            "acquire-approved",
            "local-write",
            ("record", "digest", "--anonymous"),
            ("tests.test_installer_wheel::test_clean_wheel_book",),
        )
    elif args.stage is not None:
        route = Route("stage-inputs", "read", ("record", "--stage", "stage"))
    elif args.fresh_target is not None:
        need(
            re.fullmatch("perfeng/[a-z0-9-]+-disposable", args.fresh_target),
            "Infrastructure: select a disposable perfeng target",
        )
        route = Route("vacancy", "read", ("record", "--fresh-target", "target"))
    elif args.image_reader:
        route = Route("image-reader", "read", ("record", "--image-reader"))
    elif args.cold_worker:
        route = Route("cold-worker", "read", ("record", "--cold-worker"))
    elif args.live_writer is not None:
        route = Route(
            "workload-access", "read", ("record", "--live-writer", "kubeconfig")
        )
    else:
        route = Route("retained-release", "read", ("record",))
    return args, route


def _transition_route(command: str) -> Route:
    if command in PREPARATION + FOUNDATIONS:
        suite = (
            "preparation.test_installed"
            if command in PREPARATION
            else "inputs.test_foundations"
        )
        return Route(
            command,
            "target-write",
            ("record",),
            (f"tests.{suite}::test_resume[{command}-selection]",),
        )
    if command in DATABASE:
        item = command.rsplit("-", 1)[1]
        return Route(
            command,
            "target-write",
            ("record",),
            (
                f"tests.inputs.test_database::test_database_resume[lost-database-{item}]",
            ),
        )
    if command in {"create-root", "sync-root"}:
        return Route(
            command,
            "target-write",
            ("record",),
            ("tests.activation.test_installed::test_recover_activation[approved]",),
        )
    return Route(command, "read", ("record",))


def _parser() -> Parser:
    root = Parser(prog="perfeng-install", allow_abbrev=False, description=__doc__)
    root.add_argument("--version", action="version", version=version("perfeng-handoff"))
    commands = root.add_subparsers(dest="command", required=True)
    acquire = commands.add_parser("acquire-approved", allow_abbrev=False)
    acquire.add_argument("session", type=_path)
    acquire.add_argument("digest")
    acquire.add_argument("--anonymous", action="store_true", required=True)
    check = commands.add_parser("preflight", allow_abbrev=False)
    check.add_argument("session", type=_path)
    mode = check.add_mutually_exclusive_group()
    mode.add_argument("--stage")
    mode.add_argument("--image-reader", action="store_true")
    mode.add_argument("--cold-worker", action="store_true")
    mode.add_argument("--fresh-target")
    mode.add_argument("--live-writer", type=_path)
    for command in (
        ACTIVATION + DATABASE + FOUNDATIONS + PREPARATION + READS + RUN_READS
    ):
        commands.add_parser(command, allow_abbrev=False).add_argument(
            "session", type=_path
        )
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


def _probe(args: argparse.Namespace, phase: str) -> object:
    result = preflight(
        args.session,
        checkpoint=phase,
        target=args.fresh_target,
        writer=args.live_writer,
        reader=args.session / "enrollment/control-plane-image-reader",
    )
    if phase in ("vacancy", "image-reader"):
        retain(args.session / (phase + ".json"), result)
    return result


def _foundation(session: Path, operation: str) -> object:
    # Keep defects distinct from operator refusals without printing private details.
    try:
        return foundation(session, operation)
    except Refused:
        raise
    except (TypeError, AttributeError, LookupError, ValueError) as exc:
        raise Refused(
            "internal foundation failure", code=Code.FOUNDATION_INTERNAL
        ) from exc


def main(argv: Sequence[str] | None = None) -> int:
    """Acquire, inspect or execute one reviewed checkout transition."""
    phase = "arguments"
    try:
        args, route = _parse(argv)
        phase = route.operation
        _session(args.session)
        if route.operation == "stage-inputs":
            report = worklist(args.session, args.stage)
            sys.stdout.buffer.write(encode(report) + b"\n")
            return 0 if report["eligible"] else 1
        if route.operation in RUN_READS:
            result: object = review_run(args.session, route.operation)
        elif route.operation in PREPARATION + READS:
            result = prepare(args.session, route.operation)
        elif route.operation in FOUNDATIONS:
            result = _foundation(args.session, route.operation)
        elif route.operation in DATABASE:
            result = deliver(args.session, route.operation.rsplit("-", 1)[1])
        elif route.operation in ACTIVATION:
            result = activate(args.session, route.operation)
        elif route.operation == "acquire-approved":
            result = _acquire(args.session, args.digest)
        else:
            result = _probe(args, phase)
    except Refused as exc:
        owner = (
            "Infrastructure"
            if phase in ("image-reader", "cold-worker", "workload-access", "vacancy")
            else "Operations"
        )
        sys.stderr.write(
            f"perfeng-install {phase} refused [{exc.code}]: {exc}. {catalog()[exc.code]} {owner}: resolve before proceeding.\n"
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
