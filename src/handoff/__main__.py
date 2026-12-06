"""Command adapter for offline publication, verification, comparison and OCI acquisition."""

import argparse
import http.client
import os
import stat
import sys
from pathlib import Path
from collections.abc import Sequence
from typing import NoReturn
import yaml
from . import Refused, acquire, compare, publish, verify
from .canonical_json import encode
from .registry import Registry
from ._deadline import Deadline
from ._pipe import output_pipe
from .errors import catalog


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # Argparse diagnostics can echo arbitrary values from untrusted input.
        raise Refused(
            "invalid acquisition arguments"
            if "acquire-stream" in self.prog
            else "invalid command arguments"
        )


def parser() -> Parser:
    root = Parser(prog="python -m handoff", allow_abbrev=False, description=__doc__)
    root.add_argument("--debug", action="store_true")
    commands = root.add_subparsers(dest="command", required=True)
    pub = commands.add_parser("publish")
    pub.add_argument("--release", required=True)
    pub.add_argument("--sources", required=True, type=Path)
    pub.add_argument("--output", required=True, type=Path)
    for name in ("verify", "compare"):
        sub = commands.add_parser(name)
        sub.add_argument("directory", type=Path)
        sub.add_argument("digest")
        if name == "compare":
            sub.add_argument("new_directory", type=Path)
            sub.add_argument("new_digest")
    stream = commands.add_parser("acquire-stream", allow_abbrev=False)
    stream.add_argument("--descriptor", required=True, action=Once)
    stream.add_argument("--bundle", required=True, action=Once)
    return root


class Once(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error("duplicate argument")
        setattr(namespace, self.dest, values)


def run(options: argparse.Namespace) -> None:
    if options.command == "acquire-stream":
        fd = sys.stdout.fileno()
        if not stat.S_ISFIFO(os.fstat(fd).st_mode):
            raise Refused("pipe output to the encryptor")
        deadline = Deadline()
        with output_pipe(fd, deadline) as output:
            acquire(
                Registry(
                    os.environ.get("GITHUB_ACTOR"),
                    os.environ.get("GH_TOKEN"),
                    deadline=deadline,
                ),
                output,
                options.descriptor,
                options.bundle,
            )
    elif options.command == "publish":
        checkout = Path(__file__).resolve().parents[2]
        repo = (
            checkout
            if (checkout / "release" / "selection.json").exists()
            else Path.cwd()
        )
        identity = publish(
            repo, options.release, options.sources, options.output, os.environ
        )
        sys.stdout.write(identity + "\n")
    elif options.command == "verify":
        sys.stdout.buffer.write(encode(verify(options.directory, options.digest)))
    else:
        sys.stdout.buffer.write(
            encode(
                compare(
                    options.directory,
                    options.digest,
                    options.new_directory,
                    options.new_digest,
                )
            )
        )


def main(argv: Sequence[str]) -> int:
    """Return a process status and report only safe diagnostics at the CLI boundary."""
    args = list(argv)
    offset = int(args[:1] == ["--debug"])
    if args[offset : offset + 1] and args[offset] in {
        "--release",
        "--sources",
        "--output",
    }:
        args.insert(offset, "publish")
    try:
        run(parser().parse_args(args))
    except Refused as exc:
        sys.stderr.write(f"handoff refused: {exc}\n")
        if "--debug" in args:
            cause = type(exc.__cause__).__name__ if exc.__cause__ else "validation"
            sys.stderr.write(f"{exc.code} ({cause}): {catalog()[exc.code]}\n")
        return 1
    except (OSError, http.client.HTTPException, yaml.YAMLError):
        sys.stderr.write("handoff refused: invalid source, path or transport failure\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
