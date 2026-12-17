"""Bound read-only tool probes and suppress private diagnostics."""

import os
import subprocess  # noqa: S404 -- bounded fixed tool probes
from handoff.canonical_json import parse_json
from handoff._validation import mapping, required_text
from handoff.errors import Refused, Code
from ._access import Connection


def call(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    """Execute a bounded probe with only explicit tool settings."""
    return subprocess.run(  # noqa: S603 -- fixed probes
        args,
        env={
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": "/nonexistent",
            "LANG": "C",
        },
        capture_output=True,
        timeout=90,
    )


def observe(connection: Connection, *args: str, fields: tuple[str, ...]) -> str:
    """Return one required string from a named read."""
    reply = call([*connection.command(), *args, "-o", "json"])
    if reply.returncode:
        raise Refused("could not verify writer or registered input", code=Code.ACCESS)
    value: object = parse_json(reply.stdout)
    for field in fields:
        value = mapping(value, field).get(field)
    return required_text(value, fields[-1])
