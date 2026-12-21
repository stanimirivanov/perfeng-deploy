"""Bound read-only tool probes and suppress private diagnostics."""

import os
import subprocess  # noqa: S404 -- bounded fixed tool probes
from handoff.canonical_json import encode, parse_json
from handoff._validation import mapping, required_text
from handoff.errors import Refused, Code
from ._access import Connection


def call(
    args: list[str], *, data: bytes | None = None
) -> subprocess.CompletedProcess[bytes]:
    """Execute a bounded probe with only explicit tool settings."""
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "HOME": "/nonexistent",
        "LANG": "C",
    }
    if args[0] == "tofu":
        env["CHECKPOINT_DISABLE"] = "1"
    return subprocess.run(  # noqa: S603 -- fixed probes
        args,
        env=env,
        capture_output=True,
        input=data,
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


def authorized(connection: Connection, attributes: dict[str, str]) -> bool | None:
    """Request a non-persisted review. Only an unambiguous answer counts."""
    review = {
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SelfSubjectAccessReview",
        "spec": {"resourceAttributes": attributes},
    }
    path = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
    try:
        reply = call(
            [*connection.command(), "create", "--raw", path, "-f", "-"],
            data=encode(review),
        )
        if reply.returncode:
            return None
        value = parse_json(reply.stdout)
    except (OSError, subprocess.SubprocessError, Refused):
        return None
    if any(value.get(key) != expected for key, expected in review.items()):
        return None
    status = value.get("status")
    if (
        not isinstance(status, dict)
        or status.get("evaluationError", "") != ""
        or not isinstance(status.get("reason", ""), str)
    ):
        return None
    allowed = status.get("allowed")
    denied = status.get("denied", False)
    if (
        not isinstance(allowed, bool)
        or not isinstance(denied, bool)
        or (allowed and denied)
    ):
        return None
    return allowed
