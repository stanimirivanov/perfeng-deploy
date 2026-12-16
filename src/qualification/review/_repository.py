"""Resolve local and Actions reviews against immutable Git inputs."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess  # noqa: S404 -- bounded Git plumbing
from handoff.errors import Refused
from ._inventory import Inventory

TABLE = Path("docs/deployment-mechanisms.csv")


@dataclass(frozen=True)
class Request:
    """The declaration and revisions selected by the caller."""

    body: str
    base: str
    head: str


@dataclass(frozen=True)
class Comparison:
    """The actual merge base, validated inputs and changed paths."""

    common: str
    previous: Inventory
    current: Inventory
    paths: set[str]


def declaration_input(path: Path, base: str | None) -> Request:
    """Read the saved body and base ref or the immutable Actions event pair."""
    text = path.read_text(encoding="utf-8")
    head = git("rev-parse", "HEAD").strip()
    if base is not None:
        return Request(text, base, head)
    try:
        payload = json.loads(text)
    except ValueError:
        raise Refused("event contains invalid JSON") from None
    if not isinstance(payload, dict) or not isinstance(
        payload.get("pull_request"), dict
    ):
        raise Refused("event must contain pull_request.body")
    pr = payload["pull_request"]
    body = pr.get("body")
    if body is not None and not isinstance(body, str):
        raise Refused("event pull_request.body must be text")
    try:
        base_sha, head_sha = (pr[key]["sha"] for key in ("base", "head"))
    except (KeyError, TypeError):
        raise Refused("event must contain pull_request base and head SHAs") from None
    if (
        head_sha != head
        or not isinstance(base_sha, str)
        or not re.fullmatch(r"[a-f0-9]{40}", base_sha)
    ):
        raise Refused("event base or checked-out PR head does not match")
    return Request(body or "", base_sha, head)


def git(*args: str) -> str:
    return subprocess.run(  # noqa: S603 -- direct Git arguments
        ["git", *args],  # noqa: S607 -- staged Git
        env={"PATH": os.environ.get("PATH", os.defpath), "LANG": "C.UTF-8"},
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    ).stdout


def compare_inventory(base: str, head: str) -> Comparison:
    base = git(
        "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"
    ).strip()
    common = git("merge-base", base, head).strip()
    paths = set(
        git("diff", "--no-renames", "--name-only", "-z", common, head).split("\0")
    )
    return Comparison(
        common,
        Inventory.parse(git("show", f"{common}:{TABLE}")),
        Inventory.parse(git("show", f"{head}:{TABLE}")),
        paths,
    )
