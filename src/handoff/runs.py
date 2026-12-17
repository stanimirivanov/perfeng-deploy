"""Persist one Run Management v1 idempotency key and its original acceptance."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
import time
from typing import Any
from uuid import uuid4

from .canonical_json import encode, parse_json
from .delivery.checkout import ApprovedCheckout
from .errors import Refused
from ._validation import require_access as need, required_text

__all__ = ["Attempt", "locked_session", "selected_request"]
type Document = dict[str, Any]


@contextmanager
def locked_session(session: Path) -> Generator[None]:
    """Serialize review, initial intent, replay and acceptance across processes."""
    parent = os.open(session, os.O_DIRECTORY)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX)
        yield
    finally:
        os.close(parent)


def selected_request(approved: ApprovedCheckout) -> Document:
    """Derive the Run and exact policy digest from the approved retained graph."""
    objects = [parse_json(raw) for raw in approved.members.values()]
    (config,) = [
        o["data"]
        for o in objects
        if o["kind"] == "ConfigMap" and "registry.json" in o.get("data", {})
    ]
    (entry,) = parse_json(config["registry.json"].encode())["entries"]
    need(
        entry["policy"] == "policies/checkout-smoke.json",
        "restore the approved checkout baseline",
    )
    policy = config["policies--checkout-smoke.json"].encode()
    meta = parse_json(policy)["metadata"]
    (sut,) = [
        a for a in approved.index["applications"] if a["name"].endswith("-sample-sut")
    ]
    (image,) = entry["candidateImages"]
    request = dict(
        testSuite=entry["testId"],
        catalogue=entry["catalogue"],
        profile=entry["profile"],
        candidate=dict(gitSha=sut["revision"], image=image),
        environment={k: entry["environment"][k] for k in ("id", "version", "sha256")},
        policy=dict(
            id=meta["name"],
            version=meta["version"],
            sha256=hashlib.sha256(policy).hexdigest(),
        ),
    )
    return request


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _save(path: Path, obj: Document) -> None:
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(encode(obj))
            stream.flush()
            os.fsync(stream.fileno())
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)
    _sync(path.parent)


def _run_id(value: object) -> str:
    if isinstance(value, str) and re.fullmatch(
        r"perf-[0-9]{8}-[0-9]{6}-[0-9a-f]{8}", value
    ):
        return value
    raise Refused("invalid accepted Run ID; reconcile the original session")


@dataclass(frozen=True)
class Attempt:
    """One locked directory and its original persistent request."""

    state: Path
    saved: Document

    @property
    def digest(self) -> str:
        """Identify the exact private intent referenced by a receipt."""
        return hashlib.sha256(encode(self.saved)).hexdigest()

    @property
    def receipt(self) -> Path:
        """Locate the original acceptance in the same attempt."""
        return self.state / "accepted.json"

    def accepted_id(self) -> str:
        """Refuse an acceptance for a different intent."""
        accepted = parse_json(self.receipt.read_bytes())
        need(
            accepted["intent"] == self.digest,
            "accepted Run differs from intent; inspect the original session",
        )
        return _run_id(accepted["runId"])

    @classmethod
    def start(cls, session: Path, binding: Document) -> "Attempt":
        """Persist the principal, key and reviewed request before the first send."""
        state = session / "ci-run"
        state.mkdir(mode=0o700)
        _sync(session)
        saved = dict(
            binding=binding, created=int(time.time()), key="checkout-" + uuid4().hex
        )
        _save(state / "intent.json", saved)
        return cls(state, saved)

    @classmethod
    def resume(cls, session: Path) -> "Attempt":
        """Read an existing intent without creating a replacement."""
        state = session / "ci-run"
        path = state / "intent.json"
        need(
            not state.is_symlink() and path.is_file() and not path.is_symlink(),
            "Run intent unavailable; recover the original session",
        )
        saved = parse_json(path.read_bytes())
        need(
            type(saved["created"]) is int
            and isinstance(saved["key"], str)
            and re.fullmatch("checkout-[0-9a-f]{32}", saved["key"]),
            "invalid Run attempt; inspect the original session",
        )
        required_text(saved["binding"]["subject"], "original Run principal")
        return cls(state, saved)

    def completed(self, selection: Document) -> str | None:
        """Check the current release, target and key before any replay."""
        bound = self.saved["binding"]
        need(
            encode(bound) == encode(dict(selection, subject=bound["subject"])),
            "saved Run release, target, Gateway, CI key or request differs. Inspect original session",
        )
        need(not self.receipt.is_symlink(), "restore the original Run receipt")
        return self.accepted_id() if self.receipt.exists() else None

    def exchange(
        self, subject: str, send: Callable[[str, bytes], tuple[int, bytes]]
    ) -> str:
        """Apply the Run API replay contract under the caller's lock and authority."""
        bound = self.saved["binding"]
        need(
            subject == bound["subject"],
            "saved Run principal differs. Restore the original CI identity",
        )
        need(not self.receipt.is_symlink(), "restore the original Run receipt")
        if self.receipt.exists():
            return self.accepted_id()
        status, raw = send(self._replay_key(), encode(bound["request"]))
        need(
            status == 201, f"Run submission returned HTTP {status}. Retain the attempt"
        )
        return self._accept(raw)

    def _replay_key(self) -> str:
        """Return the same key only inside the server's minimum retention period."""
        age = time.time() - self.saved["created"]
        need(
            0 <= age < 86400 - 60,
            "Run replay window closed; inspect the original binding",
        )
        return required_text(self.saved["key"], "Run key")

    def _accept(self, raw: bytes) -> str:
        """Commit only a matching acceptance, never overwrite a prior receipt."""
        accepted = parse_json(raw)
        need(
            encode(accepted["request"]) == encode(self.saved["binding"]["request"]),
            "accepted Run request differs",
        )
        run_id = _run_id(accepted["id"])
        need(
            not self.receipt.exists() and not self.receipt.is_symlink(),
            "inspect the original Run receipt",
        )
        _save(self.receipt, dict(runId=run_id, intent=self.digest))
        return run_id
