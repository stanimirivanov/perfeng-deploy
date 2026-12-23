"""Stage the tested installer and release-specific review."""

from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Any

from handoff.distribution import selection
from handoff.errors import Refused
from ._inventory import Inventory
from ._report import register_report
from ._repository import TABLE, git


_NAMES = {
    "wheel": "perfeng_handoff-0.2.0-py3-none-any.whl",
    "requirements": "installer-requirements.txt",
    "book": "installer-runbook.md",
}


class EvidenceRefused(Refused):
    """The journey does not attest to this revision and installer."""


def stage_installer(
    source: Path, output: Path, *, descriptor: str, evidence: dict[str, Any]
) -> None:
    """Bind the wheel job's exact tested inputs to this revision and release without signing."""
    revision = git("rev-parse", "HEAD").strip()
    if evidence.get("revision") != revision or evidence.get("baseline") != "passed":
        raise EvidenceRefused("expected passing installer evidence for this revision")
    if {p.name for p in source.iterdir()} != set(_NAMES.values()):
        raise Refused("unexpected installer inputs")
    files = {}
    for name in _NAMES.values():
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise Refused("expected regular tested files")
        files[name] = path.read_bytes()
    actual = {label: sha256(files[name]).hexdigest() for label, name in _NAMES.items()}
    if actual != evidence.get("artifact_sha256"):
        raise EvidenceRefused("tested installer bytes changed")
    register = Inventory.parse(git("show", f"HEAD:{TABLE}"))
    today = datetime.now(UTC).date()
    register.check_scope("ci-uv-bootstrap,installer-distribution", today)
    files["mechanism-review.md"] = (
        f"# Release {descriptor}\n\nDeploy revision {revision}\n\nBootstrap expiry check passed for ci-uv-bootstrap and installer-distribution. Review the full register below. No release authority.\n\n"
        + register_report(register, today)
    ).encode()
    files["installer-selection.json"] = selection(
        files, descriptor=descriptor, revision=revision
    )
    output.mkdir(mode=0o700)
    for name, raw in files.items():
        (output / name).write_bytes(raw)
