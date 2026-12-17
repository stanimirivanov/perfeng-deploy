"""Dispatch an approved pair and fetch only the artifact of the recorded run."""

import hashlib
import os
import re
import selectors
import shutil
import stat
import subprocess  # noqa: S404 -- gh CLI uses the enrolled user's Actions session
import tempfile
import zipfile
from pathlib import Path
from typing import IO, Any, BinaryIO

from handoff._deadline import Deadline
from handoff._validation import require
from handoff.canonical_json import encode, parse_json
from handoff.errors import Refused
from handoff.trust import Approval, resolve_approval
from ._handoff import verify_handoff
from ._public import acquire_public

_REPO = "stanimirivanov/perfeng-deploy"
_BASE = f"repos/{_REPO}/actions"
_WORKFLOW = ".github/workflows/acquire.yml"
_LIMIT = (512 + 2) << 20


def _gh(
    args: list[str],
    output: BinaryIO | int = subprocess.PIPE,
    payload: bytes | None = None,
) -> bytes:
    try:
        process = subprocess.run(  # noqa: S603 -- gh is the installed operator CLI
            ["gh", *args],  # noqa: S607 -- operator-installed CLI
            input=payload,
            stdout=output,
            stderr=subprocess.DEVNULL,
            timeout=1000,
            check=True,
        )
        return process.stdout or b""
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(
            "Actions request failed; inspect the recorded run before retry"
        ) from exc


def _api(path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    args = [
        "api",
        "--hostname",
        "github.com",
        "-H",
        "X-GitHub-Api-Version: 2026-03-10",
        path,
    ]
    if payload is not None:
        args += ["--method", "POST", "--input", "-"]
    return parse_json(_gh(args, payload=encode(payload) if payload else None))


def _number(value: object) -> int:
    if type(value) is not int or value < 1:
        raise Refused("invalid Actions identity")
    return value


def _dispatch(approval: Approval) -> int:
    run = _api(
        f"{_BASE}/workflows/acquire.yml/dispatches",
        {
            "ref": "main",
            "inputs": {
                "descriptor_ref": approval.descriptor,
                "bundle_ref": approval.bundle,
            },
        },
    )
    return _number(run.get("workflow_run_id"))


def _run(run: int, revision: str, attempt: int) -> None:
    data = _api(f"{_BASE}/runs/{run}/attempts/{attempt}")
    require(
        data.get("id") == run
        and data.get("head_sha") == revision
        and data.get("path") == _WORKFLOW
        and data.get("head_branch") == "main"
        and data.get("event") == "workflow_dispatch"
        and data.get("status") == "completed"
        and data.get("conclusion") == "success",
        "unexpected acquisition run or revision",
    )
    require(_number(data.get("run_attempt")) == attempt, "wrong workflow attempt")


def _artifact(run: int, attempt: int) -> dict[str, Any]:
    data = _api(f"{_BASE}/runs/{run}/artifacts?name=handoff-{attempt}&per_page=2")
    records = data.get("artifacts")
    if (
        data.get("total_count") != 1
        or not isinstance(records, list)
        or len(records) != 1
    ):
        raise Refused("expected one successful attempt artifact")
    item = records[0]
    require(
        isinstance(item, dict)
        and item.get("name") == f"handoff-{attempt}"
        and item.get("expired") is False
        and isinstance(item.get("workflow_run"), dict)
        and item["workflow_run"].get("id") == run,
        "wrong or expired artifact",
    )
    _number(item.get("id"))
    require(_number(item.get("size_in_bytes")) <= _LIMIT, "oversize artifact")
    return dict(item)


def _copy_response(
    source: IO[bytes], dest: BinaryIO, size: int, deadline: Deadline
) -> str:
    remaining = size
    sha = hashlib.sha256()
    with selectors.DefaultSelector() as selector:
        selector.register(source, selectors.EVENT_READ)
        while True:
            require(
                selector.select(deadline.remaining()), "workflow download timed out"
            )
            chunk = os.read(source.fileno(), min(65536, remaining + 1))
            if not chunk:
                break
            require(len(chunk) <= remaining, "workflow download exceeds declared size")
            dest.write(chunk)
            sha.update(chunk)
            remaining -= len(chunk)
    require(remaining == 0, "incomplete workflow download")
    return "sha256:" + sha.hexdigest()


def _download_zip(record: dict[str, Any], zipped: Path) -> None:
    deadline = Deadline(seconds=1000)
    args = [
        "gh",
        "api",
        "--hostname",
        "github.com",
        f"{_BASE}/artifacts/{record['id']}/zip",
    ]  # noqa: S607 -- operator-installed CLI
    try:
        with (
            zipped.open("xb") as dest,
            subprocess.Popen(  # noqa: S603 -- arguments are fixed except verified integer ID
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            ) as process,
        ):
            try:
                assert process.stdout is not None  # noqa: S101 -- PIPE requested above
                digest = _copy_response(
                    process.stdout, dest, record["size_in_bytes"], deadline
                )
                require(
                    process.wait(timeout=deadline.remaining()) == 0,
                    "Actions download failed",
                )
                require(digest == record.get("digest"), "artifact checksum mismatch")
            finally:
                if process.poll() is None:
                    process.kill()
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused("Actions download failed") from exc


def _download(record: dict[str, Any], directory: Path) -> Path:
    zipped = directory / "download.zip"
    _download_zip(record, zipped)
    ciphertext = directory / "handoff.age"
    try:
        with zipfile.ZipFile(zipped) as archive:
            entries = archive.infolist()
            require(
                len(entries) == 1
                and entries[0].filename == "handoff.age"
                and entries[0].file_size <= _LIMIT
                and not stat.S_ISLNK(entries[0].external_attr >> 16),
                "unexpected workflow archive",
            )
            with archive.open(entries[0]) as stream, ciphertext.open("xb") as dest:
                shutil.copyfileobj(stream, dest)
    except (ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        if isinstance(exc, Refused):
            raise
        raise Refused("invalid workflow archive") from exc
    zipped.unlink()
    return ciphertext


def _select_run(
    approval: Approval, revision: str, pending: Path, attempt: int | None
) -> tuple[int, int]:
    selection = {
        "descriptor": approval.descriptor,
        "bundle": approval.bundle,
        "revision": revision,
    }
    if attempt is not None:
        saved = parse_json(pending.read_bytes())
        run = _number(saved.pop("run", None))
        require(saved == selection, "pending dispatch differs from selected release")
        _run(run, revision, _number(attempt))
        return run, attempt
    head = _api(f"repos/{_REPO}/git/ref/heads/main")
    require(
        isinstance(head.get("object"), dict) and head["object"].get("sha") == revision,
        "protected source revision differs from enrollment",
    )
    with pending.open("xb") as intent:
        intent.write(encode(selection))
        intent.flush()
        os.fsync(intent.fileno())
    run = _dispatch(approval)
    with tempfile.NamedTemporaryFile(dir=pending.parent, delete=False) as receipt:
        receipt.write(encode({**selection, "run": run}))
        receipt.flush()
        os.fsync(receipt.fileno())
    os.replace(receipt.name, pending)
    _gh(
        ["run", "watch", str(run), "--repo", f"github.com/{_REPO}", "--exit-status"],
        subprocess.DEVNULL,
    )
    _run(run, revision, 1)
    return run, 1


def acquire_approved(
    enrollment: Path,
    digest: str,
    output: Path,
    identity: Path | None,
    *,
    resume_attempt: int | None = None,
) -> dict[str, Any]:
    """Select by D, retain encrypted evidence only after independent verification."""
    require(
        not output.exists() and not output.is_symlink(),
        "choose a new evidence directory",
    )
    approval = resolve_approval(enrollment, digest)
    if identity is None:
        require(resume_attempt is None, "anonymous acquisition has no workflow attempt")
        return acquire_public(enrollment, digest, output, approval)
    revision = (enrollment / "acquisition-revision").read_text().strip()
    require(
        re.fullmatch(r"[a-f0-9]{40}", revision),
        "enroll a trusted acquisition workflow revision",
    )
    pending = output.with_name(output.name + ".pending.json")
    run, attempt = _select_run(approval, revision, pending, resume_attempt)
    record = _artifact(run, attempt)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "verified"
        stage.mkdir(mode=0o700)
        ciphertext = _download(record, stage)
        verified = verify_handoff(enrollment, digest, ciphertext, identity)
        require(
            resolve_approval(enrollment, digest) == approval,
            "policy changed since dispatch",
        )
        receipt = dict(
            **verified,
            repository=_REPO,
            revision=revision,
            workflow=_WORKFLOW,
            run=run,
            attempt=attempt,
            artifact=record["id"],
        )
        (stage / "receipt.json").write_bytes(encode(receipt))
        (stage / "approval-membership.json").write_bytes(approval.membership_bytes)
        (stage / "policy.dsse.json").write_bytes(approval.policy_bytes)
        (stage / "approval.dsse.json").write_bytes(approval.approval_bytes)
        stage.rename(output)
    pending.unlink()
    return receipt
