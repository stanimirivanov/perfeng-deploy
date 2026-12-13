"""Publish the selected baseline through the disposable first-write procedure."""

import argparse
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile
from typing import Any

from handoff.canonical_json import encode, parse_json
from handoff.errors import Refused
from handoff.policy import PolicyInspection, inspect_policy
from policy_publication_s3 import Credential, Request, Response


RECORDED_FIXTURE_UID = "perfeng-disposable-policy"
LAB_READER = Credential("fixture-reader", "disposable-reader-secret")
LAB_WRITER = Credential("fixture-writer", "disposable-writer-secret")


def byte_digest(data: bytes) -> str:
    """Record the SHA-256 digest of retained bytes."""
    return "sha256:" + sha256(data).hexdigest()


def sync_directory(path: Path) -> None:
    """Persist writes to an evidence directory's entries."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class Evidence:
    """Immutable original evidence and independently observed recovery result."""

    path: Path

    def begin(self) -> None:
        """Reserve a fresh evidence destination before any conditional PUT."""
        try:
            self.path.mkdir(mode=0o700)
        except FileExistsError as exc:
            raise Refused("policy attempt already exists; use --resume") from exc
        sync_directory(self.path.parent)

    def verify(self, name: str, expected: bytes) -> None:
        """Compare retained bytes with the current independent selection."""
        with (self.path / name).open("rb") as stream:
            if stream.read(len(expected) + 1) != expected:
                raise Refused("retained policy evidence differs from the current scope")

    def keep(self, name: str, data: bytes) -> None:
        """Publish exact bytes after fsync, preserving any existing copy."""
        with NamedTemporaryFile(dir=self.path) as temporary:
            temporary.write(data)
            temporary.flush()
            os.fsync(temporary.fileno())
            try:
                os.link(temporary.name, self.path / name)
            except FileExistsError:
                self.verify(name, data)
        sync_directory(self.path)


@dataclass(frozen=True)
class Action:
    """Run one reviewed attempt in a dedicated evidence directory."""

    output: Path
    reader: Path
    writer: Path | None
    resume: bool


@dataclass(frozen=True)
class Publication:
    """A verified policy request to one lab endpoint and exact S3 path."""

    inspection: PolicyInspection
    request: Request
    stage_evidence: Path

    @property
    def headers(self) -> dict[str, str]:
        """Prepare the native S3 create precondition and policy metadata."""
        return {
            "If-None-Match": "*",
            "Content-Type": "application/json",
            "x-amz-meta-policy-id": self.inspection.policy.name,
            "x-amz-meta-policy-version": self.inspection.policy.version,
            "x-amz-meta-sha256": byte_digest(self.inspection.policy.content)[7:],
            "x-amz-meta-format": "policy/v1",
        }

    def stage(self) -> dict[str, Any]:
        """Record current reviewed input evidence under the selected checkout authority."""
        verdict = self.inspection.stage(self.stage_evidence)
        if not verdict["eligible"]:
            raise Refused(
                "preparation inputs blocked; verify the stage before publishing"
            )
        return verdict

    def storage_approval(self, registration: Path, enrollment: Path) -> str:
        """Resolve Storage approval for the registered target and exact S3 route."""
        uid = self.inspection.target_uid
        context = self.inspection.context
        if uid == RECORDED_FIXTURE_UID and context == "stage-target":
            path = registration.with_name("policy-storage-approval.json")
            profile = {"schemaVersion": 1}
        elif re.fullmatch(
            r"kind-perfeng-[a-z0-9-]+-disposable", context
        ) and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", uid):
            path = enrollment / "disposable-storage" / (uid + ".json")
            profile = {"schemaVersion": 2, "context": context}
        else:
            raise Refused("policy publication requires an enrolled disposable target")
        expected = encode(
            {
                **profile,
                "qualification": "disposable",
                "registration": str(registration),
                "descriptor": self.inspection.descriptor,
                "targetUid": self.inspection.target_uid,
                "endpoint": self.request.endpoint,
                "caDigest": byte_digest(self.request.ca),
                "path": self.request.path,
                "writer": LAB_WRITER.access_key,
                "reader": LAB_READER.access_key,
            }
        )
        diagnostic = (
            "disposable Storage approval is missing or differs from the lab scope"
        )
        try:
            with path.open("rb") as stream:
                if os.fstat(stream.fileno()).st_mode & 0o077:
                    raise Refused(diagnostic)
                raw = stream.read(4097)
            if len(raw) > 4096 or encode(parse_json(raw)) != expected:
                raise Refused(diagnostic)
        except (OSError, Refused) as exc:
            raise Refused(diagnostic) from exc
        return byte_digest(expected)

    def scope(self, verdict: dict[str, Any], storage_approval_digest: str) -> bytes:
        """Bind the non-secret native request and exact bytes to the release and target."""
        return encode(
            {
                "schemaVersion": 1,
                "qualification": "disposable",
                "descriptor": self.inspection.descriptor,
                "approvalPolicyDigest": verdict["approvalPolicyDigest"],
                "approvalCommit": self.inspection.approval_commit,
                "stageEvidenceDigest": byte_digest(encode(verdict)),
                "targetUid": self.inspection.target_uid,
                "storageEndpoint": self.request.endpoint,
                "storageCaDigest": byte_digest(self.request.ca),
                "storageApprovalDigest": storage_approval_digest,
                "policy": self.inspection.policy.record(),
                "conditionalPut": {
                    "method": "PUT",
                    "path": self.request.path,
                    "headers": self.headers,
                },
            }
        )

    def lookup(self) -> Response:
        """Request the entire expected policy as a bounded independent range."""
        last = len(self.inspection.policy.content) - 1
        return self.request.send("GET", LAB_READER, {"Range": f"bytes=0-{last}"})

    def checkpoint(
        self, files: Evidence, scope: bytes, verdict: bytes, read: Response
    ) -> dict[str, Any]:
        """Bind the exact native read-back and retained bytes after revalidating the target."""
        size = len(self.inspection.policy.content)
        content_range = f"bytes 0-{size - 1}/{size}"
        if (
            read.status != 206
            or read.ranges != [content_range]
            or read.lengths != [str(size)]
            or read.content != self.inspection.policy.content
        ):
            raise Refused(
                "policy read is conflicting or lacks exact range and bytes; ask Storage"
            )
        if encode(self.stage()) != verdict:
            raise Refused(
                "preparation evidence changed; ask Operations to review the attempt"
            )
        observation = {
            "qualification": "disposable",
            "requestDigest": byte_digest(scope),
            "descriptor": self.inspection.descriptor,
            "targetUid": self.inspection.target_uid,
            "status": read.status,
            "range": content_range,
            "contentDigest": byte_digest(read.content),
            "sizeBytes": size,
            "policy": self.inspection.policy.record(),
        }
        files.keep("policy.json", read.content)
        files.keep("checkpoint.json", encode(observation))
        return observation

    def submit(self, files: Evidence, writer: Credential) -> None:
        """Send exactly one conditional PUT once the authoritative absence is retained."""
        try:
            response = self.request.send(
                "PUT", writer, self.headers, body=self.inspection.policy.content
            )
        except Refused as exc:
            raise Refused(
                "policy PUT acknowledgement unavailable; use --resume"
            ) from exc
        credentials = (
            writer.access_key,
            writer.secret,
            LAB_READER.access_key,
            LAB_READER.secret,
        )
        files.keep(
            "put-response.json",
            encode(
                {
                    "status": response.status,
                    "bodyDigest": byte_digest(response.content),
                    "headers": {
                        name: value
                        for name, value in response.receipt_headers.items()
                        if not any(token in value for token in credentials)
                    },
                }
            ),
        )
        if response.status != 200:
            raise Refused(
                "policy PUT unresolved; preserve the attempt and use --resume"
            )


def route(endpoint: str, ca: Path, selection: PolicyInspection) -> Request:
    """Restrict the implemented network path to the disposable loopback lab."""
    if not re.fullmatch(r"https://127\.0\.0\.1:[1-9][0-9]{0,4}", endpoint):
        raise Refused(
            "policy publication requires a disposable HTTPS loopback endpoint"
        )
    if int(endpoint.rsplit(":", 1)[1]) > 65535:
        raise Refused("invalid policy publication endpoint port")
    with ca.open("rb") as stream:
        pem = stream.read(65537)
    if len(pem) > 65536 or not pem:
        raise Refused("invalid disposable Storage CA")
    return Request(
        endpoint, f"/{selection.policy.record()['bucket']}/{selection.policy.key}", pem
    )


def fixed_credentials(action: Action) -> Credential | None:
    """Require the profiles provisioned by this synthetic lab."""
    if Credential.read(action.reader) != LAB_READER:
        raise Refused("use the fixture-approved disposable Storage reader")
    if action.writer is None:
        return None
    writer = Credential.read(action.writer)
    if writer != LAB_WRITER:
        raise Refused("use the fixture-approved disposable Storage writer")
    return writer


def policy_publication(
    selection: PolicyInspection,
    stage_evidence: Path,
    endpoint: tuple[str, Path],
    action: Action,
    registration: Path,
    enrollment: Path,
) -> dict[str, Any]:
    """Qualify conditional creation and read-only recovery on the disposable route."""
    publisher = Publication(selection, route(*endpoint, selection), stage_evidence)
    storage_approval = publisher.storage_approval(registration, enrollment)
    writer = fixed_credentials(action)
    reservation = Evidence(registration.with_name("policy-attempt-reservation"))
    if not action.resume and reservation.path.exists():
        raise Refused("policy attempt already exists; use --resume")
    verdict = publisher.stage()
    attempt = Attempt(
        reservation,
        Evidence(action.output.resolve()),
        publisher.scope(verdict, storage_approval),
        encode(verdict),
    )
    if action.resume:
        return resume(publisher, attempt)
    return start(publisher, attempt, writer)


@dataclass(frozen=True)
class Attempt:
    """One fixture reservation and its associated evidence output."""

    reservation: Evidence
    output: Evidence
    scope: bytes
    stage: bytes

    @property
    def prepared(self) -> bytes:
        """Bind the output to the fixture reservation and verified request."""
        return encode(
            {
                "attempt": str(self.output.path),
                "requestDigest": byte_digest(self.scope),
            }
        )

    def verify(self, policy_bytes: bytes) -> None:
        """Require complete original preparation before allowing recovery."""
        if not self.reservation.path.is_dir():
            raise Refused("no reserved policy attempt for this lab scope")
        try:
            self.reservation.verify("prepared.json", self.prepared)
            self.output.verify("request.json", self.scope)
            self.output.verify("expected.json", policy_bytes)
            self.output.verify("stage.json", self.stage)
        except FileNotFoundError as exc:
            raise Refused(
                "policy attempt preparation was interrupted; preserve the reservation"
            ) from exc


def start(publisher, attempt, writer):
    """Reserve and retain the original attempt around the native operations."""
    read = publisher.lookup()
    if read.status == 206:
        writer = None
    elif writer is None or not read.absent():
        raise Refused(
            "policy state is unconfirmed; ask Storage to resolve it before any write"
        )
    files = attempt.output
    attempt.reservation.begin()
    files.begin()
    files.keep("request.json", attempt.scope)
    files.keep("expected.json", publisher.inspection.policy.content)
    files.keep("stage.json", attempt.stage)
    if writer is not None:
        files.keep("absence.json", encode({"status": read.status, "code": "NoSuchKey"}))
        if encode(publisher.stage()) != attempt.stage:
            raise Refused(
                "preparation evidence changed; ask Operations to review the attempt"
            )
    attempt.reservation.keep("prepared.json", attempt.prepared)
    if writer is not None:
        publisher.submit(files, writer)
        read = publisher.lookup()
    return publisher.checkpoint(files, attempt.scope, attempt.stage, read)


def resume(publisher, attempt):
    """Re-observe the same reserved attempt under the restricted reader."""
    attempt.verify(publisher.inspection.policy.content)
    read = publisher.lookup()
    if read.absent():
        attempt.output.keep(
            "recovery-absence.json",
            encode({"status": read.status, "code": "NoSuchKey"}),
        )
        raise Refused("policy remains absent after the reserved attempt; ask Storage")
    return publisher.checkpoint(attempt.output, attempt.scope, attempt.stage, read)


def main(argv):
    """Run the checkout-only proposal against the controlled fixture."""
    parser = argparse.ArgumentParser(prog="policy-publication-lab", allow_abbrev=False)
    parser.add_argument("command", choices=("policy-publication",))
    parser.add_argument("directory", type=Path)
    parser.add_argument("digest")
    for flag in (
        "registration",
        "checkout-enrollment",
        "evidence",
        "ca",
        "reader",
        "attempt",
    ):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--endpoint", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--submit", type=Path)
    mode.add_argument("--resume", action="store_true")
    mode.add_argument("--observe", action="store_true")
    try:
        options = parser.parse_args(argv)
        registration = options.registration.resolve(strict=True)
        selection = inspect_policy(
            options.directory, options.digest, options.checkout_enrollment, registration
        )
        action = Action(options.attempt, options.reader, options.submit, options.resume)
        verdict = policy_publication(
            selection,
            options.evidence,
            (options.endpoint, options.ca),
            action,
            registration,
            options.checkout_enrollment,
        )
        sys.stdout.buffer.write(encode(verdict))
    except Refused as exc:
        sys.stderr.write(f"policy lab refused: {exc}\n")
        return 1
    except OSError:
        sys.stderr.write("policy lab refused: invalid source, path or transport\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
