"""Publish the selected baseline through the disposable first-write procedure."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from ._policy_s3 import Credential, Request, Response
from ._policy_selection import BUCKET, Policy, selected_policy
from ._root_preview import Doc, byte_digest
from ._stage_verifier import StageReview, verify_approved_stage
from .canonical_json import encode
from .delivery.checkout import ApprovedCheckout, approved_checkout
from .errors import Refused


DISPOSABLE_TARGET = "perfeng-disposable-policy"


def sync_directory(path: Path) -> None:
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

    policy: Policy
    request: Request
    review: StageReview
    checked: ApprovedCheckout
    stage_evidence: Path

    @property
    def headers(self) -> dict[str, str]:
        """Prepare the native S3 create precondition and policy metadata."""
        return {
            "If-None-Match": "*",
            "Content-Type": "application/json",
            "x-amz-meta-policy-id": self.policy.name,
            "x-amz-meta-policy-version": self.policy.version,
            "x-amz-meta-sha256": byte_digest(self.policy.content)[7:],
            "x-amz-meta-format": "policy/v1",
        }

    def stage(self) -> Doc:
        """Record current reviewed input evidence under the selected checkout authority."""
        verdict = verify_approved_stage(
            self.review, self.checked, "preparation", self.stage_evidence
        )
        if not verdict["eligible"]:
            raise Refused(
                "preparation inputs blocked; verify the stage before publishing"
            )
        return verdict

    def scope(self, verdict: bytes, reader: Credential) -> bytes:
        """Bind the non-secret native request and exact bytes to the release and target."""
        approval = self.checked.approval
        return encode(
            {
                "schemaVersion": 1,
                "qualification": "disposable",
                "descriptor": self.review.digest,
                "approvalPolicyDigest": byte_digest(approval.policy_bytes),
                "approvalCommit": approval.approval_commit,
                "stageEvidenceDigest": byte_digest(verdict),
                "targetUid": self.review.target.uid,
                "storageEndpoint": self.request.endpoint,
                "storageCaDigest": byte_digest(self.request.ca),
                "readerIdentityDigest": byte_digest(reader.access_key.encode("ascii")),
                "policy": self.policy.record(),
                "conditionalPut": {
                    "method": "PUT",
                    "path": self.request.path,
                    "headers": self.headers,
                },
            }
        )

    def lookup(self, reader: Credential) -> Response:
        """Request the entire expected policy as a bounded independent range."""
        last = len(self.policy.content) - 1
        return self.request.send("GET", reader, {"Range": f"bytes=0-{last}"})

    def checkpoint(
        self, files: Evidence, scope: bytes, verdict: bytes, read: Response
    ) -> Doc:
        """Bind the exact native read-back and retained bytes after revalidating the target."""
        size = len(self.policy.content)
        content_range = f"bytes 0-{size - 1}/{size}"
        if (
            read.status != 206
            or read.ranges != [content_range]
            or read.lengths != [str(size)]
            or read.content != self.policy.content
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
            "descriptor": self.review.digest,
            "targetUid": self.review.target.uid,
            "status": read.status,
            "range": content_range,
            "contentDigest": byte_digest(read.content),
            "sizeBytes": size,
            "policy": self.policy.record(),
        }
        files.keep("policy.json", read.content)
        files.keep("checkpoint.json", encode(observation))
        return observation

    def submit(self, files: Evidence, writer: Credential, absence: Response) -> None:
        """Send exactly one conditional PUT once the authoritative absence is retained."""
        files.keep("absence.xml", absence.content)
        try:
            response = self.request.send(
                "PUT", writer, self.headers, body=self.policy.content
            )
        except Refused as exc:
            raise Refused(
                "policy PUT acknowledgement unavailable; use --resume"
            ) from exc
        files.keep("put-response.json", encode({"status": response.status}))
        if response.status != 200:
            raise Refused(
                "policy PUT unresolved; preserve the attempt and use --resume"
            )


def route(endpoint: str, ca: Path, policy: Policy) -> Request:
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
    return Request(endpoint, f"/{BUCKET}/{policy.key}", pem)


def precondition(action: Action, read: Response, reader: Credential) -> Credential:
    if action.writer is None or not read.absent():
        raise Refused(
            "policy state is unconfirmed; ask Storage to resolve it before any write"
        )
    writer = Credential.read(action.writer)
    if writer.access_key == reader.access_key:
        raise Refused("Storage writer and restricted reporting reader must differ")
    return writer


def policy_publication(
    review: StageReview,
    stage_evidence: Path,
    endpoint: tuple[str, Path],
    action: Action,
) -> Doc:
    """Qualify conditional creation and read-only recovery on the disposable route."""
    if review.target.uid != DISPOSABLE_TARGET:
        raise Refused("policy publication requires the disposable Storage rehearsal")
    checked = approved_checkout(review.directory, review.digest, review.enrollment)
    policy = selected_policy(checked)
    publisher = Publication(
        policy, route(*endpoint, policy), review, checked, stage_evidence
    )
    verdict = encode(publisher.stage())
    reader = Credential.read(action.reader)
    scope = publisher.scope(verdict, reader)
    files = Evidence(action.output)
    if action.resume:
        files.verify("request.json", scope)
        files.verify("expected.json", policy.content)
        files.verify("stage.json", verdict)
    elif action.output.exists():
        raise Refused("policy attempt already exists; use --resume")
    read = publisher.lookup(reader)
    if action.resume:
        return publisher.checkpoint(files, scope, verdict, read)
    writer = precondition(action, read, reader) if read.status != 206 else None
    files.begin()
    files.keep("request.json", scope)
    files.keep("expected.json", policy.content)
    files.keep("stage.json", verdict)
    if writer is not None:
        if encode(publisher.stage()) != verdict:
            raise Refused(
                "preparation evidence changed; ask Operations to review the attempt"
            )
        publisher.submit(files, writer, read)
        read = publisher.lookup(reader)
    return publisher.checkpoint(files, scope, verdict, read)
