"""Publish the selected baseline through the disposable first-write procedure."""

from dataclasses import dataclass
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile

from handoff._policy_s3 import Credential, Request, Response  # noqa: PLC2701 -- checkout-only boundary rehearsal
from handoff._policy_selection import BUCKET, Policy, selected_policy  # noqa: PLC2701 -- checkout-only boundary rehearsal
from handoff._root_preview import Doc, Target, byte_digest  # noqa: PLC2701 -- checkout-only boundary rehearsal
from handoff._stage_verifier import StageReview, verify_approved_stage  # noqa: PLC2701 -- checkout-only boundary rehearsal
from handoff.canonical_json import encode, parse_json
from handoff.cli import Parser, policy_arguments, report
from handoff.delivery.checkout import ApprovedCheckout, approved_checkout
from handoff.errors import Refused


DISPOSABLE_TARGET = "perfeng-disposable-policy"
LAB_READER = Credential("fixture-reader", "disposable-reader-secret")
LAB_WRITER = Credential("fixture-writer", "disposable-writer-secret")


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

    def storage_approval(self, registration: Path) -> str:
        """Check the private approval provisioned by the retained lab fixture."""
        expected = encode(
            {
                "schemaVersion": 1,
                "qualification": "disposable",
                "registration": str(registration),
                "descriptor": self.review.digest,
                "targetUid": self.review.target.uid,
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
        path = registration.with_name("policy-storage-approval.json")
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

    def scope(self, verdict: bytes, storage_approval_digest: str) -> bytes:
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
                "storageApprovalDigest": storage_approval_digest,
                "policy": self.policy.record(),
                "conditionalPut": {
                    "method": "PUT",
                    "path": self.request.path,
                    "headers": self.headers,
                },
            }
        )

    def lookup(self) -> Response:
        """Request the entire expected policy as a bounded independent range."""
        last = len(self.policy.content) - 1
        return self.request.send("GET", LAB_READER, {"Range": f"bytes=0-{last}"})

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

    def submit(self, files: Evidence, writer: Credential) -> None:
        """Send exactly one conditional PUT once the authoritative absence is retained."""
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


def fixed_credentials(action: Action) -> Credential | None:
    if Credential.read(action.reader) != LAB_READER:
        raise Refused("use the fixture-approved disposable Storage reader")
    if action.writer is None:
        return None
    writer = Credential.read(action.writer)
    if writer != LAB_WRITER:
        raise Refused("use the fixture-approved disposable Storage writer")
    return writer


def policy_publication(
    review: StageReview,
    stage_evidence: Path,
    endpoint: tuple[str, Path],
    action: Action,
    registration: Path,
) -> Doc:
    """Qualify conditional creation and read-only recovery on the disposable route."""
    if review.target.uid != DISPOSABLE_TARGET:
        raise Refused("policy publication requires the disposable Storage rehearsal")
    checked = approved_checkout(review.directory, review.digest, review.enrollment)
    policy = selected_policy(checked)
    publisher = Publication(
        policy, route(*endpoint, policy), review, checked, stage_evidence
    )
    storage_approval = publisher.storage_approval(registration)
    writer = fixed_credentials(action)
    reservation = Evidence(registration.with_name("policy-attempt-reservation"))
    if not action.resume and reservation.path.exists():
        raise Refused("policy attempt already exists; use --resume")
    verdict = encode(publisher.stage())
    attempt = Attempt(
        reservation,
        Evidence(action.output.resolve()),
        publisher.scope(verdict, storage_approval),
        verdict,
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
        return encode(
            {
                "attempt": str(self.output.path),
                "requestDigest": byte_digest(self.scope),
            }
        )

    def verify(self, policy: Policy) -> None:
        if not self.reservation.path.is_dir():
            raise Refused("no reserved policy attempt for this lab scope")
        try:
            self.reservation.verify("prepared.json", self.prepared)
            self.output.verify("request.json", self.scope)
            self.output.verify("expected.json", policy.content)
            self.output.verify("stage.json", self.stage)
        except FileNotFoundError as exc:
            raise Refused(
                "policy attempt preparation was interrupted; preserve the reservation"
            ) from exc


def start(publisher, attempt, writer):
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
    files.keep("expected.json", publisher.policy.content)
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
    attempt.verify(publisher.policy)
    read = publisher.lookup()
    if read.absent():
        attempt.output.keep(
            "recovery-absence.json",
            encode({"status": read.status, "code": "NoSuchKey"}),
        )
        raise Refused("policy remains absent after the reserved attempt; ask Storage")
    return publisher.checkpoint(attempt.output, attempt.scope, attempt.stage, read)


def main(argv):
    parser = Parser(prog="policy-publication-lab", allow_abbrev=False)
    policy_arguments(parser.add_subparsers(dest="command", required=True))
    try:
        options = parser.parse_args(argv)
        registration = options.registration.resolve(strict=True)
        review = StageReview(
            options.directory,
            options.digest,
            options.checkout_enrollment,
            Target.from_registration(registration),
        )
        action = Action(options.attempt, options.reader, options.submit, options.resume)
        verdict = policy_publication(
            review,
            options.evidence,
            (options.endpoint, options.ca),
            action,
            registration,
        )
        sys.stdout.buffer.write(encode(verdict))
    except Refused as exc:
        return report(exc, argv)
    except OSError:
        return report(Refused("invalid policy lab source, path or transport"), argv)
    return 0
