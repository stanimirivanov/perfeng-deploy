"""Preview or observe one retained migration Job."""

import re
from dataclasses import dataclass, replace
from pathlib import Path
from subprocess import SubprocessError  # noqa: S404 -- handle the bounded kubectl reader
from typing import NoReturn

from ._migration_job import (
    ACCOUNT,
    ACTOR,
    NAME,
    NAMESPACE,
    STAGE,
    defaulted_spec,
    job_uid,
    request_job,
    retained_job,
)
from ._migration_result import read_destination_enrollment, review_evidence
from ._oci import SHA256
from ._root_create import guard_matches, valid_uid
from ._root_hold import API, cel_value, literal
from ._root_preview import Doc, Target, byte_digest, digest_of
from ._stage_evidence import read_private
from ._stage_verifier import StageReview, verify_approved_stage
from ._validation import mapping, objects, require
from .canonical_json import Encoding, encode, parse_json
from .errors import Code, Refused
from .delivery.checkout import ApprovedCheckout, approved_checkout


@dataclass(frozen=True)
class MigrationAttempt:
    """An explicitly selected attempt at the target's one migration slot."""

    name: str
    writer_uid: str
    ledger_digest: str

    def validate(self) -> None:
        require(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", self.name)
            and valid_uid(self.writer_uid)
            and SHA256.fullmatch(self.ledger_digest),
            "invalid migration attempt, writer UID or expected ledger digest",
        )


@dataclass(frozen=True)
class MigrationRequest:
    """One exact buffer and the native admission configuration for its create."""

    job: Doc
    scope: Doc
    body: bytes
    destination_enrollment: Doc

    def report(self) -> Doc:
        return {
            **self.scope,
            "job": NAME,
            "namespace": NAMESPACE,
            "requestDigest": byte_digest(self.body),
        }


def desired_request(
    review: StageReview,
    attempt: MigrationAttempt,
    evidence: Path,
    checked: ApprovedCheckout,
    retained: tuple[Doc, str],
) -> MigrationRequest:
    job, member_digest = retained
    verdict = verify_approved_stage(review, checked, STAGE, evidence)
    policy_digest = byte_digest(checked.approval.policy_bytes)
    require(
        verdict["eligible"] and verdict["approvalPolicyDigest"] == policy_digest,
        "preparation stage inputs blocked; verify-stage lists the due obligations",
    )
    destination_enrollment = read_destination_enrollment(
        review.enrollment, review.target.uid, job
    )
    owner = review.target.get("ServiceAccount", ACCOUNT, namespace=NAMESPACE)
    require(
        owner is not None
        and owner["metadata"].get("uid") == attempt.writer_uid
        and not owner["metadata"].get("deletionTimestamp"),
        "migration creator ServiceAccount unavailable or replaced; hold",
    )
    scope = {
        "descriptor": review.digest,
        "target-uid": review.target.uid,
        "stage": STAGE,
        "member-digest": member_digest,
        "attempt": attempt.name,
        "approval-policy": policy_digest,
        "ledger-digest": attempt.ledger_digest,
        "destination-enrollment-digest": digest_of(destination_enrollment),
    }
    reference = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "name": ACCOUNT,
        "uid": attempt.writer_uid,
    }
    desired = request_job(job, reference, scope)
    body = encode(desired, Encoding.COMPACT_ASCII) + b"\n"
    return MigrationRequest(desired, scope, body, destination_enrollment)


def guard_configuration(request: MigrationRequest) -> list[Doc]:
    """Protect the slot even when a caller changes its requested Job name."""
    metadata = request.job["metadata"]
    writer_uid = metadata["ownerReferences"][0]["uid"]
    guard = {
        "name": NAME,
        "annotations": {
            **metadata["annotations"],
            "perfeng.io/request-digest": byte_digest(request.body),
        },
    }
    uid_marker = "!generated-job-uid!"
    spec = defaulted_spec(request.job, uid_marker)
    # Admission receives the Kubernetes unstructured conversion, which omits
    # zero template creationTimestamp. The JSON GET representation includes it.
    spec["template"]["metadata"].pop("creationTimestamp", None)
    expression = (
        "request.operation == 'CREATE' && request.dryRun == false && "
        f"request.namespace == {literal(NAMESPACE)} && request.userInfo.username == {literal(ACTOR)} && "
        f"request.userInfo.uid == {literal(writer_uid)} && object.metadata.name == {literal(NAME)} && "
        "!has(object.metadata.generateName) && !has(object.metadata.finalizers) && "
        f"object.metadata.labels == {cel_value(metadata['labels'])} && "
        f"object.metadata.annotations == {cel_value(metadata['annotations'])} && "
        f"dyn(object.metadata.ownerReferences) == {cel_value(metadata['ownerReferences'])} && "
        "dyn(object.spec) == "
        + cel_value(spec).replace(literal(uid_marker), "object.metadata.uid")
    )
    policy = {
        "apiVersion": API,
        "kind": "ValidatingAdmissionPolicy",
        "metadata": guard,
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [
                    {
                        "apiGroups": ["batch"],
                        "apiVersions": ["v1"],
                        "resources": ["jobs"],
                        "operations": ["CREATE", "UPDATE", "DELETE"],
                    }
                ]
            },
            "matchConditions": [
                {
                    "name": "migration-creator-or-slot",
                    "expression": (
                        f"request.userInfo.username == {literal(ACTOR)} || "
                        f"(request.namespace == {literal(NAMESPACE)} && "
                        f"(request.name.startsWith({literal(NAME)}) || "
                        f"(object != null && object.metadata.name.startsWith({literal(NAME)})) || "
                        f"(oldObject != null && oldObject.metadata.name.startsWith({literal(NAME)}))))"
                    ),
                }
            ],
            "validations": [
                {
                    "expression": expression,
                    "message": "Migration is held outside the reviewed create.",
                }
            ],
        },
    }
    return [
        policy,
        {
            "apiVersion": API,
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": {"name": NAME},
            "spec": {"policyName": NAME, "validationActions": ["Deny"]},
        },
    ]


def verify_authorization(
    target: Target, proposed: list[Doc], approved: list[Doc]
) -> None:
    require(
        len(approved) == len(proposed),
        "expected the reviewed migration policy and binding",
    )
    for desired, recorded in zip(proposed, approved, strict=True):
        kind = desired["kind"]
        live = target.get(kind, NAME)
        require(
            live is not None
            and guard_matches(live, desired)
            and recorded.get("kind") == kind
            and recorded.get("apiVersion") == API
            and recorded.get("spec") == live["spec"]
            and valid_uid(live["metadata"].get("uid"))
            and isinstance(live["metadata"].get("resourceVersion"), str)
            and live["metadata"]["resourceVersion"]
            and guard_pin(live) == guard_pin(recorded)
            and live["metadata"].get("annotations")
            == desired["metadata"].get("annotations"),
            "migration authorization differs from the reviewed policy or binding; hold",
        )


def guard_pin(guard: Doc) -> tuple[object, ...]:
    metadata = mapping(guard.get("metadata"), "migration admission metadata")
    return tuple(
        metadata.get(key)
        for key in ("name", "uid", "generation", "resourceVersion", "annotations")
    )


def _read_job(target: Target, failure: str) -> Doc:
    # kubectl's JSON printer turns 1.0 into 1. Read the original API response.
    path = f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs/{NAME}"
    try:
        raw = target.kubectl("get", "--raw", path)
    except (OSError, SubprocessError) as exc:
        raise Refused(failure) from exc
    job = parse_json(raw)
    require(job.get("kind") == "Job", "unexpected migration Job response; hold")
    return job


def recover(
    review: StageReview, request: MigrationRequest, observation: Path
) -> NoReturn:
    target = review.target
    live = _read_job(
        target,
        "migration Job is absent or unreadable; absence does not prove that the request failed",
    )
    uid = job_uid(live, request.job)
    review_evidence(
        review.enrollment,
        request.report(),
        live,
        request.destination_enrollment,
        observation,
    )
    # Python equality treats True and 1.0 as 1. Preserve JSON types across reads.
    status = encode(live["status"])
    target.check_identity()
    again = _read_job(
        target, "migration Job changed during recovery or cannot be read; hold"
    )
    require(
        job_uid(again, request.job) == uid and encode(again.get("status")) == status,
        "migration Job changed during recovery; hold",
    )
    raise Refused("migration ledger attribution is held pending Deploy review")


@dataclass(frozen=True)
class MigrationAction:
    """The requested action and its independent authorization or evidence."""

    authorization: Path | None
    writer: Path | None
    observation: Path | None


def migration(
    review: StageReview,
    attempt: MigrationAttempt,
    evidence: Path,
    action: MigrationAction,
) -> Doc:
    """Use the verified release and current stage for the selected migration action."""
    require(
        action.writer is None, "migration submission is held; use read-only recovery"
    )
    attempt.validate()
    checked = approved_checkout(review.directory, review.digest, review.enrollment)
    retained = retained_job(checked)
    with review.target.snapshot() as target:
        review = replace(review, target=target)
        request = desired_request(review, attempt, evidence, checked, retained)
        guards = guard_configuration(request)
        target.check_identity()
        if action.observation is None:
            return {
                **request.report(),
                "requestBody": request.body.decode("ascii"),
                "admission": guards,
            }
        authorization = action.authorization
        require(
            authorization is not None,
            "migration requires the explicit reviewed admission authorization",
        )
        assert authorization is not None  # noqa: S101 -- required above
        approved = objects(
            parse_json(read_private(authorization)).get("items"),
            "migration authorization items",
        )
        verify_authorization(target, guards, approved)
        try:
            recover(review, request, action.observation)
        except Refused as exc:
            # Missing or conflicting readback must never suggest another send.
            raise Refused(str(exc), code=Code.MIGRATION_HOLD) from exc
