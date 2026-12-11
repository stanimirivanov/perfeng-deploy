"""Preview, explicitly submit or observe one retained migration Job."""

from dataclasses import dataclass
from pathlib import Path
import re

from ._migration_fence import (
    consume_fence,
    enrolled_fence,
    fence_guards,
    fence_manifest,
)
from ._migration_job import (
    ACCOUNT,
    ACTOR,
    NAME,
    NAMESPACE,
    PATH,
    STAGE,
    defaulted_spec,
    job_uid,
    request_job,
    retained_job,
)
from ._migration_result import verify_result
from ._oci import SHA256
from ._root_create import guard_matches, valid_uid
from ._root_hold import API, cel_value, literal
from ._root_preview import Doc, Target, byte_digest
from ._stage_evidence import read_private
from ._stage_verifier import StageReview, verify_approved_stage
from ._migration_transport import submit_create
from ._validation import mapping, objects, require
from .canonical_json import Encoding, encode, parse_json
from .delivery.checkout import approved_checkout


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

    def report(self) -> Doc:
        return {
            **self.scope,
            "job": NAME,
            "namespace": NAMESPACE,
            "requestDigest": byte_digest(self.body),
        }


def desired_request(
    review: StageReview, attempt: MigrationAttempt, evidence: Path
) -> MigrationRequest:
    checked = approved_checkout(review.directory, review.digest, review.enrollment)
    job, member_digest = retained_job(checked)
    verdict = verify_approved_stage(review, checked, STAGE, evidence)
    policy_digest = byte_digest(checked.approval.policy_bytes)
    require(
        verdict["eligible"] and verdict["approvalPolicyDigest"] == policy_digest,
        "preparation stage inputs blocked; verify-stage lists the due obligations",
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
    }
    reference = {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "name": ACCOUNT,
        "uid": attempt.writer_uid,
    }
    desired = request_job(job, reference, scope)
    body = encode(desired, Encoding.COMPACT_ASCII) + b"\n"
    return MigrationRequest(desired, scope, body)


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
        live = target.get(kind, desired["metadata"]["name"])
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


def migration_writer(target: Target, writer_uid: str, config: Path) -> Target:
    writer = Target(config, target.context, target.uid)
    require(
        config.is_file()
        and config.resolve() != target.kubeconfig.resolve()
        and writer.same_server(target),
        "migration writer connection differs from the registered target",
    )
    writer.check_identity()
    actor = writer.actor()
    require(
        (actor.get("username"), actor.get("uid")) == (ACTOR, writer_uid),
        "unexpected migration creator; use the approved dedicated writer",
    )
    return writer


def submit(
    target: Target,
    attempt: MigrationAttempt,
    request: MigrationRequest,
    config: Path,
    approved_fence: object,
) -> Doc:
    require(
        target.get("Job", NAME, namespace=NAMESPACE) is None,
        "migration Job already exists; use read-only recovery",
    )
    fence = fence_manifest(byte_digest(request.body))
    pin = enrolled_fence(target, fence, approved_fence)
    writer = migration_writer(target, attempt.writer_uid, config)
    consume_fence(writer, fence, pin)
    result = submit_create(writer, PATH, request.body)
    return {**request.report(), "submission": result, "state": "observe"}


def recover(review: StageReview, request: MigrationRequest, observation: Path) -> Doc:
    target = review.target
    live = target.get("Job", NAME, namespace=NAMESPACE)
    require(
        live is not None, "migration Job is absent; hold for independent investigation"
    )
    assert live is not None  # noqa: S101 -- required above
    uid = job_uid(live, request.job)
    result = verify_result(review.enrollment, request.report(), uid, live, observation)
    target.check_identity()
    again = target.get("Job", NAME, namespace=NAMESPACE)
    require(
        again is not None
        and job_uid(again, request.job) == uid
        and again.get("status") == live.get("status"),
        "migration Job changed during recovery; hold",
    )
    return {
        **request.report(),
        "jobUid": uid,
        "submission": "none",
        "state": "verified",
        "ledger": result,
    }


@dataclass(frozen=True)
class MigrationAction:
    """The dispatch mode and its independent authority or evidence."""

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
    attempt.validate()
    request = desired_request(review, attempt, evidence)
    guards = guard_configuration(request)
    fence = fence_manifest(byte_digest(request.body))
    dispatch_guards = fence_guards(fence, attempt.writer_uid)
    review.target.check_identity()
    if action.writer is None and action.observation is None:
        return {
            **request.report(),
            "requestBody": request.body.decode("ascii"),
            "admission": [*guards, *dispatch_guards],
            "dispatchFence": fence,
        }
    authorization = action.authorization
    require(
        authorization is not None,
        "migration requires the explicit reviewed admission authorization",
    )
    assert authorization is not None  # noqa: S101 -- required above
    grant = parse_json(read_private(authorization))
    checked = objects(grant.get("items"), "migration authorization items")
    # Older approvals can still observe the original Job under their installed guard.
    if action.writer is not None or "dispatchFence" in grant:
        guards.extend(dispatch_guards)
    verify_authorization(review.target, guards, checked)
    if action.writer is not None:
        return submit(
            review.target, attempt, request, action.writer, grant.get("dispatchFence")
        )
    assert action.observation is not None  # noqa: S101 -- checked above
    return recover(review, request, action.observation)
