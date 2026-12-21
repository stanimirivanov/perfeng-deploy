"""Review the retained database-roles Job and read back its original execution."""

from dataclasses import replace
from enum import StrEnum
from pathlib import Path
from subprocess import SubprocessError  # noqa: S404 -- bounded observer errors
from uuid import UUID

from ._job_status import completed_status
from ._migration_job import defaulted_spec
from ._root_hold import cel_value, literal
from ._root_create import read_guards
from ._root_preview import Doc, byte_digest
from ._stage_verifier import StageReview, verify_approved_stage
from ._validation import require
from .canonical_json import encode, parse_json
from .delivery.checkout import ApprovedCheckout, approved_checkout
from .errors import Code, Refused
from ._oci import SHA256


class DatabaseJob(StrEnum):
    """Fixed retained preparation slots with distinct writer and recovery authority."""

    ROLES = "database-roles"
    KEYCLOAK = "keycloak-database"

    @property
    def slot(self) -> str:
        """Return the single fixed Kubernetes Job name for this member."""
        return "perfeng-checkout-439-" + self.value

    def review(
        self,
        review: StageReview,
        evidence: Path,
        attempt: str,
        original_uid: str | None,
        *,
        check_guards: bool = False,
    ) -> Doc:
        """Preview exact bytes or verify the independently witnessed UID without a write."""
        try:
            require(str(UUID(attempt)) == attempt, "expected canonical attempt UUID")
        except ValueError as exc:
            raise Refused("expected canonical attempt UUID") from exc
        checked = approved_checkout(review.directory, review.digest, review.enrollment)
        job, member = selected(checked, self)
        containers = job["spec"]["template"]["spec"]["containers"]
        require(
            len(containers) == 1
            and containers[0]["name"] == "psql"
            and SHA256.fullmatch(containers[0]["image"].partition("@")[2]),
            f"retained {self} Job must use a digest-pinned PostgreSQL client",
        )
        del job["metadata"]["generateName"]
        job["metadata"]["name"] = self.slot
        job["metadata"].setdefault("annotations", {}).update(
            {
                "perfeng.io/attempt": attempt,
                "perfeng.io/descriptor": review.digest,
                "perfeng.io/member-digest": member,
                "perfeng.io/target-uid": review.target.uid,
            }
        )
        with review.target.snapshot() as target:
            verdict = verify_approved_stage(
                replace(review, target=target), checked, "preparation", evidence
            )
            require(verdict["eligible"], "preparation stage inputs blocked")
            report: Doc = {
                "targetUid": target.uid,
                "descriptor": review.digest,
                "attempt": attempt,
                "memberDigest": member,
                "image": containers[0]["image"],
                "requestDigest": byte_digest(encode(job)),
                "job": job,
            }
            report["admission"] = admission(job, str(report["requestDigest"]), self)
            if check_guards or original_uid is not None:
                read_guards(target, report["admission"])
            if original_uid is not None:
                # kubectl -o json can turn 1.0 into 1. Keep the API's JSON types.
                path = f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs/{self.slot}"
                try:
                    live = parse_json(target.kubectl("get", "--raw", path))
                except (OSError, SubprocessError, Refused) as exc:
                    raise Refused(
                        f"original {self} Job absent or unreadable",
                        code=Code.JOB_INVALID,
                    ) from exc
                verify_completed(live, job, original_uid)
                report["observedUid"] = original_uid
            return report


NAMESPACE = "perf-platform"


def selected(checked: ApprovedCheckout, step: DatabaseJob) -> tuple[Doc, str]:
    """Use only the single installer-owned, indexed preparation Job."""
    jobs = []
    for row in checked.index["members"]:
        if row["artifact"] != "installer":
            continue
        raw = checked.members[row["path"]]
        obj = parse_json(raw)
        if obj["metadata"].get("generateName") != step.slot + "-":
            continue
        require(
            row["stage"] == "preparation"
            and row["owner"] == "installer"
            and row["namespace"] == obj["metadata"]["namespace"] == NAMESPACE
            and obj["apiVersion"] == "batch/v1"
            and obj["kind"] == "Job"
            and "name" not in obj["metadata"]
            and obj["spec"].get("backoffLimit") == 0
            and not {"ttlSecondsAfterFinished", "selector", "managedBy"}
            & obj["spec"].keys()
            and row["digest"] == byte_digest(raw),
            f"invalid retained {step} member",
        )
        jobs.append((obj, row["digest"]))
    require(len(jobs) == 1, f"expected exactly one retained {step} Job")
    return jobs[0]


def native_spec(job: Doc, uid: str) -> Doc:
    """Return v1.35 defaults for the digest-selected PostgreSQL Job."""
    spec = defaulted_spec(job, uid)
    template = spec["template"]
    template["metadata"].pop("creationTimestamp", None)
    if template["spec"]["serviceAccount"] is None:
        del template["spec"]["serviceAccount"]
    template["spec"]["containers"][0].setdefault("imagePullPolicy", "IfNotPresent")
    return spec


def admission_expression(job: Doc, request_digest: str, step: DatabaseJob) -> str:
    """Constrain the disposable Job writer to the sealed claim and reviewed Pod."""
    marker = "!new-job-uid!"
    spec = cel_value(native_spec(job, marker)).replace(
        literal(marker), "object.metadata.uid"
    )
    return (
        "request.operation == 'CREATE' && request.dryRun == false && "
        f"request.namespace == 'perf-platform' && object.metadata.name == '{step.slot}' && "
        f"request.userInfo.username == 'system:serviceaccount:perf-platform:{step}-writer' && "
        "params.immutable == true && params.data.writerUid == request.userInfo.uid && "
        f"params.data.requestDigest == {literal(request_digest)} && "
        "!has(object.metadata.generateName) && !has(object.metadata.ownerReferences) && !has(object.metadata.finalizers) && "
        f"object.metadata.labels == {cel_value(job['metadata']['labels'])} && "
        f"object.metadata.annotations == {cel_value(job['metadata']['annotations'])} && dyn(object.spec) == {spec}"
    )


def admission(job: Doc, request_digest: str, step: DatabaseJob) -> list[Doc]:
    """The owner enrolls both Deny bindings before granting the disposable writer."""
    actor = f"system:serviceaccount:perf-platform:{step}-writer"
    claim = f"{step}-dispatch"
    writer = f"request.userInfo.username == {literal(actor)}"
    match = f"{writer} || (request.namespace == {literal(NAMESPACE)} && request.name == {literal(step.slot)})"
    policies = native_guard(
        claim, "batch", "jobs", match, admission_expression(job, request_digest, step)
    )
    policies[0]["spec"]["paramKind"] = {"apiVersion": "v1", "kind": "ConfigMap"}
    policies[1]["spec"]["paramRef"] = {
        "name": claim,
        "namespace": NAMESPACE,
        "parameterNotFoundAction": "Deny",
    }
    match = (
        f"request.namespace == {literal(NAMESPACE)} && request.name == {literal(claim)}"
    )
    seal = (
        f"request.operation == 'UPDATE' && {writer} && request.userInfo.uid == oldObject.data.writerUid && "
        "oldObject.immutable == false && object.immutable == true && object.data == oldObject.data && !has(object.binaryData)"
    )
    return policies + native_guard(claim + "-seal", "", "configmaps", match, seal)


def native_guard(
    name: str, group: str, resource: str, match: str, expression: str
) -> list[Doc]:
    api = "admissionregistration.k8s.io/v1"
    metadata = {"name": name}
    rule = {
        "apiGroups": [group],
        "apiVersions": ["v1"],
        "operations": ["CREATE", "UPDATE", "DELETE"],
        "resources": [resource],
    }
    return [
        {
            "apiVersion": api,
            "kind": "ValidatingAdmissionPolicy",
            "metadata": metadata,
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {"resourceRules": [rule]},
                "matchConditions": [{"name": "protected-scope", "expression": match}],
                "validations": [
                    {
                        "expression": expression,
                        "message": "Database roles operation outside reviewed authorization",
                    }
                ],
            },
        },
        {
            "apiVersion": api,
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": metadata,
            "spec": {"policyName": name, "validationActions": ["Deny"]},
        },
    ]


def verify_completed(live: Doc, desired: Doc, original_uid: str) -> None:
    """Recover a completed first execution using the independent CREATE witness."""
    meta = live.get("metadata")
    if not (
        live.get("kind") == "Job"
        and live.get("apiVersion") == "batch/v1"
        and isinstance(meta, dict)
        and meta.get("name") == desired["metadata"]["name"]
        and meta.get("namespace") == NAMESPACE
        and meta.get("uid") == original_uid
        and bool(original_uid)
        and not any(
            meta.get(field)
            for field in ("deletionTimestamp", "finalizers", "ownerReferences")
        )
        and meta.get("annotations") == desired["metadata"]["annotations"]
        and meta.get("labels") == desired["metadata"]["labels"]
        and live.get("spec") == native_spec(desired, original_uid)
    ):
        raise Refused(
            "database Job differs from the original create", code=Code.JOB_INVALID
        )
    completed_status(live, desired["metadata"]["name"] + " Job")
