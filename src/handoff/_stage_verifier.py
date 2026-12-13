"""Issue a read-only verdict for all obligations due at a release stage."""

from dataclasses import dataclass
from pathlib import Path

from ._root_preview import Doc, Target, byte_digest, digest_of
from ._stage_evidence import OwnerEvidence, enrolled_keys, owner_claims, verify_evidence
from ._stage_metadata import metadata_reader, object_path, observe
from .delivery.checkout import ApprovedCheckout, approved_checkout
from .errors import Refused
from .models import Requirement
from .trust import resolve_approval


@dataclass(frozen=True)
class StageReview:
    """Trusted local inputs for re-evaluating a stage immediately before dispatch."""

    directory: Path
    digest: str
    enrollment: Path
    target: Target


@dataclass(frozen=True)
class StageScope:
    """Bind stage evidence to one descriptor and one registered target."""

    descriptor: str
    target_uid: str
    stage: str


@dataclass
class RowCheck:
    """One released obligation and its observations during the verdict."""

    row: Requirement
    consumers: list[Doc]
    result: Doc
    token: OwnerEvidence | None = None

    @classmethod
    def select(
        cls, row: Requirement, ordering: dict[str, int], selected: int
    ) -> "RowCheck":
        consumers: list[Doc] = []
        if ordering[row["stage"]] <= selected:
            # Classified early delivery advances first use. Later consumers
            # add obligations when their own stage arrives.
            due = max(selected, ordering[row["deadline"]])
            consumers = [c for c in row["consumers"] if ordering[c["stage"]] <= due]
        return cls(
            row,
            consumers,
            {
                "requirement": row,
                "requirementDigest": digest_of(row),
                "status": "future" if not consumers else "blocked",
            },
        )

    def observe(self, socket: Path) -> dict[str, str] | None:
        row = self.row
        path = object_path(row["kind"], row["name"], row["namespace"])
        return observe(socket, path, row["name"], row["namespace"])

    def evidence_scope(self, scope: StageScope, identity: dict[str, str]) -> Doc:
        return {
            "schemaVersion": 1,
            "descriptor": scope.descriptor,
            "targetUid": scope.target_uid,
            "stage": scope.stage,
            "requirementDigest": self.result["requirementDigest"],
            "object": identity,
            "consumers": self.consumers,
        }

    def check(
        self, socket: Path, scope: StageScope, evidence: Path, keys: list[Doc]
    ) -> None:
        if not self.consumers:
            return
        try:
            identity = self.observe(socket)
            if identity is None:
                if all(c["optional"] for c in self.consumers):
                    self.result["status"] = "optional-absent"
                else:
                    self.result["remediation"] = (
                        "required object absent; follow the released owner procedure"
                    )
                return
            expected = self.evidence_scope(scope, identity)
            claims = owner_claims(expected, self.row["role"])
            self.result.update(evidenceScope=expected, evidenceJWT=claims)
            self.token = verify_evidence(
                evidence, keys, expected["requirementDigest"], claims
            )
            self.result["status"] = "verified"
        except Refused as exc:
            self.result["remediation"] = str(exc)

    def recheck(self, socket: Path) -> None:
        if self.result["status"] not in {"verified", "optional-absent"}:
            return
        try:
            expected = self.result.get("evidenceScope", {}).get("object")
            if self.observe(socket) != expected:
                raise Refused(
                    "object identity or version changed; repeat stage verification"
                )
        except Refused as exc:
            self.result.update(status="blocked", remediation=str(exc))

    def recheck_token(self) -> None:
        if self.token is not None and self.result["status"] == "verified":
            try:
                self.token.verify()
            except Refused as exc:
                self.result.update(status="blocked", remediation=str(exc))


def check_target(socket: Path, uid: str) -> None:
    identity = observe(socket, "/api/v1/namespaces/kube-system", "kube-system")
    if identity is None or identity["uid"] != uid:
        raise Refused("selected cluster differs from registered UID")


def verify_stage(review: StageReview, stage: str, evidence: Path) -> Doc:
    """Revalidate the selected stage from retained bytes and current observations.

    A blocked report is ineligible. A successful report is a point-in-time
    observation. Dispatch must call this function again under its own authority.
    """
    checked = approved_checkout(review.directory, review.digest, review.enrollment)
    return verify_approved_stage(review, checked, stage, evidence)


def verify_approved_stage(
    review: StageReview, checked: ApprovedCheckout, stage: str, evidence: Path
) -> Doc:
    """Reuse the already verified retained graph and recheck approval before returning."""
    scope = StageScope(review.digest, review.target.uid, stage)
    rows = selected_rows(checked, stage)
    has_due_rows = any(row.consumers for row in rows)
    keys = enrolled_keys(review.enrollment) if has_due_rows else []
    connection = review.target.connection()
    with metadata_reader(review.target) as socket:
        check_target(socket, scope.target_uid)
        for row in rows:
            row.check(socket, scope, evidence, keys)
        for row in rows:
            row.recheck(socket)
        check_target(socket, scope.target_uid)
    if (
        resolve_approval(review.enrollment, review.digest, retained=review.directory)
        != checked.approval
    ):
        raise Refused("release approval changed; refresh the Operations review")
    if review.target.connection() != connection:
        raise Refused(
            "registered Kubernetes connection changed; repeat stage verification"
        )
    if has_due_rows and enrolled_keys(review.enrollment) != keys:
        raise Refused("owner enrollment changed; repeat stage verification")
    for row in rows:
        row.recheck_token()
    return {
        "schemaVersion": 1,
        "descriptor": scope.descriptor,
        "targetUid": scope.target_uid,
        "stage": scope.stage,
        "approvalPolicyDigest": byte_digest(checked.approval.policy_bytes),
        "eligible": all(row.result["status"] != "blocked" for row in rows),
        "rows": [row.result for row in rows],
    }


def selected_rows(checked: ApprovedCheckout, stage: str) -> list[RowCheck]:
    """Select the same rows for verifier reads and observer enrollment."""
    ordering = {name: index for index, name in enumerate(checked.stages)}
    if stage not in ordering:
        raise Refused("unknown stage; select a stage from the approved release")
    return [
        RowCheck.select(row, ordering, ordering[stage])
        for group in ("requirements", "controllerReadiness")
        for row in checked.handoff[group]
    ]


def reader_roles(directory: Path, digest: str, enrollment: Path, stage: str) -> Doc:
    """Preview unbound, named GET privileges for the approved release stage."""
    checked = approved_checkout(directory, digest, enrollment)
    permissions: dict[str, dict[str, set[str]]] = {}
    for entry in selected_rows(checked, stage):
        if entry.consumers:
            row = entry.row
            path = object_path(row["kind"], row["name"], row["namespace"])
            resource = path.split("/")[-2]
            permissions.setdefault(row["namespace"], {}).setdefault(
                resource, set()
            ).add(row["name"])
    roles = [
        {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "checkout-stage-reader", "namespace": namespace},
            "rules": [
                {
                    "apiGroups": [""],
                    "resources": [resource],
                    "resourceNames": sorted(names),
                    "verbs": ["get"],
                }
                for resource, names in sorted(resources.items())
            ],
        }
        for namespace, resources in sorted(permissions.items())
    ]
    return {"apiVersion": "v1", "kind": "List", "items": roles}
