"""Authorize and recover one native Argo root sync on an enrolled target."""

from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
import subprocess  # noqa: S404 -- handle the existing kubectl adapter
from time import monotonic, sleep

from ._root_create import (
    PROJECT,
    WRITER,
    CreateReview,
    create_request,
    owner_reference,
    read_guards,
    reviewed_policy,
    valid_uid,
)
from ._root_hold import CONTROLLER, create_policy
from ._root_preview import Doc, Target, digest_of, matches, preview
from ._root_sync_policy import (
    SYNC_WRITER,
    TRACKING,
    SyncAdmission,
    root_sync_policy,
    tracking,
)
from ._stage_verifier import StageReview, verify_stage
from ._validation import require
from .canonical_json import encode, parse_json
from .delivery.checkout import approved_checkout
from .errors import Refused

ANNOTATION = "perfeng.io/root-sync-review"
POLICIES = (0, 2)


@dataclass(frozen=True)
class SyncReview:
    """The independently approved release, #82 grant and current stage evidence."""

    create: CreateReview
    grant: Doc
    evidence: Path

    @property
    def target(self) -> Target:
        return self.create.target

    def stage(self, policy: str) -> None:
        create = self.create
        verdict = verify_stage(
            StageReview(
                create.directory, create.digest, create.enrollment, create.target
            ),
            "root",
            self.evidence,
        )
        require(
            verdict["eligible"] and verdict["approvalPolicyDigest"] == policy,
            "root stage evidence is blocked or approval changed; rerun verify-stage and refresh authorization",
        )

    def inspect(self) -> tuple[Doc, list[Doc], Doc, list[Doc]]:
        create = self.create
        pins = self.grant["metadata"]["annotations"]
        report = preview(
            create.directory,
            create.digest,
            self.target,
            create.enrollment,
            pins[PROJECT],
        )
        checked = approved_checkout(create.directory, create.digest, create.enrollment)
        require(
            (pins.get("perfeng.io/descriptor"), pins.get("perfeng.io/cluster-uid"))
            == (create.digest, self.target.uid)
            and isinstance(pins.get("perfeng.io/approval-policy"), str),
            "root-create checkpoint scope differs from the current approved release",
        )
        root = create_request(report, owner_reference(self.target, pins[WRITER]))
        members = [parse_json(value) for value in checked.enrollment.values()]
        live = self.target.get("Application", root["metadata"]["name"])
        if live is None or not valid_root(live, root):
            raise Refused("root identity or ownership is ambiguous; keep sync held")
        return report, report["admission"]["items"], live, members


def valid_root(live: Doc | None, desired: Doc) -> bool:
    if live is None or not valid_uid(live["metadata"].get("uid")):
        return False
    return matches(
        desired, {k: v for k, v in live.items() if k != "operation"}
    ) and all(
        live["metadata"].get(key, default) == desired["metadata"].get(key, default)
        for key, default in (
            ("annotations", {}),
            ("labels", {}),
            ("ownerReferences", []),
            ("finalizers", []),
        )
    )


def service_account_uid(target: Target, username: str) -> str:
    account = target.get("ServiceAccount", username.rsplit(":", 1)[1])
    if account is None or account["metadata"].get("deletionTimestamp"):
        raise Refused("sync ServiceAccount unavailable")
    uid: str = account["metadata"].get("uid", "")
    require(valid_uid(uid), "sync ServiceAccount has no valid UID")
    return uid


def scope(review: SyncReview, report: Doc, live: Doc, members: list[Doc]) -> Doc:
    """Bind the reviewed add-only diff to its current release and target."""
    return {
        "descriptor": review.create.digest,
        "approvalPolicyDigest": report["approval"]["policyDigest"],
        "createPolicyDigest": digest_of(review.grant),
        "clusterUid": review.target.uid,
        "projectUid": report["project"]["uid"],
        "projectSpecDigest": report["project"]["specDigest"],
        "rootUid": live["metadata"]["uid"],
        "rootSpecDigest": digest_of(live["spec"]),
        "adds": [digest_of(item) for item in members],
    }


def operation_for(live: Doc, selection: Doc) -> Doc:
    return {
        "initiatedBy": {"username": SYNC_WRITER},
        "info": [{"name": "reviewed-root-diff", "value": digest_of(selection)}],
        "retry": {},
        "sync": {"revision": live["spec"]["source"]["targetRevision"]},
    }


def replacements(admission: SyncAdmission, original: list[Doc]) -> list[Doc]:
    return [
        root_sync_policy(original[0], admission.app_rule()),
        root_sync_policy(original[2], admission.namespace_rule()),
    ]


def observed_members(target: Target, root: Doc, members: list[Doc]) -> list[Doc]:
    found = []
    for item in members:
        kind, name = item["kind"], item["metadata"]["name"]
        live = target.get(kind, name)
        if live is None:
            continue
        meta = live["metadata"]
        require(
            valid_uid(meta.get("uid"))
            and meta.get("annotations", {}).get(TRACKING) == tracking(root, item)
            and not live.get("status", {}).get("operationState")
            and matches_member(item, live),
            f"foreign or ambiguous root member {kind}/{name}; keep foundation sync held",
        )
        found.append({"kind": kind, "name": name, "uid": meta["uid"]})
    return found


def matches_member(desired: Doc, live: Doc) -> bool:
    # Namespace labels and status may be populated by Kubernetes.
    expected = {key: value for key, value in desired.items() if key != "status"}
    return (
        matches(expected, live)
        and not live["metadata"].get("ownerReferences")
        and not live["metadata"].get("deletionTimestamp")
        and not live.get("operation")
        and (desired["kind"] != "Application" or live.get("spec") == desired["spec"])
    )


def check_create_hold(
    review: SyncReview, report: Doc, original: list[Doc], live: Doc
) -> list[Doc]:
    owner = live["metadata"]["ownerReferences"][0]
    desired = create_request(report, owner)
    held = list(original)
    held[0] = create_policy(held[0], desired, owner["uid"])
    before = read_guards(review.target, held)
    prior = review.grant["metadata"]
    historical = {
        **report,
        "approval": {
            **report["approval"],
            "policyDigest": prior["annotations"]["perfeng.io/approval-policy"],
        },
    }
    require(
        before[0]["metadata"]["uid"] == prior.get("uid")
        and reviewed_policy(
            historical, original[0], desired, before, prior["resourceVersion"]
        )
        == review.grant
        and before[0]["metadata"].get("annotations") == prior["annotations"],
        "root-create admission checkpoint no longer matches the original authority",
    )
    return before


def preview_sync(review: SyncReview, writer_uid: str) -> Doc:
    """Render a reviewable diff and the two resourceVersion-bound replacements."""
    report, original, live, members = review.inspect()
    require(
        not live.get("operation") and not live.get("status", {}).get("operationState"),
        "root already records an operation; refuse a new root sync",
    )
    require(
        not observed_members(review.target, live, members),
        "root members already exist; refuse adoption",
    )
    require(
        writer_uid == service_account_uid(review.target, SYNC_WRITER),
        "sync writer UID differs from enrollment",
    )
    selection = scope(review, report, live, members)
    admission = SyncAdmission(
        live,
        members,
        operation_for(live, selection),
        selection["rootUid"],
        writer_uid,
        service_account_uid(review.target, CONTROLLER),
    )
    before = check_create_hold(review, report, original, live)
    pins = {
        ANNOTATION: digest_of(selection),
        "perfeng.io/sync-writer-uid": writer_uid,
        "perfeng.io/sync-controller-uid": admission.controller_uid,
    }
    for guard in before:
        meta = guard["metadata"]
        prefix = "perfeng.io/" + meta["name"]
        if guard["kind"].endswith("Binding"):
            prefix += "-binding"
        pins[prefix + "-uid"] = meta["uid"]
        pins[prefix + "-generation"] = str(
            meta["generation"] + (not guard["kind"].endswith("Binding"))
        )
    approved = replacements(admission, original)
    for position, policy in zip(POLICIES, approved, strict=True):
        prior = before[position]["metadata"]
        policy["metadata"].update(
            uid=prior["uid"], resourceVersion=prior["resourceVersion"], annotations=pins
        )
    review.stage(report["approval"]["policyDigest"])
    return {
        "reviewedDiff": selection,
        "adds": members,
        "operation": admission.operation,
        "replacePolicies": {"apiVersion": "v1", "kind": "List", "items": approved},
    }


def validate_sync_policies(
    review: SyncReview,
    admission: SyncAdmission,
    selection: Doc,
    original: list[Doc],
    approved: list[Doc],
) -> None:
    expected = replacements(admission, original)
    for position, desired, supplied in zip(POLICIES, expected, approved, strict=True):
        meta = supplied.get("metadata", {})
        require(
            supplied
            == {**desired, "metadata": {**meta, "name": desired["metadata"]["name"]}}
            and meta.get("annotations", {}).get(ANNOTATION) == digest_of(selection),
            "reviewed sync policy does not match the current release and root diff",
        )
        original[position] = supplied
    guards = read_guards(review.target, original)
    pins = approved[0]["metadata"]["annotations"]
    require(
        approved[1]["metadata"]["annotations"] == pins,
        "sync policies were reviewed against different checkpoints",
    )
    for guard in guards:
        meta = guard["metadata"]
        prefix = "perfeng.io/" + meta["name"]
        if guard["kind"].endswith("Binding"):
            prefix += "-binding"
        else:
            require(
                meta.get("annotations") == pins,
                "installed sync authorization differs",
            )
        require(
            meta["uid"] == pins.get(prefix + "-uid")
            and str(meta["generation"]) == pins.get(prefix + "-generation"),
            "sync policy or binding changed since the reviewed transition",
        )


def read_sync_list(path: Path) -> list[Doc]:
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024, "oversized reviewed sync policies")
    doc = parse_json(raw)
    items = doc.get("items")
    if (
        doc.get("kind") != "List"
        or not isinstance(items, list)
        or len(items) != 2
        or not all(
            isinstance(item, dict)
            and isinstance(item.get("metadata"), dict)
            and isinstance(item["metadata"].get("annotations"), dict)
            for item in items
        )
    ):
        raise Refused("supply the reviewed native sync policy List")
    return items


def submit(writer: Target, live: Doc, operation: Doc) -> None:
    meta = live["metadata"]
    version = meta.get("resourceVersion")
    require(isinstance(version, str) and version, "root has no current resourceVersion")
    patch = [
        {"op": "test", "path": "/metadata/uid", "value": meta["uid"]},
        {"op": "test", "path": "/metadata/resourceVersion", "value": version},
        {"op": "add", "path": "/operation", "value": operation},
    ]
    # The API may have accepted the operation before the reply was lost.
    with suppress(OSError, subprocess.SubprocessError):
        writer.kubectl(
            "patch",
            "applications.argoproj.io",
            meta["name"],
            "--namespace",
            "argocd",
            "--type=json",
            "--patch-file=/dev/stdin",
            "-o",
            "name",
            data=encode(patch),
        )


def operation_phase(live: Doc, operation: Doc) -> str | None:
    active = live.get("operation")
    state = live.get("status", {}).get("operationState")
    if (active and active != operation) or (
        state and state.get("operation") != operation
    ):
        raise Refused("root has an unrecognized Argo operation; keep sync held")
    if state:
        return str(state["phase"])
    return "Running" if active else None


def sync_result(live: Doc, admission: SyncAdmission) -> Doc:
    """Check that the original operation reconciled exactly the reviewed additions."""
    state: Doc = live["status"]["operationState"]
    result = state.get("syncResult", {})
    expected = {
        (
            "argoproj.io" if item["kind"] == "Application" else "",
            item["kind"],
            item["metadata"]["name"],
            "Synced",
        )
        for item in admission.members
    }
    resources = result.get("resources", [])
    actual = {
        (row.get("group"), row.get("kind"), row.get("name"), row.get("status"))
        for row in resources
    }
    require(
        result.get("revision") == admission.operation["sync"]["revision"]
        and len(resources) == len(expected)
        and actual == expected
        and isinstance(state.get("startedAt"), str)
        and state["startedAt"],
        "Argo success does not match the reviewed root reconciliation",
    )
    return state


def recover(
    review: SyncReview,
    admission: SyncAdmission,
    desired: Doc,
    *,
    requested: bool,
) -> Doc:
    target, root = review.target, admission.root["metadata"]["name"]
    deadline = monotonic() + 55
    while True:
        target.check_identity()
        live = target.get("Application", root)
        if (
            live is None
            or not valid_root(live, desired)
            or live["metadata"]["uid"] != admission.root_uid
        ):
            raise Refused("root changed while observing reconciliation")
        phase = operation_phase(live, admission.operation)
        found = observed_members(target, admission.root, admission.members)
        if phase == "Succeeded" and not live.get("operation"):
            require(
                len(found) == len(admission.members),
                "Argo success lacks the complete owned graph",
            )
            state = sync_result(live, admission)
            return {
                "rootUid": admission.root_uid,
                "operation": admission.operation["info"][0],
                "startedAt": state["startedAt"],
                "submission": "attempted" if requested else "none",
                "members": found,
                "phase": phase,
                "foundationSync": "held",
            }
        require(
            phase in ("Running", "Pending", "Succeeded"),
            "no successful or in-flight reviewed operation; keep sync held",
        )
        require(
            monotonic() < deadline,
            "reviewed Argo operation still in flight; repeat observation",
        )
        sleep(0.5)


def sync_root(review: SyncReview, authorization: Path, writer_config: Path) -> Doc:
    """Revalidate before dispatch or recover through a native Argo checkpoint."""
    approved = read_sync_list(authorization)
    report, original, live, members = review.inspect()
    selection = scope(review, report, live, members)
    writer_uid = service_account_uid(review.target, SYNC_WRITER)
    admission = SyncAdmission(
        live,
        members,
        operation_for(live, selection),
        selection["rootUid"],
        writer_uid,
        service_account_uid(review.target, CONTROLLER),
    )
    validate_sync_policies(review, admission, selection, original, approved)
    desired = create_request(report, live["metadata"]["ownerReferences"][0])
    pending = operation_phase(live, admission.operation)
    if pending is None:
        require(
            not observed_members(review.target, live, members),
            "root members exist before the reviewed operation; refuse adoption",
        )
        require(
            writer_config.is_file()
            and writer_config.resolve() != review.target.kubeconfig.resolve(),
            "supply the separate root sync writer kubeconfig",
        )
        writer = Target(writer_config, review.target.context, review.target.uid)
        require(
            writer.same_server(review.target),
            "sync writer connection differs from the registered target",
        )
        writer.check_identity()
        identity = writer.actor()
        require(
            (identity.get("username"), identity.get("uid"))
            == (SYNC_WRITER, writer_uid),
            "unexpected root sync writer",
        )
        review.stage(report["approval"]["policyDigest"])
        submit(writer, live, admission.operation)
    return recover(review, admission, desired, requested=pending is None)
