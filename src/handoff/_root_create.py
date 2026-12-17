"""Authorize and recover one named checkout root while admission holds sync."""

from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
import re

from ._root_hold import API, CREATOR, create_policy
from ._root_preview import Doc, Target, byte_digest, matches, preview
from ._validation import require
from .canonical_json import parse_json
from .errors import Refused
from .trust import resolve_approval


def guard_spec(resource: Doc) -> Doc:
    spec: Doc = deepcopy(resource["spec"])
    constraints = spec.get("matchConstraints")
    if constraints is not None:
        if constraints.get("matchPolicy") == "Equivalent":
            del constraints["matchPolicy"]
        for key in ("namespaceSelector", "objectSelector"):
            if constraints.get(key) == {}:
                del constraints[key]
        for rule in constraints["resourceRules"]:
            if rule.get("scope") == "*":
                del rule["scope"]
    return spec


def read_guards(target: Target, expected: list[Doc]) -> list[Doc]:
    guards = []
    for desired in expected:
        name = desired["metadata"]["name"]
        live = target.get(desired["kind"], name)
        if not live or not guard_matches(live, desired):
            raise Refused(
                f"checkout guard {name} differs; ask Infrastructure to verify admission"
            )
        guards.append(live)
    return guards


def guard_matches(live: Doc, desired: Doc) -> bool:
    meta = live["metadata"]
    return (
        live.get("apiVersion") == desired["apiVersion"]
        and bool(meta.get("uid"))
        and type(meta.get("generation")) is int
        and meta["generation"] >= 1
        and not meta.get("deletionTimestamp")
        and isinstance(live.get("spec"), dict)
        and guard_spec(live) == guard_spec(desired)
        and (live["kind"] != "ValidatingAdmissionPolicy" or policy_ready(live))
    )


def policy_ready(live: Doc) -> bool:
    status = live.get("status", {})
    type_check = status.get("typeChecking")
    generation = live["metadata"].get("generation")
    return (
        type(generation) is int
        and status.get("observedGeneration") == generation
        and isinstance(type_check, dict)
        and not type_check.get("expressionWarnings")
    )


@dataclass(frozen=True)
class CreateReview:
    """The retained release, Operations enrollment and read-only target registration."""

    directory: Path
    digest: str
    enrollment: Path
    target: Target

    def inspect(self, project_uid: str) -> tuple[Doc, list[Doc]]:
        report = preview(
            self.directory, self.digest, self.target, self.enrollment, project_uid
        )
        guards = report.pop("admission")["items"]
        require(
            all(row["observation"] == "absent" for row in report["children"]),
            "checkout members already exist; keep sync held and ask Operations to review",
        )
        return report, guards

    def check_approval(self, report: Doc) -> None:
        approval = resolve_approval(
            self.enrollment, self.digest, retained=self.directory
        )
        require(
            byte_digest(approval.policy_bytes) == report["approval"]["policyDigest"],
            "release approval changed; refresh the Operations review",
        )


def valid_uid(value: object) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[a-z0-9-]{1,128}", value))


def owner_reference(target: Target, writer_uid: str) -> Doc:
    """Use the authenticated ServiceAccount's API-issued UID as the root owner."""
    name = CREATOR.rsplit(":", 1)[1]
    account = target.get("ServiceAccount", name)
    require(
        account is not None
        and valid_uid(writer_uid)
        and account["metadata"].get("uid") == writer_uid
        and not account["metadata"].get("deletionTimestamp"),
        "dedicated root creator ServiceAccount identity changed or unavailable",
    )
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "name": name,
        "uid": writer_uid,
    }


def create_request(report: Doc, owner: Doc) -> Doc:
    root: Doc = deepcopy(report["root"]["desired"])
    require(
        "ownerReferences" not in root["metadata"],
        "release root already declares ownership",
    )
    root["metadata"]["ownerReferences"] = [owner]
    return root


PROJECT = "perfeng.io/project-uid"
WRITER = "perfeng.io/creator-uid"


def reviewed_policy(
    report: Doc, hold: Doc, root: Doc, guards: list[Doc], resource_version: str
) -> Doc:
    """Render the Kubernetes object Operations reviews and replaces using UID and version."""
    writer_uid = root["metadata"]["ownerReferences"][0]["uid"]
    replacement = create_policy(hold, root, writer_uid)
    annotations = {
        PROJECT: report["project"]["uid"],
        WRITER: writer_uid,
        "perfeng.io/cluster-uid": report["clusterUid"],
        "perfeng.io/descriptor": report["descriptor"],
        "perfeng.io/approval-policy": report["approval"]["policyDigest"],
    }
    # Both the policy and binding APIs increment generation for a spec change.
    # The reviewed replacement changes exactly one spec; a later restoration of
    # identical content must not hide an intervening change to admission.
    under_hold = guard_spec(guards[0]) == guard_spec(hold)
    for guard in guards:
        resource = guard["metadata"]["name"].removeprefix("perfeng-checkout-hold-")
        kind = "binding" if guard["kind"].endswith("Binding") else "policy"
        key = f"perfeng.io/{resource}-{kind}"
        annotations[key + "-uid"] = guard["metadata"]["uid"]
        generation = guard["metadata"]["generation"]
        if guard is guards[0] and under_hold:
            generation += 1
        annotations[key + "-generation"] = str(generation)
    replacement["metadata"].update(
        uid=guards[0]["metadata"]["uid"],
        resourceVersion=resource_version,
        annotations=annotations,
    )
    return replacement


def render_transition(review: CreateReview, project_uid: str, writer_uid: str) -> Doc:
    """Render a conditional policy replacement for Operations to review independently."""
    report, expected = review.inspect(project_uid)
    guards = read_guards(review.target, expected)
    root = report["root"]
    require(
        root["observation"] == "absent"
        and review.target.get("Application", root["name"]) is None,
        "root already exists under the hold; ask Operations to establish ownership",
    )
    owner = owner_reference(review.target, writer_uid)
    replacement = reviewed_policy(
        report,
        expected[0],
        create_request(report, owner),
        guards,
        guards[0]["metadata"]["resourceVersion"],
    )
    review.target.check_identity()
    review.check_approval(report)
    return {**report, "replaceApplicationPolicy": replacement}


def read_policy(path: Path) -> Doc:
    # Bound input before parsing a native Kubernetes admission policy.
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    require(len(raw) <= 1024 * 1024, "oversized reviewed admission policy")
    policy = parse_json(raw)
    metadata = policy.get("metadata")
    if not isinstance(metadata, dict):
        raise Refused("invalid reviewed admission policy metadata")
    annotations = metadata.get("annotations")
    require(
        policy.get("apiVersion") == API
        and policy.get("kind") == "ValidatingAdmissionPolicy"
        and isinstance(metadata.get("resourceVersion"), str)
        and bool(metadata["resourceVersion"])
        and isinstance(annotations, dict)
        and valid_uid(annotations.get(PROJECT))
        and valid_uid(annotations.get(WRITER)),
        "invalid reviewed admission policy; request the Operations-reviewed object",
    )
    return policy


def check_owned(root: Doc, live: Doc) -> str:
    meta = live["metadata"]
    uid = meta.get("uid")
    if (
        not isinstance(uid, str)
        or not valid_uid(uid)
        or not matches(root, live)
        or meta.get("annotations", {}) != root["metadata"].get("annotations", {})
        or meta.get("labels", {}) != root["metadata"].get("labels", {})
        or meta.get("ownerReferences") != root["metadata"]["ownerReferences"]
        or meta.get("finalizers")
        or live.get("status", {}).get("operationState")
    ):
        raise Refused(
            "root ownership or state is ambiguous; keep sync held and ask Operations to reconcile"
        )
    return uid


def inspect_activated(review: CreateReview, policy: Doc) -> tuple[Doc, str | None]:
    metadata = policy["metadata"]
    annotations = metadata["annotations"]
    report, expected = review.inspect(annotations[PROJECT])
    owner = owner_reference(review.target, annotations[WRITER])
    root = create_request(report, owner)
    hold = expected[0]
    expected[0] = create_policy(hold, root, owner["uid"])
    guards = read_guards(review.target, expected)
    live_meta = guards[0]["metadata"]
    require(live_meta["uid"] == metadata.get("uid"), "checkout guard identity changed")
    require(
        reviewed_policy(report, hold, root, guards, metadata["resourceVersion"])
        == policy
        and all(
            live_meta.get("annotations", {}).get(k) == v for k, v in annotations.items()
        ),
        "approved preview changed or reviewed admission policy is not installed",
    )
    live = review.target.get("Application", root["metadata"]["name"])
    uid = None if live is None else check_owned(root, live)
    review.target.check_identity()
    review.check_approval(report)
    return root, uid


def create_root(
    review: CreateReview, authorization_path: Path, writer_config: Path
) -> Doc:
    """Submit one CREATE and use independent target reads for the result, including on retry."""
    policy = read_policy(authorization_path)
    pins = policy["metadata"]["annotations"]
    require(
        writer_config.is_file()
        and writer_config.resolve() != review.target.kubeconfig.resolve(),
        "supply the separate Operations-issued root creator kubeconfig",
    )
    writer = Target(writer_config, review.target.context, review.target.uid)
    require(
        writer.same_server(review.target),
        "writer connection differs from the registered target",
    )
    writer.check_identity()
    actor = writer.actor()
    require(
        (actor.get("username"), actor.get("uid")) == (CREATOR, pins[WRITER]),
        "unexpected root creator; use the approved dedicated writer credential",
    )
    root, uid = inspect_activated(review, policy)
    submission = "none"
    if uid is None:
        submission = writer.submit_root(root)
        _, uid = inspect_activated(review, policy)
        require(
            uid,
            "root CREATE has no verified effect; keep sync held and retry only under current authorization",
        )
    return {
        "clusterUid": review.target.uid,
        "projectUid": pins[PROJECT],
        "root": root["metadata"]["name"],
        "rootUid": uid,
        "ownerReference": root["metadata"]["ownerReferences"][0],
        "submission": submission,
        "sync": "held",
    }
