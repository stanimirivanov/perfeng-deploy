"""Authorize and recover one named checkout root while admission holds sync."""

from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
import re

from ._root_hold import ATTEMPT, CREATOR, create_policy
from ._root_preview import Doc, Target, byte_digest, digest_of, matches, preview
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


def guard_uids(guards: list[Doc]) -> dict[str, str]:
    return {
        f"{item['kind']}/{item['metadata']['name']}": item["metadata"]["uid"]
        for item in guards
    }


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


def authorization(report: Doc, writer_uid: str, guards: dict[str, str]) -> Doc:
    root = report["root"]
    absent_root = {key: root[key] for key in ("kind", "name", "desired")}
    absent_root["observation"] = "absent"
    return {
        "schemaVersion": 1,
        "previewDigest": digest_of({**report, "root": absent_root}),
        "projectUid": report["project"]["uid"],
        "writerUid": writer_uid,
        "guardUids": guards,
    }


def create_request(report: Doc, grant: Doc) -> Doc:
    root: Doc = deepcopy(report["root"]["desired"])
    root["metadata"].setdefault("annotations", {})[ATTEMPT] = digest_of(grant)
    return root


def render_transition(review: CreateReview, project_uid: str, writer_uid: str) -> Doc:
    """Render a conditional policy replacement for Operations to review independently."""
    require(
        valid_uid(writer_uid), "supply the dedicated root creator ServiceAccount UID"
    )
    report, expected = review.inspect(project_uid)
    guards = read_guards(review.target, expected)
    root = report["root"]
    require(
        root["observation"] == "absent"
        and review.target.get("Application", root["name"]) is None,
        "root already exists under the hold; ask Operations to establish ownership",
    )
    review.target.check_identity()
    review.check_approval(report)
    grant = authorization(report, writer_uid, guard_uids(guards))
    replacement = create_policy(expected[0], create_request(report, grant), writer_uid)
    replacement["metadata"]["resourceVersion"] = guards[0]["metadata"][
        "resourceVersion"
    ]
    return {
        **report,
        "createAuthorization": grant,
        "replaceApplicationPolicy": replacement,
    }


def valid_uid(value: object) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(r"[a-z0-9-]{1,128}", value))


def read_authorization(path: Path) -> Doc:
    with path.open("rb") as stream:
        raw = stream.read(16385)
    require(len(raw) <= 16384, "oversized root-create authorization")
    grant = parse_json(raw)
    guards = grant.get("guardUids")
    preview_digest = grant.get("previewDigest")
    require(
        type(grant.get("schemaVersion")) is int
        and grant["schemaVersion"] == 1
        and all(valid_uid(grant.get(key)) for key in ("projectUid", "writerUid"))
        and isinstance(guards, dict)
        and len(guards) == 4
        and all(valid_uid(uid) for uid in guards.values())
        and isinstance(preview_digest, str)
        and re.fullmatch(r"sha256:[a-f0-9]{64}", preview_digest),
        "invalid root-create authorization; request a current Operations decision",
    )
    return grant


def check_owned(root: Doc, live: Doc) -> str:
    meta = live["metadata"]
    uid = meta.get("uid")
    if (
        not isinstance(uid, str)
        or not valid_uid(uid)
        or not matches(root, live)
        or meta.get("annotations", {}) != root["metadata"]["annotations"]
        or meta.get("labels", {}) != root["metadata"].get("labels", {})
        or meta.get("ownerReferences")
        or meta.get("finalizers")
        or live.get("status", {}).get("operationState")
    ):
        raise Refused(
            "root ownership or state is ambiguous; keep sync held and ask Operations to reconcile"
        )
    return uid


def inspect_activated(review: CreateReview, grant: Doc) -> tuple[Doc, str | None]:
    report, expected = review.inspect(grant["projectUid"])
    root = create_request(report, grant)
    expected[0] = create_policy(expected[0], root, grant["writerUid"])
    require(
        authorization(report, grant["writerUid"], grant["guardUids"]) == grant,
        "approved preview changed; ask Operations for a current root-create decision",
    )
    guards = read_guards(review.target, expected)
    require(
        guard_uids(guards) == grant["guardUids"],
        "checkout guard identity changed; keep sync held",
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
    grant = read_authorization(authorization_path)
    require(
        writer_config.is_file()
        and writer_config.resolve() != review.target.kubeconfig.resolve(),
        "supply the separate Operations-issued root creator kubeconfig",
    )
    writer = Target(writer_config, review.target.context, review.target.uid)
    writer.check_identity()
    actor = writer.actor()
    require(
        (actor.get("username"), actor.get("uid")) == (CREATOR, grant["writerUid"]),
        "unexpected root creator; use the approved dedicated writer credential",
    )
    root, uid = inspect_activated(review, grant)
    submission = "none"
    if uid is None:
        submission = writer.submit_root(root)
        _, uid = inspect_activated(review, grant)
        require(
            uid,
            "root CREATE has no verified effect; keep sync held and retry only under current authorization",
        )
    return {
        "clusterUid": review.target.uid,
        "projectUid": grant["projectUid"],
        "root": root["metadata"]["name"],
        "rootUid": uid,
        "attempt": root["metadata"]["annotations"][ATTEMPT],
        "submission": submission,
        "sync": "held",
    }
