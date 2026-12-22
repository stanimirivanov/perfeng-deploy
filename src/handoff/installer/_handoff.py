"""Retain local observations and match independent Infrastructure review."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import os

from handoff._private import write_private
from handoff._root_preview import Doc, Target, matches
from handoff._root_create import valid_uid
from handoff._root_sync import matches_member
from handoff._root_sync_policy import TRACKING, tracking
from handoff._validation import mapping
from handoff.canonical_json import encode, parse_json
from handoff.delivery.checkout import ApprovedCheckout
from ._checks import access
from ._image import selected


def retain(path: Path, result: object) -> None:
    """Commit a complete result once. Never replace a different earlier observation."""
    data = encode(result) + b"\n"
    with TemporaryDirectory(dir=path.parent) as tmp:
        pending = Path(tmp) / "result"
        write_private(pending, data)
        try:
            os.link(pending, path)
        except FileExistsError:
            access(
                not path.is_symlink() and path.is_file() and path.read_bytes() == data,
                "Operations: reconcile the original session result",
            )


def _result(session: Path, outcome: Doc, name: str) -> Doc:
    path = session / (name + ".json")
    remedy = "Infrastructure: restore the reviewed " + name + " result"
    access(path.is_file() and not path.is_symlink(), remedy)
    data = path.read_bytes()
    access(sha256(data).hexdigest() == outcome.get(name + "Sha256"), remedy)
    result = parse_json(data)
    access(
        result.get("checked") == name
        and result.get("result") == "passed"
        and result.get("descriptor") == outcome["descriptor"],
        remedy,
    )
    return result


def reviewed(
    session: Path, outcome: Doc, checked: ApprovedCheckout, target: Target
) -> None:
    """Revalidate both pre-reservation observations and the independent observer."""
    vacancy = _result(session, outcome, "vacancy")
    reader = _result(session, outcome, "image-reader")
    access(
        vacancy.get("target")
        == "perfeng/" + target.context.removeprefix("kind-perfeng-")
        and reader.get("image") == selected(checked),
        "Infrastructure: restore the original target and approved image",
    )
    verify_observer(target, outcome)


def verify_observer(target: Target, outcome: Doc) -> None:
    actor = target.actor()
    access(
        actor.get("username") == "system:serviceaccount:perf-platform:stage-observer"
        and valid_uid(actor.get("uid"))
        and actor["uid"] == outcome.get("observerUid"),
        "Infrastructure: restore the enrolled observer",
    )


def foundation_graph(
    session: Path, checked: ApprovedCheckout, target: Target, digest: str
) -> Doc:
    """Consume only members still owned by the original successful sync."""
    path = session / "activation/root-members.json"
    remedy = (
        "Infrastructure: reconcile the original root members before foundation delivery"
    )
    access(path.is_file() and not path.is_symlink(), remedy)
    checkpoint = parse_json(path.read_bytes())
    root = target.get("Application", checked.root["metadata"]["name"]) or {}
    state = mapping(
        mapping(root.get("status"), "root status").get("operationState"), "root sync"
    )
    operation = mapping(state.get("operation"), "root operation")
    access(
        checkpoint.get("descriptor") == digest
        and checkpoint.get("targetUid") == target.uid
        and valid_uid(checkpoint.get("rootUid"))
        and root.get("metadata", {}).get("uid") == checkpoint["rootUid"]
        and matches(checked.root, root)
        and state.get("phase") == "Succeeded"
        and bool(state.get("startedAt"))
        and bool(checkpoint.get("operation"))
        and state["startedAt"] == checkpoint.get("startedAt")
        and operation.get("info") == [checkpoint.get("operation")],
        remedy,
    )
    members = [
        _member(target, checked.root, parse_json(raw))
        for raw in checked.enrollment.values()
    ]
    access(members == checkpoint.get("members"), remedy)
    return {"rootUid": checkpoint["rootUid"], "members": members}


def _member(target: Target, root: Doc, desired: Doc) -> Doc:
    kind, name = desired["kind"], desired["metadata"]["name"]
    live = target.get(kind, name) or {}
    meta = live.get("metadata", {})
    access(
        valid_uid(meta.get("uid"))
        and not meta.get("deletionTimestamp")
        and mapping(meta.get("annotations", {}), "member annotations").get(TRACKING)
        == tracking(root, desired)
        and matches_member(desired, live),
        "Infrastructure: missing or replaced root member " + name,
    )
    return {"kind": kind, "name": name, "uid": meta["uid"]}
