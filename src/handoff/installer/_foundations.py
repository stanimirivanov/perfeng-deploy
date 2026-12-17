"""One disposable foundation transition per invocation."""

from pathlib import Path
from subprocess import SubprocessError  # noqa: S404 -- bounded writer failures
from tempfile import TemporaryDirectory

from handoff._root_preview import Doc, Target
from handoff._validation import required_text
from handoff.canonical_json import encode, parse_json
from handoff.delivery.checkout import approved_checkout
from handoff.errors import Refused
from handoff.storage import ServerInput

from ._access import Target as Registered
from ._checks import access
from ._worklist import worklist

_SERVER = "perfeng-s3-server-auth-v3"
_NS = "perf-platform"


def _writer(session: Path, tmp: Path, uid: str, name: str, writer_uid: str) -> Target:
    actor = {
        "storage": "perf-platform:perfeng-e3-secret-writer",
        "sync": "argocd:foundation-sync",
    }[name]
    observer = Target.from_registration(session / "workloads/registration.json")
    access(observer.uid == uid, "Infrastructure: restore the registered observer")
    connection = Registered(uid, observer.context).snapshot(
        observer.kubeconfig,
        session / "foundations" / (name + ".kubeconfig"),
        tmp,
        session / "enrollment",
    )
    target = Target(connection.path, connection.context, uid)
    target.check_identity()
    identity = target.actor()
    access(
        identity["username"] == "system:serviceaccount:" + actor
        and identity["uid"] == required_text(writer_uid, "writer UID"),
        "Infrastructure: restore the approved foundation writer",
    )
    return target


def _storage(session: Path, tmp: Path, grant: Doc) -> Doc:
    report = worklist(session, "foundations")
    (item,) = [
        r
        for r in report["rows"]
        if r["requirement"]["name"] == _SERVER
        and r["requirement"]["stage"] == "foundations"
    ]
    row = item["requirement"]
    access(
        row["kind"] == "Secret"
        and row["namespace"] == _NS
        and row["keys"] == ["s3.json"]
        and not row["wholeObject"]
        and not row["optional"]
        and row["role"] == "Storage and Operations"
        and item["source"] == "external"
        and any(
            c["name"] == "seaweedfs" and c["kind"] == "StatefulSet"
            for c in row["consumers"]
        ),
        "Storage: verify the released server requirement",
    )
    access(
        item["action"] == "owner-delivery" and item.get("absent") is True,
        "Storage: use read-only recovery for an existing or uncertain object",
    )
    target = _writer(
        session,
        tmp,
        report["targetUid"],
        "storage",
        grant["storageUid"],
    )
    scope = dict(
        descriptor=report["descriptor"],
        targetUid=target.uid,
        requirementDigest=item["requirementDigest"],
        namespace=_NS,
        secretName=_SERVER,
        secretKey="s3.json",
    )
    parameter = parse_json(
        target.kubectl("-n", _NS, "get", "configmap", "e3-first-create", "-o", "json")
    )
    claim = parse_json(
        target.kubectl(
            "-n", _NS, "get", "configmap", "e3-server-dispatch", "-o", "json"
        )
    )
    access(
        parameter["data"]["attempt"] == required_text(grant["attempt"], "attempt")
        and parameter["data"]["packageVersion"]
        == required_text(grant["packageVersion"], "package version"),
        "Storage: restore the approved attempt",
    )
    ServerInput(
        config=target.kubeconfig,
        package=session / "foundations/package",
        trust=session / "enrollment/first-create",
        scope=scope,
    ).create(
        actor=dict(
            username="system:serviceaccount:perf-platform:perfeng-e3-secret-writer",
            uid=grant["storageUid"],
        ),
        parameter=parameter,
        claim=claim,
    )
    return {"name": _SERVER, "status": "obtain independent Storage evidence"}


def _patch(live: Doc, desired: Doc, uid: str) -> bytes | None:
    meta = live["metadata"]
    access(
        meta["uid"] == required_text(uid, "Application UID")
        and not meta.get("deletionTimestamp")
        and not live.get("operation")
        and live["spec"] == desired["spec"],
        "Operations: inspect changed or busy Application",
    )
    version = required_text(meta["resourceVersion"], "Application resource version")
    revision = desired["spec"]["source"]["targetRevision"]
    status = live["status"]
    sync = status["sync"]
    access(
        sync["revision"] == revision,
        "Operations: wait for comparison of the approved revision",
    )
    actor = "system:serviceaccount:argocd:foundation-sync"
    if sync["status"] == "Synced":
        state = status["operationState"]
        operation = state["operation"]
        access(
            status["health"]["status"] == "Healthy"
            and state["phase"] == "Succeeded"
            and state["syncResult"]["revision"] == revision
            and operation["initiatedBy"]["username"] == actor
            and operation["sync"]["revision"] == revision,
            "Operations: verify the original foundation sync",
        )
        return None
    access(
        sync["status"] == "OutOfSync" and not status.get("operationState"),
        "Operations: inspect prior sync before recovery",
    )
    return encode(
        [
            {"op": "test", "path": "/metadata/uid", "value": uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": version},
            {
                "op": "add",
                "path": "/operation",
                "value": {
                    "initiatedBy": {"username": actor},
                    "sync": {"revision": revision},
                },
            },
        ]
    )


def _sync(session: Path, tmp: Path, grant: Doc, command: str) -> Doc:
    name = "perfeng-checkout-439-" + command.removeprefix("sync-")
    digest = grant["descriptor"]
    checked = approved_checkout(session / "anonymous", digest, session / "enrollment")
    access(
        any(
            r["name"] == name and r["stage"] == "foundations"
            for r in checked.index["applications"]
        ),
        "Operations: verify the selected foundation",
    )
    (app,) = [
        doc
        for raw in checked.enrollment.values()
        if (doc := parse_json(raw)).get("kind") == "Application"
        and doc["metadata"]["name"] == name
    ]
    target = _writer(
        session,
        tmp,
        grant["targetUid"],
        "sync",
        grant["syncUid"],
    )
    patch = _patch(
        target.get("Application", name) or {}, app, grant["applications"][name]
    )
    report = worklist(session, "foundations")
    access(
        report["eligible"] is True
        and report["targetUid"] == target.uid
        and report["descriptor"] == digest,
        "stage evidence incomplete or stale",
    )
    if patch is None:
        return {"application": name, "status": "already complete"}
    target.kubectl(
        "-n",
        "argocd",
        "patch",
        "applications.argoproj.io",
        name,
        "--type=json",
        "--patch-file=/dev/stdin",
        "-o",
        "name",
        data=patch,
    )
    return {"application": name, "status": "submitted"}


def foundation(session: Path, command: str) -> Doc:
    """Check the target and current enrollment before one named write."""
    try:
        enrollment = session / "enrollment"
        grant = parse_json((enrollment / "foundations.json").read_bytes())
        approved = parse_json((enrollment / "activation.json").read_bytes())
        access(
            all(grant[k] == approved[k] for k in ("descriptor", "targetUid")),
            "Operations: review the current release and target",
        )
        with TemporaryDirectory(dir=session) as tmp:
            if command == "deliver-seaweedfs":
                return _storage(session, Path(tmp), grant)
            return _sync(session, Path(tmp), grant, command)
    except Refused:
        raise
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        SubprocessError,
    ) as exc:
        raise Refused(
            "Operations: inspect the original claim and Application before recovery"
        ) from exc
