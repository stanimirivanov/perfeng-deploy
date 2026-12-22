"""One disposable foundation transition per invocation."""

import os
from pathlib import Path
from subprocess import CalledProcessError, SubprocessError, TimeoutExpired  # noqa: S404 -- bounded writer failures
from tempfile import TemporaryDirectory

from handoff._root_preview import Doc, Target
from handoff._validation import required_text
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import ApprovedCheckout, approved_checkout
from handoff.errors import Code, Refused
from handoff.storage import ServerInput

from ._access import Target as Registered
from ._activation import bind_target
from ._checks import access
from ._project import compare
from ._readiness import Wait, completed, checkpoint, pending, sync_attempt, sync_patch
from ._handoff import verify_observer
from ._worklist import worklist

_BOUNDARY_ERRORS = (
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    SubprocessError,
)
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


def _patch(session: Path, live: Doc, desired: Doc, grant: Doc) -> bytes | None:
    name = desired["metadata"]["name"]
    attempt = sync_attempt(grant, name)
    uid = grant["applications"][name]
    meta = live["metadata"]
    access(
        meta["name"] == name
        and meta["uid"] == required_text(uid, "Application UID")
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
    if sync["status"] == "Synced":
        completed(session, live, revision, attempt)
        return None
    access(
        sync["status"] == "OutOfSync"
        and not status.get("operationState")
        and not status.get("history"),
        "Operations: inspect prior sync before recovery",
    )
    return sync_patch(uid, version, revision, attempt)


def _verify_project(session: Path, checked: ApprovedCheckout, grant: Doc) -> None:
    """Reopen Infrastructure approval and observe with a separate read-only identity."""
    remedy = "Infrastructure: reconcile the foundations AppProject and enrollment before retrying"
    try:
        approval = parse_json((session / "enrollment/activation.json").read_bytes())
        required_text(approval.get("projectUid"), "AppProject UID")
        access(
            approval.get("phase") == "foundations"
            and approval.get("descriptor") == grant["descriptor"]
            and approval.get("targetUid") == grant["targetUid"],
            remedy,
        )
        with TemporaryDirectory(dir=session) as tmp:
            observer = bind_target(session, Path(tmp), approval)
            access(
                observer.actor().get("username")
                == "system:serviceaccount:perf-platform:stage-observer",
                remedy,
            )
            project = observer.get("AppProject", checked.root["spec"]["project"]) or {}
            access(
                project.get("apiVersion") == "argoproj.io/v1alpha1"
                and compare(checked, project, approval)["matches"],
                remedy,
            )
    except (OSError, ValueError, SubprocessError) as exc:
        raise Refused(remedy, code=Code.ACCESS) from exc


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
    app = _application(checked, name)
    wait = Wait()
    # PostgreSQL has no predecessor to await. Bind its independent observer
    # after dispatch so a rejected preflight needs no extra credentials.
    status = (
        _dispatch(session, tmp, checked, grant, app)
        if command == "sync-postgres"
        else None
    )
    with TemporaryDirectory(dir=session) as observer_dir:
        approval = parse_json((session / "enrollment/activation.json").read_bytes())
        observer = bind_target(session, Path(observer_dir), approval)
        verify_observer(observer, approval)
        final = command == "sync-seaweedfs" and _peer_ready(
            session, checked, observer, grant, wait
        )
        if status is None:
            status = _dispatch(session, tmp, checked, grant, app)
        result: Doc = {"application": name, "status": status}
        if status == "unacknowledged":
            _verify_lost_reply(session, observer, app, grant)
        else:
            _read_sync(session, observer, app, grant, wait if final else None)
        if final:
            result.update(checkpoint(session, checked, observer, grant, wait))
        return result


def _application(checked: ApprovedCheckout, name: str) -> Doc:
    (app,) = [
        doc
        for raw in checked.enrollment.values()
        if (doc := parse_json(raw)).get("kind") == "Application"
        and doc["metadata"]["name"] == name
    ]
    return app


def _peer_ready(
    session: Path, checked: ApprovedCheckout, observer: Target, grant: Doc, wait: Wait
) -> bool:
    # A busy member cannot pass the pre-write graph check. Observe only its
    # retained attempt, then refresh all authority before writing.
    peer = "perfeng-checkout-439-postgres"
    if not (session / "foundations" / (peer + ".attempt")).exists():
        live = observer.get("Application", peer) or {}
        access(
            live["status"]["sync"]["status"] == "OutOfSync"
            and not live.get("operation"),
            "Infrastructure: reconcile the original foundation sync attempt",
        )
        return False
    _read_sync(session, observer, _application(checked, peer), grant, wait)
    return True


def _dispatch(
    session: Path, tmp: Path, checked: ApprovedCheckout, grant: Doc, app: Doc
) -> str:
    name = app["metadata"]["name"]
    target = _writer(
        session,
        tmp,
        grant["targetUid"],
        "sync",
        grant["syncUid"],
    )
    patch = _patch(session, target.get("Application", name) or {}, app, grant)
    report = worklist(session, "foundations")
    access(
        report["eligible"] is True
        and report["targetUid"] == target.uid
        and report["descriptor"] == grant["descriptor"],
        "stage evidence incomplete or stale",
    )
    _verify_project(session, checked, grant)
    status = "already complete"
    if patch is not None:
        try:
            _submit(session, target, name, patch)
            status = "submitted"
        except (CalledProcessError, TimeoutExpired):
            # kubectl can exit at its request deadline before the process timeout.
            # Neither exit status nor stderr establishes what the API persisted.
            status = "unacknowledged"
    return status


def _read_sync(
    session: Path, observer: Target, app: Doc, grant: Doc, wait: Wait | None
) -> None:
    while True:
        live = observer.get("Application", app["metadata"]["name"]) or {}
        access(live, "Infrastructure: restore visibility of the original Application")
        if wait is not None:
            wait.track(live)
        if not pending(session, live, app, grant):
            access(
                _patch(session, live, app, grant) is None,
                "Infrastructure: inspect the original sync",
            )
            return
        if wait is None:
            return
        wait.pause()


def _verify_lost_reply(session: Path, observer: Target, app: Doc, grant: Doc) -> None:
    try:
        live = observer.get("Application", app["metadata"]["name"]) or {}
        access(
            _patch(session, live, app, grant) is None,
            "Infrastructure: inspect the original sync",
        )
    except _BOUNDARY_ERRORS as exc:
        raise Refused(
            "Infrastructure: retain the attempt and inspect the original Application and PATCH audit. "
            "If denied, keep the denial in force. Otherwise verify the original sync before readback. "
            "Operations: do not resubmit",
            code=Code.ACCESS,
        ) from exc


def _submit(session: Path, target: Target, name: str, patch: bytes) -> None:
    marker = session / "foundations" / (name + ".attempt")
    try:
        with marker.open("xb") as stream:
            stream.write(patch)
            stream.flush()
            os.fsync(stream.fileno())
        parent = os.open(marker.parent, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    except OSError as exc:
        raise Refused(
            "Operations: reconcile the original foundation sync attempt before proceeding"
        ) from exc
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


def foundation(session: Path, command: str) -> Doc:
    """Check the target and current enrollment before one named write."""
    enrollment = session / "enrollment"
    grant = parse_json((enrollment / "foundations.json").read_bytes())
    approved = parse_json((enrollment / "activation.json").read_bytes())
    try:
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
    except _BOUNDARY_ERRORS as exc:
        raise Refused(
            "Operations: inspect the original claim and Application before recovery"
        ) from exc
