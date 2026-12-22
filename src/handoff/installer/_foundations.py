"""One disposable foundation transition per invocation."""

from dataclasses import dataclass
import os
from pathlib import Path
from subprocess import CalledProcessError, SubprocessError, TimeoutExpired  # noqa: S404 -- bounded writer failures
from tempfile import TemporaryDirectory

from handoff._root_preview import Doc, Target
from handoff._validation import mapping, required_text
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import ApprovedCheckout, approved_checkout
from handoff.errors import Code, Refused
from handoff.storage import ServerInput

from ._access import Target as Registered
from ._activation import bind_target
from ._checks import access
from ._project import compare
from ._readiness import (
    Wait,
    completed,
    checkpoint,
    forward_port,
    pending,
    sync_attempt,
    sync_patch,
)
from ._handoff import verify_observer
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
        identity.get("username") == "system:serviceaccount:" + actor
        and identity.get("uid") == required_text(writer_uid, "writer UID"),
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
        mapping(parameter.get("data"), "storage parameter").get("attempt")
        == required_text(grant["attempt"], "attempt")
        and parameter["data"].get("packageVersion")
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


@dataclass(frozen=True)
class _Sync:
    name: str
    uid: str
    revision: str
    attempt: str
    spec: Doc

    @classmethod
    def approved(cls, app: Doc, grant: Doc) -> "_Sync":
        name = app["metadata"]["name"]
        uids = mapping(grant.get("applications"), "foundation Application UIDs")
        return cls(
            name=name,
            uid=required_text(uids.get(name), "Application UID"),
            revision=required_text(
                app["spec"]["source"]["targetRevision"], "approved revision"
            ),
            attempt=sync_attempt(grant, name),
            spec=app["spec"],
        )


@dataclass(frozen=True)
class _Observation:
    live: Doc
    version: str
    synced: bool
    busy: bool
    prior: bool

    def verify(self, session: Path, sync: _Sync) -> None:
        """Readback can prove only the completed original request."""
        access(
            self.synced and not self.busy, "Infrastructure: inspect the original sync"
        )
        completed(session, self.live, sync.revision, sync.attempt)

    @classmethod
    def read(cls, target: Target, sync: _Sync) -> "_Observation":
        live = target.get("Application", sync.name) or {}
        access(live, "Infrastructure: restore visibility of the original Application")
        meta = mapping(live.get("metadata"), "Application metadata")
        access(
            meta.get("uid") == sync.uid
            and not meta.get("deletionTimestamp")
            and live.get("spec") == sync.spec,
            "Operations: inspect changed Application",
        )
        status = mapping(live.get("status"), "Application status")
        comparison = mapping(status.get("sync"), "Application comparison")
        access(
            comparison.get("revision") == sync.revision
            and comparison.get("status") in ("Synced", "OutOfSync"),
            "Operations: wait for comparison of the approved revision",
        )
        mapping(status.get("operationState", {}), "Application operation state")
        mapping(status.get("health", {}), "Application health")
        mapping(live.get("operation", {}), "Application operation")
        access(
            isinstance(status.get("history", []), list),
            "Infrastructure: verify Application history",
        )
        return cls(
            live=live,
            version=required_text(
                meta.get("resourceVersion"), "Application resource version"
            ),
            synced=comparison["status"] == "Synced",
            busy=bool(live.get("operation")),
            prior=bool(status.get("operationState") or status.get("history")),
        )


def _patch(session: Path, observed: _Observation, sync: _Sync) -> bytes | None:
    if observed.synced:
        observed.verify(session, sync)
        return None
    access(
        not observed.busy and not observed.prior,
        "Operations: inspect prior sync before recovery",
    )
    return sync_patch(sync.uid, observed.version, sync.revision, sync.attempt)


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
    except (OSError, Refused, SubprocessError) as exc:
        raise Refused(remedy, code=Code.ACCESS) from exc


def _sync(session: Path, grant: Doc, command: str) -> Doc:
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
    sync = _Sync.approved(_application(checked, name), grant)
    wait = Wait()
    # PostgreSQL has no predecessor to await. Bind its independent observer
    # after dispatch so a rejected preflight needs no extra credentials.
    status = (
        _dispatch(session, checked, grant, sync) if command == "sync-postgres" else None
    )
    with TemporaryDirectory(dir=session) as observer_dir:
        approval = parse_json((session / "enrollment/activation.json").read_bytes())
        observer = bind_target(session, Path(observer_dir), approval)
        verify_observer(observer, approval)
        final = command == "sync-seaweedfs" and _peer_ready(
            session, checked, observer, grant, wait
        )
        if status is None:
            status = _dispatch(session, checked, grant, sync, final=final)
        result: Doc = {"application": name, "status": status}
        if status == "unacknowledged":
            _verify_lost_reply(session, observer, sync)
        else:
            _read_sync(session, observer, sync, wait if final else None)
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
    sync = _Sync.approved(_application(checked, peer), grant)
    if not (session / "foundations" / (peer + ".attempt")).exists():
        observed = _Observation.read(observer, sync)
        access(
            not observed.synced and not observed.busy,
            "Infrastructure: reconcile the original foundation sync attempt",
        )
        return False
    _read_sync(session, observer, sync, wait)
    return True


def _dispatch(
    session: Path,
    checked: ApprovedCheckout,
    grant: Doc,
    sync: _Sync,
    *,
    final: bool = False,
) -> str:
    with TemporaryDirectory(dir=session) as tmp:
        name = sync.name
        target = _writer(
            session,
            Path(tmp),
            grant["targetUid"],
            "sync",
            grant["syncUid"],
        )
        patch = _patch(session, _Observation.read(target, sync), sync)
        report = worklist(session, "foundations")
        access(
            report["eligible"] is True
            and report["targetUid"] == target.uid
            and report["descriptor"] == grant["descriptor"],
            "stage evidence incomplete or stale",
        )
        _verify_project(session, checked, grant)
        if final:
            forward_port(grant)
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


def _read_sync(session: Path, observer: Target, sync: _Sync, wait: Wait | None) -> None:
    while True:
        observed = _Observation.read(observer, sync)
        live = observed.live
        if wait is not None:
            wait.track(live)
        if not pending(session, live, sync.revision, sync.attempt):
            observed.verify(session, sync)
            return
        if wait is None:
            return
        wait.pause()


def _verify_lost_reply(session: Path, observer: Target, sync: _Sync) -> None:
    try:
        _Observation.read(observer, sync).verify(session, sync)
    except (Refused, OSError) as exc:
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
    try:
        grant = parse_json((enrollment / "foundations.json").read_bytes())
        approved = parse_json((enrollment / "activation.json").read_bytes())
        fields = (
            ("storageUid", "attempt", "packageVersion")
            if command == "deliver-seaweedfs"
            else ("syncUid",)
        )
        for key in ("descriptor", "targetUid", *fields):
            required_text(grant.get(key), key)
        access(
            all(grant[k] == approved.get(k) for k in ("descriptor", "targetUid")),
            "Operations: review the current release and target",
        )
        if command == "deliver-seaweedfs":
            with TemporaryDirectory(dir=session) as tmp:
                return _storage(session, Path(tmp), grant)
        return _sync(session, grant, command)
    except (OSError, SubprocessError) as exc:
        raise Refused(
            "Operations: inspect the original claim and Application before recovery"
        ) from exc
