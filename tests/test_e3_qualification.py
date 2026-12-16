"""Public-interface tests for the checkout-only writer and owner review."""

from base64 import b64encode
from copy import deepcopy
from io import BytesIO, TextIOWrapper
import json
from pathlib import Path
import subprocess
import sys

import pytest

from qualification.e3 import run
from test_stage_verifier import checkout as checkout_fixture

checkout = checkout_fixture

NS = "perf-platform"
CONTEXT = "kind-perfeng-storage19-disposable"
PRIVATE = '{"identities":[{"name":"private-canary"}]}'


def write(path, doc):
    path.write_text(json.dumps(doc))
    return str(path)


@pytest.fixture
def case(tmp_path):
    scope = dict(
        descriptor="descriptor",
        targetUid="target",
        requirementDigest="requirement",
        namespace=NS,
        secretName="server",
        secretKey="s3.json",
    )
    parameter = dict(
        actor="writer",
        actorUID="writer-uid",
        attempt="attempt",
        packageVersion="version",
        secretName="server",
        secretKey="s3.json",
    )
    claim = dict(
        metadata=dict(
            name="e3-server-dispatch", namespace=NS, uid="claim", resourceVersion="1"
        ),
        immutable=True,
        data={**parameter, **scope},
    )
    req = dict(
        namespace=NS,
        name="server",
        kind="Secret",
        role="Storage and Operations",
        stage="foundations",
        keys=["s3.json"],
        wholeObject=False,
        optional=False,
        consumers=[{"kind": "StatefulSet", "name": "seaweedfs"}],
    )
    identity = {"uid": "original", "resourceVersion": "4"}
    row = dict(
        requirementDigest="requirement",
        requirement=req,
        evidenceScope={"object": identity},
        evidenceJWT={"iss": "owner"},
        status="blocked",
        remediation="required object absent; follow the released owner procedure",
    )
    report = dict(
        descriptor="descriptor", targetUid="target", stage="foundations", rows=[row]
    )
    package = dict(scope=scope, packageVersion="version", files={"s3.json": PRIVATE})
    obj = dict(
        kind="Secret",
        type="Opaque",
        immutable=True,
        metadata={
            **identity,
            "name": "server",
            "namespace": NS,
            "annotations": {"perfeng.io/attempt": "attempt"},
        },
        data={"s3.json": b64encode(PRIVATE.encode()).decode()},
    )
    return dict(claim=claim, stage=report, package=package, obj=obj)


def audit_events():
    def event(resource, name, verb, stage, code):
        return dict(
            auditID=name + verb,
            objectRef=dict(resource=resource, namespace=NS, name=name),
            verb=verb,
            stage=stage,
            user=dict(uid="writer-uid", username="writer"),
            responseStatus={"code": code},
            stageTimestamp="02",
            requestReceivedTimestamp="03",
            requestURI="/api/v1/namespaces/perf-platform/secrets",
            annotations={"e3-first-create/attempt": "attempt"},
        )

    return [
        event("configmaps", "e3-server-dispatch", "create", "ResponseComplete", 201),
        event("configmaps", "e3-server-dispatch", "patch", "ResponseComplete", 200),
        event("secrets", "server", "create", "RequestReceived", 0),
        event("secrets", "server", "create", "ResponseComplete", 201),
    ]


@pytest.mark.parametrize(
    "change",
    [
        "valid",
        "missing-received",
        "missing-seal",
        "late-seal",
        "dry-run",
        "wrong-code",
        "wrong-actor",
        "foreign",
        "content",
        "version",
        "duplicate-row",
        "attempt",
        "scope",
        "malformed",
    ],
)
def test_observation(change, case, tmp_path, monkeypatch, capsys):
    events = audit_events()
    vary_audit(change, events)
    vary_case(change, case)
    argv = ["observe"]
    for key in ("stage", "claim", "package"):
        argv.extend(["--" + key, write(tmp_path / key, case[key])])
    audit = tmp_path / "audit"
    audit.write_text("\n".join(map(json.dumps, events)))
    raw = (
        b"private-canary" if change == "malformed" else json.dumps(case["obj"]).encode()
    )
    monkeypatch.setattr(sys, "stdin", TextIOWrapper(BytesIO(raw)))
    code = run([*argv, "--audit", str(audit)])
    out, err = capsys.readouterr()
    assert "private-canary" not in err + out
    if change == "valid":
        assert code == 0 and json.loads(out) == dict(
            object={"uid": "original", "resourceVersion": "4"},
            attempt="attempt",
            createAuditID="servercreate",
            evidenceJWT={"iss": "owner"},
        )
    else:
        assert code == 1 and not out


def writer_case(tmp, case):
    config = {
        "current-context": CONTEXT,
        "clusters": [
            {
                "name": "local",
                "cluster": {
                    "server": "https://127.0.0.1:1234",
                    "certificate-authority-data": "Y2E=",
                },
            }
        ],
        "contexts": [
            {"name": CONTEXT, "context": {"cluster": "local", "user": "observer"}}
        ],
        "users": [{"user": {"token": "disposable"}}],
    }
    reg = dict(
        context=CONTEXT,
        kubeSystemUid=case["stage"]["targetUid"],
        kubeconfig=write(tmp / "observer", config),
    )
    enroll = tmp / "enrolled"
    (enroll / "first-create").mkdir(parents=True)
    write(
        enroll / "first-create/storage-lab.json",
        {"context": CONTEXT, "kubeSystemUid": reg["kubeSystemUid"]},
    )
    return [
        "create",
        "--registration",
        write(tmp / "registration", reg),
        "--writer",
        write(tmp / "writer", config),
        "--package",
        write(tmp / "package", case["package"]),
        "--digest",
        "descriptor",
        "--release",
        "unused",
        "--enrollment",
        str(enroll),
        "--evidence",
        "unused",
    ]


@pytest.mark.parametrize(
    "change",
    [
        "valid",
        "foreign-context",
        "foreign-uid",
        "foreign-package",
        "already-present",
        "spent",
        "claim-lost",
        "claim-mismatch",
        "reply-lost",
    ],
)
def test_create_dispatch(change, case, tmp_path, monkeypatch, capsys):
    args = writer_case(tmp_path, case)
    if change == "foreign-context":
        write(tmp_path / "registration", {"context": "other"})
    if change == "foreign-package":
        write(tmp_path / "package", {**case["package"], "scope": {}})
    if change == "already-present":
        case["stage"]["rows"][0]["status"] = "verified"
    observed = []

    def invoke(cmd, **kwargs):
        observed.append(cmd)
        return transport_reply(change, case, cmd, kwargs)

    monkeypatch.setattr(subprocess, "run", invoke)
    assert run(args) == int(change != "valid")
    assert sum(cmd[0] == "curl" for cmd in observed) == int(
        change in ("valid", "reply-lost")
    )
    assert PRIVATE not in str(capsys.readouterr())


def test_e3_checkout_assets_are_declarative():
    assets = Path(__file__).resolve().parents[1] / "qualification" / "e3"
    assert all(p.suffix in {".yaml", ".yml"} for p in assets.rglob("*") if p.is_file())


def vary_audit(change, events):
    if change == "missing-received":
        del events[2]
    if change == "missing-seal":
        del events[1]
    if change == "late-seal":
        events[1]["stageTimestamp"] = "04"
    if change == "dry-run":
        events[-1]["requestURI"] += "?dryRun=All"
    if change == "wrong-code":
        events[-1]["responseStatus"]["code"] = 500
    if change == "wrong-actor":
        events[-1]["user"]["uid"] = "different"


def vary_case(change, case):
    if change == "foreign":
        case["obj"]["metadata"]["uid"] = "foreign"
    if change == "content":
        case["obj"]["data"] = {}
    if change == "version":
        case["package"]["packageVersion"] = "different"
    if change == "duplicate-row":
        case["stage"]["rows"] *= 2
    if change == "attempt":
        case["obj"]["metadata"]["annotations"] = {}
    if change == "scope":
        case["stage"]["stage"] = "runtime"


def transport_reply(change, case, cmd, kwargs):
    code, result = 0, {}
    if cmd[0] == sys.executable:
        result = case["stage"]
    elif "namespace" in cmd:
        result = {"metadata": {"uid": "other" if change == "foreign-uid" else "target"}}
    elif "whoami" in cmd:
        result = {"status": {"userInfo": {"username": "writer", "uid": "writer-uid"}}}
    elif "e3-first-create" in cmd:
        keys = (
            "actor",
            "actorUID",
            "attempt",
            "packageVersion",
            "secretName",
            "secretKey",
        )
        result = {
            "immutable": True,
            "data": {k: case["claim"]["data"][k] for k in keys},
        }
    elif "patch" in cmd:
        code = int(change == "claim-lost")
        result = deepcopy(case["claim"])
        if change == "claim-mismatch":
            result["metadata"]["uid"] = "other"
    elif "configmap" in cmd:
        result = {**case["claim"], "immutable": change == "spent"}
    elif cmd[0] == "curl":
        assert json.loads(kwargs["input"])["data"] == case["obj"]["data"]
        return subprocess.CompletedProcess(
            cmd, int(change == "reply-lost"), stdout=b"201", stderr=b""
        )
    else:
        pytest.fail("unexpected transport command")
    return subprocess.CompletedProcess(
        cmd, code, stdout=json.dumps(result).encode(), stderr=b""
    )


def foundation_release():
    from checkout_fixtures import release

    name = "perfeng-checkout-439-seaweedfs"
    selected = release()
    selected.graph[0].manifest["metadata"]["name"] = name
    selected.graph[1] = selected.graph[1]._replace(application=name)
    selected.applications[1]["name"] = name
    return selected


def foundation_arguments(tmp_path, case, checkout, change):
    from test_checkout_audit_grant import UID

    args = writer_case(tmp_path, case)
    args[0] = "foundation-sync"
    idx = args.index("--package")
    del args[idx : idx + 2]
    name = "perfeng-checkout-439-seaweedfs"
    args.extend(["--application", name, "--uid", "selected"])
    reg = tmp_path / "registration"
    write(reg, {**json.loads(reg.read_bytes()), "kubeSystemUid": UID})
    for flag, value in [
        ("--release", checkout[0]),
        ("--digest", checkout[1]),
        ("--enrollment", checkout[3]),
    ]:
        args[args.index(flag) + 1] = value
    if change in ("registered", "foreign-connection"):
        registered_connection(tmp_path, args, change == "foreign-connection")
    else:
        lab_dir = Path(checkout[3]) / "first-create"
        lab_dir.mkdir()
        write(
            lab_dir / "storage-lab.json",
            {"context": CONTEXT, "kubeSystemUid": UID},
        )
    return args, name


def dispatch_arguments(tmp_path, case, checkout, scenario, monkeypatch):
    change, workload = scenario
    import test_checkout_audit_grant as grant_fixture

    if workload:
        monkeypatch.setattr(grant_fixture, "CTX", "kind-perfeng-audit70-disposable")
    setup = "registered" if workload and change != "foreign-connection" else change
    args, name = foundation_arguments(tmp_path, case, checkout, setup)
    if workload:
        args[0] = "workload-sync"
        enrollment = tmp_path / "first-create" / (grant_fixture.UID + ".json")
        record = json.loads(enrollment.read_bytes())
        record["target"] = "perfeng/audit70-disposable"
        write(enrollment, record)

    return args, name


def first_sync_arguments(tmp_path, case, checkout, scenario, monkeypatch):
    """Keep the original authorized control and exercise a second enrollment."""
    change, workload = scenario
    if workload and change != "authorized":
        args, name = foundation_arguments(
            tmp_path,
            case,
            checkout,
            "foreign-connection" if change == "foreign-connection" else "registered",
        )
        args[0] = "workload-sync"
    else:
        args, name = dispatch_arguments(tmp_path, case, checkout, scenario, monkeypatch)
    if change == "foreign-ca":
        (path,) = (tmp_path / "first-create").glob("*.cluster.json")
        connection = json.loads(path.read_bytes())
        connection["certificate-authority-data"] = "b3RoZXI="
        write(path, connection)
    return args, name


@pytest.mark.parametrize("checkout", [foundation_release], indirect=True)
@pytest.mark.parametrize(
    "scenario",
    [
        (change, workload)
        for workload in (False, True)
        for change in (
            "authorized",
            "registered",
            "foreign-connection",
            "expired",
            "foreign-verdict",
            "changed-uid",
            "prior-sync",
            "changed-spec",
            "foreign-actor",
            "lost-reply",
        )
    ]
    + [(case, True) for case in ("independent", "wrong-target", "foreign-ca")],
)
def test_foundation_dispatch_rechecks_then_patches_once(
    case, tmp_path, monkeypatch, scenario, checkout
):
    from handoff.oci_release import verified_checkout

    change, _ = scenario
    args, name = first_sync_arguments(tmp_path, case, checkout, scenario, monkeypatch)
    receipt = json.loads((tmp_path / "receipt.json").read_bytes())
    graph, _ = verified_checkout(
        tmp_path / "layout", receipt["descriptor"], receipt["bundle"]
    )
    (app,) = [
        obj
        for raw in graph.enrollment.values()
        if (obj := json.loads(raw))["metadata"]["name"] == name
    ]
    app["metadata"].update(uid="selected", resourceVersion="14")
    app["status"] = {
        "sync": {
            "status": "OutOfSync",
            "revision": app["spec"]["source"]["targetRevision"],
        }
    }
    if change == "changed-uid":
        app["metadata"]["uid"] = "replacement"
    if change == "prior-sync":
        app["status"] = {"operationState": {"phase": "Succeeded"}}
    if change == "changed-spec":
        app["spec"]["source"]["targetRevision"] = "other"
    calls = []

    original = subprocess.run

    def transport(cmd, **kwargs):
        if cmd[0] != "kubectl" and "verify-stage" not in cmd:
            return original(cmd, **kwargs)
        return foundation_response(cmd, kwargs, scenario, calls, app)

    monkeypatch.setattr(subprocess, "run", transport)
    assert run(args) == int(change not in ("authorized", "registered", "independent"))
    if change in ("foreign-connection", "foreign-ca"):
        assert calls == []
    if change in ("expired", "foreign-verdict"):
        assert "verify-stage" in calls[-1]
    if change == "wrong-target":
        assert "namespace" in calls[-1]
    assert sum("patch" in cmd for cmd in calls) == int(
        change in ("authorized", "registered", "independent", "lost-reply")
    )


def foundation_response(cmd, kwargs, scenario, calls, app):
    from test_checkout_audit_grant import UID

    change, workload = scenario
    name = app["metadata"]["name"]
    stage = "workloads" if workload else "foundations"
    actor = "system:serviceaccount:argocd:" + (
        "workload-sync" if workload else "foundation-sync"
    )
    calls.append(cmd)
    code = 0
    if "whoami" in cmd:
        body = {
            "status": {
                "userInfo": {
                    "username": "wrong" if change == "foreign-actor" else actor
                }
            }
        }
    elif "namespace" in cmd:
        body = {"metadata": {"uid": "other" if change == "wrong-target" else UID}}
    elif "get" in cmd:
        body = app
    elif "verify-stage" in cmd:
        assert cmd[cmd.index("--stage") + 1] == stage
        code = int(change == "expired")
        body = {
            "descriptor": cmd[5],
            "targetUid": "other" if change == "foreign-verdict" else UID,
            "eligible": True,
            "stage": stage,
        }
    else:
        assert "patch" in cmd and name in cmd
        assert "verify-stage" in calls[-2]
        assert json.loads(kwargs["input"]) == [
            {"op": "test", "path": "/metadata/uid", "value": "selected"},
            {"op": "test", "path": "/metadata/resourceVersion", "value": "14"},
            {
                "op": "add",
                "path": "/operation",
                "value": {
                    "initiatedBy": {"username": actor},
                    "sync": {"revision": app["spec"]["source"]["targetRevision"]},
                },
            },
        ]
        code = int(change == "lost-reply")
        body = {}
    return subprocess.CompletedProcess(cmd, code, json.dumps(body).encode(), b"")


@pytest.mark.parametrize(
    "change",
    [
        "ok",
        "registered-check",
        "foreign-connection",
        "spent",
        "stale",
        "wrong-scope",
        "wrong-uid",
        "seal-uncertain",
        "send-uncertain",
    ],
)
def test_roles_writer_requires_current_review_and_acknowledged_seal(
    change, case, tmp_path, monkeypatch
):
    args, uid = roles_arguments(tmp_path, case, change)
    scope = {
        "descriptor": "descriptor",
        "targetUid": uid,
        "attempt": "attempt",
        "requestDigest": "digest",
        "memberDigest": "member",
    }
    claim = {
        "metadata": {
            "name": "database-roles-dispatch",
            "uid": "claim",
            "resourceVersion": "3",
        },
        "immutable": change == "spent",
        "data": {**scope, "writerUid": "writer"},
    }
    if change == "wrong-scope":
        claim["data"]["memberDigest"] = "other"
    if change == "wrong-uid":
        claim["metadata"]["uid"] = "different"
    calls = []

    def transport(cmd, **kwargs):
        calls.append(cmd)
        if cmd[0] == "curl":
            assert cmd[-1].endswith("/apis/batch/v1/namespaces/perf-platform/jobs")
            assert json.loads(kwargs["input"]) == {"kind": "Job"}
            return subprocess.CompletedProcess(
                cmd, int(change == "send-uncertain"), b"201", b""
            )
        body, code = roles_reply(cmd, claim, scope, change)
        return subprocess.CompletedProcess(cmd, code, json.dumps(body).encode(), b"")

    monkeypatch.setattr(subprocess, "run", transport)
    assert run(args) == int(change not in ("ok", "registered-check"))
    if change == "registered-check":
        assert "--check-guards" in calls[-1] and all(
            "patch" not in cmd for cmd in calls
        )
    if change == "foreign-connection":
        assert calls == []
    assert sum(cmd[0] == "curl" for cmd in calls) == int(
        change in ("ok", "send-uncertain")
    )


def roles_arguments(tmp_path, case, change):
    args = writer_case(tmp_path, case)
    args[0] = "database-roles"
    idx = args.index("--package")
    args[idx : idx + 2] = ["--claim-uid", "claim"]
    args.extend(["--attempt", "attempt"])
    reg = tmp_path / "registration"
    write(reg, {**json.loads(reg.read_bytes()), "kubeSystemUid": "target"})
    uid = "target"
    if change in ("registered-check", "foreign-connection"):
        uid = registered_connection(tmp_path, args, change == "foreign-connection")
        args.append("--check-only")
    return args, uid


def roles_reply(cmd, claim, scope, change):
    if "whoami" in cmd:
        return {
            "status": {
                "userInfo": {
                    "username": "system:serviceaccount:perf-platform:database-roles-writer",
                    "uid": "writer",
                }
            }
        }, 0
    if "namespace" in cmd:
        return {"metadata": {"uid": scope["targetUid"]}}, 0
    if "database-roles" in cmd:
        assert "--check-guards" in cmd
        return {**scope, "job": {"kind": "Job"}, "admission": []}, int(
            change == "stale"
        )
    if "patch" in cmd:
        return {**claim, "immutable": True}, int(change == "seal-uncertain")
    return claim, 0


def registered_connection(tmp_path, args, foreign_connection):
    from test_checkout_audit_grant import CTX, UID, enroll

    registration = enroll(tmp_path, "pass")
    args[args.index("--enrollment") + 1] = str(tmp_path)
    for filename in ("observer", "writer"):
        path = tmp_path / filename
        path.write_text(path.read_text().replace(CONTEXT, CTX))
    public = json.loads((tmp_path / "observer").read_bytes())["clusters"][0]["cluster"]
    if foreign_connection:
        public["server"] = "https://127.0.0.1:9999"
    write(tmp_path / "first-create" / (UID + ".cluster.json"), public)
    write(
        tmp_path / "registration",
        {
            **json.loads(registration.read_text()),
            "kubeconfig": str(tmp_path / "observer"),
        },
    )
    return UID


@pytest.mark.parametrize("mismatch", ["none", "stage", "writer", "connection"])
def test_registered_first_create_binds_live_and_stage_uid(
    tmp_path, case, monkeypatch, mismatch
):
    args = writer_case(tmp_path, case)
    UID = registered_connection(tmp_path, args, mismatch == "connection")
    case["stage"]["targetUid"] = UID if mismatch != "stage" else "different"
    case["claim"]["data"]["targetUid"] = UID
    case["package"]["scope"]["targetUid"] = UID
    write(tmp_path / "package", case["package"])
    commands = []

    def transport(cmd, **kwargs):
        commands.append(cmd)
        if "namespace" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                json.dumps(
                    {"metadata": {"uid": UID if mismatch != "writer" else "other"}}
                ).encode(),
                b"",
            )
        return transport_reply("valid", case, cmd, kwargs)

    monkeypatch.setattr(subprocess, "run", transport)
    assert run(args) == int(mismatch != "none")
    assert sum(cmd[0] == "curl" for cmd in commands) == int(mismatch == "none")


@pytest.mark.parametrize("checkout", [foundation_release], indirect=True)
@pytest.mark.parametrize("wrong", ["application", "target"])
def test_workload_sync_refuses_outside_stage_or_disposable_target(
    tmp_path, case, checkout, monkeypatch, wrong
):
    args, _ = foundation_arguments(
        tmp_path, case, checkout, "lab" if wrong == "target" else "registered"
    )
    args[0] = "workload-sync"
    if wrong == "application":
        args[args.index("--application") + 1] = "root"
    original = subprocess.run

    def transport(cmd, **kwargs):
        assert cmd[0] != "kubectl" and "verify-stage" not in cmd
        return original(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "run", transport)
    assert run(args) == 1


def test_workload_project_scope():
    import yaml

    patch = yaml.safe_load(
        (
            Path(__file__).resolve().parents[1]
            / "qualification/e3/workload-project-patch.yaml"
        ).read_bytes()
    )
    assert patch[0] == {
        "op": "test",
        "path": "/metadata/name",
        "value": "perfeng-checkout-439",
    }
    assert (patch[1]["op"], patch[1]["path"]) == ("test", "/spec")
    assert patch[2] == {
        "op": "add",
        "path": "/spec/destinations/-",
        "value": {"namespace": "perf-sut", "server": "https://kubernetes.default.svc"},
    }
    assert patch[3] == {
        **patch[2],
        "value": {**patch[2]["value"], "namespace": "perf-generators"},
    }
    assert all(
        (op["op"], op["path"]) == ("add", "/spec/namespaceResourceWhitelist/-")
        for op in patch[4:]
    )
    assert {(op["value"]["group"], op["value"]["kind"]) for op in patch[4:]} == {
        ("", "ServiceAccount"),
        ("apps", "Deployment"),
        ("cilium.io", "CiliumNetworkPolicy"),
        ("rbac.authorization.k8s.io", "Role"),
        ("rbac.authorization.k8s.io", "RoleBinding"),
        *(
            ("gateway.networking.k8s.io", kind)
            for kind in ("BackendTLSPolicy", "Gateway", "HTTPRoute")
        ),
    }


def cross_namespace_release():
    selected = foundation_release()
    name = "perfeng-checkout-439-control-plane"
    selected.graph[0].manifest["metadata"]["name"] = name
    selected.applications[1]["name"] = name
    member = selected.graph[1]._replace(application=name)
    selected.graph[1] = member
    for kind in ("Role", "RoleBinding"):
        obj = {
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": kind,
            "metadata": {
                "name": "control-plane-job-controller",
                "namespace": "perf-generators",
            },
        }
        selected.graph.append(member._replace(manifest=obj))
    return selected


@pytest.mark.parametrize("checkout", [cross_namespace_release], indirect=True)
def test_cross_namespace_workload_destinations(checkout, capfd, monkeypatch):
    from test_stage_verifier import Destination, recording_processes

    recording_processes(monkeypatch, Destination())
    assert (
        run(
            [
                "workload-destinations",
                "--release",
                checkout[0],
                "--digest",
                checkout[1],
                "--enrollment",
                checkout[3],
            ]
        )
        == 0
    )
    assert json.loads(capfd.readouterr().out) == ["perf-generators", "work"]


@pytest.mark.parametrize("checkout", [cross_namespace_release], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "authorized",
        "expired",
        "extra-result",
        "wrong-attempt",
        "wrong-revision",
        "lost-reply",
    ],
)
def test_failed_namespace_retry(case, tmp_path, monkeypatch, checkout, change):
    from handoff.oci_release import verified_checkout

    scenario = (change, True)
    args, _ = dispatch_arguments(tmp_path, case, checkout, scenario, monkeypatch)
    name = "perfeng-checkout-439-control-plane"
    args[args.index("--application") + 1] = name
    finished = "2026-12-15T14:32:49Z"
    args += ["--retry-finished", finished]
    receipt = json.loads((tmp_path / "receipt.json").read_bytes())
    graph, _ = verified_checkout(
        tmp_path / "layout", receipt["descriptor"], receipt["bundle"]
    )
    app = next(
        o
        for raw in graph.enrollment.values()
        if (o := json.loads(raw))["metadata"]["name"] == name
    )
    app["metadata"].update(uid="selected", resourceVersion="14")
    source = app["spec"]["source"]
    rev = source["targetRevision"]
    message = (
        "namespace perf-generators is not permitted in project 'perfeng-checkout-439'"
    )
    resources = [
        dict(
            group="rbac.authorization.k8s.io",
            kind=kind,
            message=message,
            name="control-plane-job-controller",
            namespace="perf-generators",
            status="SyncFailed",
            syncPhase="Sync",
            version="v1",
        )
        for kind in ("RoleBinding", "Role")
    ]
    if change == "extra-result":
        resources.append({"kind": "Deployment", "status": "Synced"})
    app["status"] = dict(
        sync={"status": "OutOfSync", "revision": rev},
        operationState=dict(
            finishedAt="other" if change == "wrong-attempt" else finished,
            phase="Failed",
            message="one or more synchronization tasks are not valid: " + message,
            operation=dict(
                initiatedBy={"username": "system:serviceaccount:argocd:workload-sync"},
                retry={},
                sync={"revision": rev},
            ),
            syncResult=dict(
                resources=resources,
                revision="other" if change == "wrong-revision" else rev,
                source=source,
            ),
        ),
    )
    calls = []
    original = subprocess.run

    def transport(cmd, **kwargs):
        if cmd[0] != "kubectl" and "verify-stage" not in cmd:
            return original(cmd, **kwargs)
        return foundation_response(cmd, kwargs, scenario, calls, app)

    monkeypatch.setattr(subprocess, "run", transport)
    assert run(args) == int(change != "authorized")
    assert sum("patch" in cmd for cmd in calls) == int(
        change in ("authorized", "lost-reply")
    )


def console_release():
    selected = foundation_release()
    name = "perfeng-checkout-439-console"
    selected.graph[0].manifest["metadata"]["name"] = name
    selected.applications[1]["name"] = name
    selected.graph[1] = selected.graph[1]._replace(application=name)
    return selected


@pytest.mark.parametrize("checkout", [console_release], indirect=True)
@pytest.mark.parametrize(
    "change",
    [
        "authorized",
        "expired",
        "lost-reply",
        "replay",
        "wrong-source",
        "wrong-actor",
        "failed",
        "stale-comparison",
    ],
)
def test_console_upgrade_dispatch(case, tmp_path, monkeypatch, checkout, change):
    from handoff.oci_release import verified_checkout

    scenario = (change, True)
    args, _ = dispatch_arguments(tmp_path, case, checkout, scenario, monkeypatch)
    name = "perfeng-checkout-439-console"
    args[args.index("--application") + 1] = name
    receipt = json.loads((tmp_path / "receipt.json").read_bytes())
    graph, _ = verified_checkout(
        tmp_path / "layout", receipt["descriptor"], receipt["bundle"]
    )
    app = next(
        o
        for raw in graph.enrollment.values()
        if (o := json.loads(raw))["metadata"]["name"] == name
    )
    app["metadata"].update(uid="selected", resourceVersion="14")
    source = app["spec"]["source"]
    revision = source["targetRevision"]
    previous = "sha256:" + "a" * 64
    args += ["--upgrade-console-from", previous]
    observed = revision if change == "replay" else previous
    previous_source = {**source, "targetRevision": observed}
    actor = "system:serviceaccount:argocd:workload-sync"
    app["status"] = dict(
        sync=dict(
            status="OutOfSync",
            revision=revision,
            comparedTo=dict(
                source=previous_source if change == "stale-comparison" else source,
                destination=app["spec"]["destination"],
            ),
        ),
        operationState=dict(
            phase="Failed" if change == "failed" else "Succeeded",
            finishedAt="2026-12-15T14:32:48Z",
            operation=dict(
                initiatedBy={"username": "other" if change == "wrong-actor" else actor},
                retry={},
                sync={"revision": observed},
            ),
            syncResult=dict(
                revision=observed,
                source={**previous_source, "path": "other"}
                if change == "wrong-source"
                else previous_source,
            ),
        ),
    )
    calls = []
    original = subprocess.run

    def transport(cmd, **kwargs):
        if cmd[0] != "kubectl" and "verify-stage" not in cmd:
            return original(cmd, **kwargs)
        return foundation_response(cmd, kwargs, scenario, calls, app)

    monkeypatch.setattr(subprocess, "run", transport)
    assert run(args) == int(change != "authorized")
    assert sum("patch" in cmd for cmd in calls) == int(
        change in ("authorized", "lost-reply")
    )


def manual_console_release():
    release = console_release()
    release.graph[0].manifest["spec"]["syncPolicy"] = {"automated": {"enabled": False}}
    return release


CONSOLE_NAME = "perfeng-checkout-439-console"
SYNC_ACTOR = "system:serviceaccount:argocd:workload-sync"
OLD_GRAPH = "sha256:" + "b" * 64


def sync_request(rev):
    return {"initiatedBy": {"username": SYNC_ACTOR}, "sync": {"revision": rev}}


def console_state(tmp_path, case_name):
    from handoff.oci_release import verified_checkout
    from test_checkout_audit_grant import UID

    receipt = json.loads((tmp_path / "receipt.json").read_bytes())
    graph, _ = verified_checkout(
        tmp_path / "layout", receipt["descriptor"], receipt["bundle"]
    )
    app = next(
        o
        for raw in graph.enrollment.values()
        if (o := json.loads(raw))["metadata"]["name"] == CONSOLE_NAME
    )
    revision = app["spec"]["source"]["targetRevision"]

    def succeeded(rev):
        source = {**app["spec"]["source"], "targetRevision": rev}
        return dict(
            phase="Succeeded",
            finishedAt="2026-12-15T00:00:00Z",
            operation={**sync_request(rev), "retry": {}},
            syncResult=dict(source=source, revision=rev),
        )

    app["spec"]["source"]["targetRevision"] = (
        revision if case_name == "complete" else OLD_GRAPH
    )
    app["metadata"].update(uid=UID, resourceVersion="1")
    app["status"] = dict(
        operationState=succeeded(app["spec"]["source"]["targetRevision"]),
        health={"status": "Healthy"},
    )

    def compare(state):
        source = app["spec"]["source"]
        app["status"]["sync"] = dict(
            status=state,
            revision=source["targetRevision"],
            comparedTo=dict(
                source=source.copy(), destination=app["spec"]["destination"]
            ),
        )

    compare("Synced")
    return app, revision, compare, succeeded


def sync_policy(case_name):
    from test_checkout_audit_grant import UID

    meta = dict(name="workload-sync", uid=UID, resourceVersion="11", generation=2)
    rule = dict(
        apiGroups=["argoproj.io"],
        apiVersions=["v1alpha1"],
        operations=["UPDATE"],
        resources=["applications"],
        scope="*",
    )
    validations = [
        f'request.userInfo.uid=="{UID}" && request.namespace=="argocd" && request.name in ["{CONSOLE_NAME}"]',
        "object.spec==oldObject.spec && !has(oldObject.operation) && has(object.operation)",
        "dyn(object.operation)=="
        + json.dumps(sync_request(OLD_GRAPH), separators=(",", ":")),
    ]
    policy = dict(
        kind="ValidatingAdmissionPolicy",
        metadata=meta,
        spec=dict(
            failurePolicy="Fail",
            matchConstraints=dict(
                matchPolicy="Equivalent",
                namespaceSelector={},
                objectSelector={},
                resourceRules=[rule],
            ),
            matchConditions=[
                dict(
                    name="scoped-writer",
                    expression=f'request.userInfo.username=="{SYNC_ACTOR}"',
                )
            ],
            validations=[dict(expression=x) for x in validations],
        ),
        status=dict(observedGeneration=2, typeChecking={}),
    )
    if case_name == "foreign-policy":
        policy["spec"]["validations"][2]["expression"] = "true"
    return policy


class UpgradeTransport:
    def __init__(self, tmp_path, case_name, digest):
        self.app, self.revision, self.compare, self.succeeded = console_state(
            tmp_path, case_name
        )
        if case_name in ("in-flight", "terminal-error"):
            self.app["spec"]["source"]["targetRevision"] = self.revision
            self.app["operation"] = sync_request(self.revision)
            self.compare("OutOfSync")
        self.policy = sync_policy(case_name)
        self.changes = []
        self.sent = []
        self.original = subprocess.run
        self.case = case_name
        self.path = tmp_path
        self.digest = digest
        self.verdicts = 0

    def patch(self, data):
        p = json.loads(data)
        assert [x["path"] for x in p[:2]] == [
            "/metadata/uid",
            "/metadata/resourceVersion",
        ]
        change = p[-1]
        self.changes.append(change["path"])
        if change["path"].startswith("/spec/validations"):
            self.policy["spec"]["validations"][2]["expression"] = change["value"]
        elif change["path"] == "/spec/source/targetRevision":
            self.app["spec"]["source"]["targetRevision"] = change["value"]
            self.compare("OutOfSync")
            return int(self.case == "lost-source")
        else:
            assert change["value"] == sync_request(self.revision)
            self.sent.append(change)
            self.app["status"]["operationState"] = self.succeeded(self.revision)
            self.compare("Synced")
            return int(self.case == "lost-ack")
        return int(self.case == "lost-guard")

    def observe_app(self):
        current = deepcopy(self.app)
        if self.app.pop("operation", None):
            state = self.succeeded(self.revision)
            if self.case == "terminal-error":
                state["phase"] = "Failed"
            self.app["status"]["operationState"] = state
            self.compare("Synced")
        return current

    def read(self, cmd):
        from test_checkout_audit_grant import UID

        if "view" in cmd:
            value = json.loads((self.path / "observer").read_bytes())
            value["users"] = [
                dict(
                    name="admin",
                    user={"client-certificate-data": "YQ==", "client-key-data": "Yg=="},
                )
            ]
        elif "whoami" in cmd:
            value = {"status": {"userInfo": {"username": SYNC_ACTOR}}}
        elif "namespace" in cmd or "ns" in cmd or "serviceaccount" in cmd:
            value = {"metadata": {"uid": UID}}
        elif "validatingadmissionpolicybinding" in cmd:
            value = {
                "spec": {"policyName": "workload-sync", "validationActions": ["Deny"]}
            }
        elif "validatingadmissionpolicy" in cmd:
            value = self.policy
        else:
            assert CONSOLE_NAME in cmd
            value = self.observe_app()
        return value

    def __call__(self, cmd, **kwargs):
        from test_checkout_audit_grant import UID

        code = 0
        if str(cmd[0]).endswith("cosign"):
            return subprocess.CompletedProcess(cmd, 0)
        if "verify-stage" in cmd:
            self.verdicts += 1
            code = int(
                self.case == "stale"
                or self.case == "expired-at-dispatch"
                and self.verdicts == 2
            )
            value = dict(
                eligible=not code,
                targetUid=UID,
                descriptor=self.digest,
                stage="workloads",
            )
        elif cmd[0] != "kubectl":
            return self.original(cmd, **kwargs)
        elif "token" in cmd:
            return subprocess.CompletedProcess(cmd, 0, b"scoped-token")
        elif "patch" in cmd:
            code = self.patch(kwargs["input"])
            value = {}
        else:
            value = self.read(cmd)
        return subprocess.CompletedProcess(cmd, code, json.dumps(value).encode())


@pytest.mark.parametrize("checkout", [manual_console_release], indirect=True)
@pytest.mark.parametrize(
    "case_name",
    [
        "upgrade",
        "complete",
        "stale",
        "foreign-policy",
        "lost-ack",
        "lost-source",
        "lost-guard",
        "expired-at-dispatch",
        "in-flight",
        "terminal-error",
    ],
)
def test_console_installer_session(case, tmp_path, monkeypatch, checkout, case_name):
    dispatch_arguments(tmp_path, case, checkout, ("authorized", True), monkeypatch)
    session = tmp_path / "session"
    workloads = session / "workloads"
    workloads.mkdir(parents=True)
    (workloads / "registration.json").symlink_to(tmp_path / "registration")
    for folder in ("anonymous", "enrollment"):
        (session / folder).symlink_to(tmp_path)
    transport = UpgradeTransport(tmp_path, case_name, checkout[1])
    monkeypatch.setattr(subprocess, "run", transport)
    argv = ["upgrade-console", str(session)]
    assert run(argv) == int(case_name not in ("upgrade", "complete", "in-flight"))
    assert len(transport.sent) == int(case_name in ("upgrade", "lost-ack"))
    if case_name in ("lost-guard", "lost-source", "expired-at-dispatch"):
        before = list(transport.changes)
        transport.case = "authorized"
        assert run(argv) == 0 and len(transport.sent) == 1
        assert all(transport.changes.count(path) == 1 for path in before)
    if not transport.sent:
        assert not transport.changes
    else:
        transport.changes.clear()
        assert run(argv) == 0 and transport.changes == [] and len(transport.sent) == 1
