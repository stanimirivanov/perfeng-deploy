"""Simulate independent owner deliveries and a controller responding to root sync."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess

from activation.session import enroll, save
from activation.stage import SERVER
from checkout_fixtures import project_for
from handoff.delivery.checkout import approved_checkout
from installer.owners import check_worklist, maintained_inputs
from installer.cluster import Cluster, endpoint
from installer.services import Services
from installer.laptop import exercise, snapshots

UID = "00000000-0000-0000-0000-000000000057"


def provision(cluster, session, env):
    digest = env["DESCRIPTOR_DIGEST"]
    checked = approved_checkout(session / "anonymous", digest, session / "enrollment")
    project = project_for(checked.root)
    project["metadata"]["uid"] = "project-uid"
    cluster.save_project(project)
    review = dict(
        observerUid="observer-uid",
        spec=project["spec"],
    )
    for name in ("vacancy", "image-reader"):
        raw = (session / (name + ".json")).read_bytes()
        result = json.loads(raw)
        assert (
            result["descriptor"] == digest
            and result["result"] == "passed"
            and result["checked"] == name
        )
        if name == "vacancy":
            assert result["target"] == env["CHECKOUT_TARGET"]
        review[name + "Sha256"] = sha256(raw).hexdigest()
    plan = b"PK\x03\x04synthetic applied binary plan\0c01"
    registration = enroll(session, UID, digest, review=review, plan=plan)
    # Infrastructure renders its admission hold using the existing public preview.
    command = [
        str(Path(env["INSTALL_ENV"]) / "bin/python"),
        "-m",
        "handoff",
        "preview-root",
        str(session / "anonymous"),
        digest,
        "--checkout-enrollment",
        str(session / "enrollment"),
        "--registration",
        registration,
        "--hold-project-uid",
        "project-uid",
    ]
    result = subprocess.run(
        command, cwd=session.parent, env=env, capture_output=True, timeout=60
    )
    assert result.returncode == 0, result.stderr
    cluster.install_hold(json.loads(result.stdout)["admission"]["items"])


def grant(session, role, name, policy):
    config = json.loads((session / "workloads/kubeconfig").read_bytes())
    config["users"][0]["user"]["token"] = role + "-token"
    save(session / "activation" / (role + ".kubeconfig"), config)
    save(session / "activation" / (name + ".json"), policy)


def activate(cluster, session, call):
    project = call("compare-project")
    assert (
        project["matches"]
        and project["phase"] == "root"
        and project["clusterUid"] == UID
    )
    cluster.phase = project["desired"]["foundations"]
    create = call("preview-root")["replaceApplicationPolicy"]
    assert not cluster.submissions
    # Without owner clearance Infrastructure withholds both policy and grant.
    call("create-root", "private session access")
    assert not cluster.submissions
    cluster.install([create])
    grant(session, "creator", "create", create)
    first = call("create-root")
    assert first["submission"] == "unacknowledged" and first["sync"] == "held"
    assert call("create-root") == {**first, "submission": "none"}
    assert not cluster.patch_attempts
    cluster.plan = call("preview-root-sync")
    assert cluster.plan["reviewedDiff"]["rootUid"] == first["rootUid"]
    policies = cluster.plan["replacePolicies"]
    call("sync-root", "private session access")
    assert not cluster.patch_attempts
    cluster.install(policies["items"])
    grant(session, "sync", "sync", policies)
    sync = call("sync-root")
    assert sync["submission"] == "attempted" and sync["foundationSync"] == "held"
    assert sync["rootUid"] == first["rootUid"] == "original-uid"
    assert call("sync-root") == {**sync, "submission": "none"}
    return sync


def reconcile(installed, tmp_path, record, pace):
    session, settings, commands, journey, _ = installed
    env = settings.copy()
    env.pop("FIXTURE_CA")
    env.pop("PROBE_PORT")
    env["INPUT_STAGE"] = "foundations"
    cluster = Cluster(session, UID)

    def call(name, refused=None):
        if refused == "private session access":
            before = len(cluster.reads)
            exercise(commands[name], tmp_path, env, refused=refused)
            cluster.control_reads += len(cluster.reads) - before
            return None
        output = exercise(
            commands[name], tmp_path, env, journey=journey, refused=refused
        )
        return json.loads(output) if output else None

    with endpoint(cluster) as address:
        env["RECORDED_API"] = address
        provision(cluster, session, env)
        sync = activate(cluster, session, call)
        record("verified", "root sync")
        assert {m["name"] for m in sync["members"]} == {
            "perf-platform",
            "service",
            "perfeng-checkout-439-postgres",
            "perfeng-checkout-439-seaweedfs",
        }
        before = len(cluster.reads)
        check_omission(session, cluster, commands, env)
        control_reads = len(cluster.reads) - before
        report = call("stage-inputs", "due inputs")
        assert (
            report["rootUid"] == sync["rootUid"]
            and report["members"] == sync["members"]
        )
        due = {
            r["requirement"]["name"]
            for r in report["rows"]
            if r["action"] == "owner-delivery"
        }
        assert due == {
            SERVER,
            "perfeng-postgres-auth",
            "perfeng-checkout-439-postgres-server-tls",
        }
        assert len(cluster.submissions) == len(cluster.patch_attempts) == 1
        observations(record, cluster, report, control_reads)
        from installer.delivery import advance

        cluster.services = Services(
            cluster, session, env["DESCRIPTOR_DIGEST"], journey, pace
        )
        advance(cluster.services, (env, commands), call, report, record)


def observations(record, cluster, report, control_reads):
    check_worklist(report["rows"], "foundations", maintained_inputs())
    record("verified", "stage-inputs")
    record("root_creates", len(cluster.submissions))
    record("root_patches", len(cluster.patch_attempts))
    record("members", len(report["members"]))
    record("root_effects", int(cluster.root is not None))
    record("sync_effects", cluster.completions)
    record(
        "cluster_reads",
        len(cluster.reads)
        + len(cluster.api.calls)
        - control_reads
        - cluster.control_reads,
    )
    record("target_uid", cluster.cluster_uid)
    record("missing_child_reads", control_reads)
    record("withheld_grant_reads", cluster.control_reads)
    record("foundation_writes", len(cluster.foundation_writes))


def check_omission(session, cluster, commands, env):
    before = snapshots(session)
    cluster.omit = "perfeng-checkout-439-postgres"
    for name in ("stage-inputs", "deliver-postgres-password"):
        exercise(commands[name], session.parent, env, refused="root member")
    assert snapshots(session) == before and not cluster.foundation_writes
    cluster.omit = None
