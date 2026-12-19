"""Synthetic owner enrollment and retained native evidence for offline replay."""

from hashlib import sha256
import json

from activation.stage import enroll_keys, scope_uri
from cryptography.hazmat.primitives.asymmetric import ec
from handoff.canonical_json import encode, parse_json
from inputs.observer import UID
from installer.reader import IMAGE
from migration_wire import (
    CLIENT_ADDRESS,
    CLIENT_PORT,
    MIGRATION_XID,
    OTHER_XID,
    POD_UID,
    WRITER,
    MigrationAPI,
    job_create_event,
    stored_job,
)
from preparation.wire import DB, sign_ledger
from .release import migration_release
from .client import CHECKSUM, LEDGER
from .evidence import recorded_result, sign_database_observation


def setup_review(directory, rows, fault):
    key = ec.generate_private_key(ec.SECP256R1())
    enroll_keys(
        directory, [({"evidenceJWT": {"iss": scope_uri([UID, "Database"])}}, key)]
    )
    descriptor = "sha256:" + "e" * 64
    sign_ledger(
        directory,
        descriptor,
        key,
        rows,
        foreign=fault == "foreign",
    )
    destination = dict(
        schemaVersion=2, targetUid=UID, jobControllerUid="controller", destination=DB
    )
    (directory / "migration-destination.json").write_bytes(encode(destination))
    job = migration_release(image=IMAGE).native[-1].manifest
    scope = {
        "target-uid": UID,
        "descriptor": descriptor,
        "stage": "preparation",
        "attempt": "initial",
        "approval-policy": "sha256:" + "a" * 64,
        "member-digest": "sha256:" + sha256(encode(job)).hexdigest(),
        "ledger-digest": "sha256:" + sha256(encode(rows)).hexdigest(),
        "destination-enrollment-digest": "sha256:"
        + sha256(encode(destination)).hexdigest(),
    }
    metadata = job["metadata"]
    metadata["name"] = metadata.pop("generateName").removesuffix("-")
    metadata["ownerReferences"] = [
        dict(
            apiVersion="v1",
            kind="ServiceAccount",
            name="checkout-migration-creator",
            uid="other" if fault == "writer" else "writer-uid",
        )
    ]
    metadata["annotations"].update({"perfeng.io/" + k: v for k, v in scope.items()})
    if fault == "scope":
        metadata["annotations"]["perfeng.io/attempt"] = "replacement"
    body = (json.dumps(job, sort_keys=True, separators=(",", ":")) + "\n").encode()
    preview = dict(
        scope,
        job=metadata["name"],
        namespace=metadata["namespace"],
        requestBody=body.decode(),
        requestDigest="sha256:" + sha256(body).hexdigest(),
    )
    if fault == "tampered":
        preview["requestBody"] += " "
    if fault == "wrong-ledger":
        preview["ledger-digest"] = "sha256:" + "0" * 64
    path = directory / "preview"
    path.write_bytes(encode(preview))
    return path, key


def signed_capture(tmp_path):
    enrollment = tmp_path / "enrollment"
    enrollment.mkdir()
    api, key = native_capture(tmp_path, enrollment)
    preview = parse_json((tmp_path / "final-preview.json").read_bytes())
    path = tmp_path / "migration-observation.json"
    result = parse_json(path.read_bytes())["result"]
    return enrollment, preview, api.job, path, result, key


def native_capture(root, enrollment, *, rival=False):
    preview_path, key = setup_review(enrollment, LEDGER, "none")
    preview = json.loads(preview_path.read_bytes())
    request = json.loads(preview["requestBody"])
    api = MigrationAPI(root, CHECKSUM)
    api.job = stored_job(request)
    api.job_create_audit = job_create_event(request, api.job, WRITER)
    api.connection = dict(
        podUid=POD_UID,
        sourceAddress=CLIENT_ADDRESS,
        sourcePort=CLIENT_PORT,
        destinationAddress=DB["serverAddress"],
        destinationPort=DB["tlsPort"],
        openedAt="2026-01-01T00:00:01+00:00",
        closedAt="2026-01-01T00:00:03+00:00",
    )
    if rival:
        api.apply_migrations(OTHER_XID, "10.244.0.23", 45125)
    api.apply_migrations(MIGRATION_XID, CLIENT_ADDRESS, CLIENT_PORT)
    snapshot = dict(
        systemIdentifier=DB["systemIdentifier"],
        databaseOid=DB["databaseOid"],
        serverAddress=DB["serverAddress"],
        db=DB["database"],
        ssl=True,
        readOnly="on",
    )
    before = dict(
        snapshot, observedAt="2025-12-31T23:59:58Z", schemaOid=None, xmax="371"
    )
    after = dict(snapshot, observedAt="2026-01-01T00:00:05Z", xmax="412")
    commit = dict(status="committed", xid=str(api.inserts[0]["txid"]))
    signed = root / "migration-observation.json"
    proof = recorded_result(
        preview,
        api,
        destination=DB,
        before=before,
        after=dict(after, transaction=commit),
    )
    proof["pod"]["createAudit"]["creatorUid"] = "controller"
    proof["mountedCa"].update(
        digest=DB["tlsCaDigest"], containerStartedAt="2026-01-01T00:00:00.925000+00:00"
    )

    sign_database_observation(signed, preview, proof, key)
    for name, value in {
        "final-preview": preview,
        "job": api.job,
        "Job-audit": api.job_create_audit,
        "before": before,
        "commit": commit,
        "expected": LEDGER,
    }.items():
        (root / (name + ".json")).write_bytes(encode(value))
    (root / "request.json").write_text(preview["requestBody"])
    (root / "post-readback").write_bytes(
        encode(after) + encode(api.ledger(with_xmin=True))
    )
    (root / "postgres.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in api.authorizations + api.inserts)
    )
    write_runtime(root, proof, api.job["spec"]["template"]["spec"])
    return api, key


def write_runtime(root, proof, template):
    pod = proof["pod"]
    audit = pod["createAudit"]
    container = template["containers"][0]
    metadata = dict(
        uid=POD_UID,
        namespace=pod["namespace"],
        name="original-pod",
        ownerReferences=[pod["controller"]],
    )
    event = {
        k: audit[k]
        for k in (
            "apiVersion",
            "kind",
            "auditID",
            "level",
            "stage",
            "verb",
            "requestURI",
            "requestReceivedTimestamp",
            "stageTimestamp",
        )
    }
    event.update(
        user=dict(username=audit["username"], uid="controller"),
        responseStatus=dict(code=201),
        responseObject=dict(
            apiVersion="v1",
            kind="Pod",
            metadata=metadata,
            spec=dict(containers=[container], volumes=template["volumes"]),
        ),
    )
    live = dict(
        metadata=metadata,
        spec=dict(containers=[container], volumes=template["volumes"]),
        status=dict(
            podIP=CLIENT_ADDRESS,
            containerStatuses=[
                dict(name="migrate", containerID="containerd://original")
            ],
        ),
    )
    mount = dict(
        args=container["command"],
        container="original",
        pid=123,
        time=1767225600000000000,
        monotonic=0,
        link=dict(link_index=5, address="link"),
        path="/etc/perfeng/postgres-trust/ca.pem",
        observedAt="2026-01-01T00:00:00.900Z",
        unchangedThrough="2026-01-01T00:00:03Z",
        digest=DB["tlsCaDigest"][7:],
        annotations={
            "io.kubernetes.cri.sandbox-uid": POD_UID,
            "io.kubernetes.cri.image-name": IMAGE,
        },
    )
    for name, value in (("Pod-audit", event), ("mount", mount), ("pod", live)):
        (root / (name + ".json")).write_bytes(encode(value))
    (root / "exec.txt").write_text(
        "migrate 123 [0] 0.925: sched:sched_process_exec: filename=/usr/local/bin/migrate "
    )
    route = (
        f"ifindex 5 link {CLIENT_ADDRESS}.{CLIENT_PORT} > {DB['serverAddress']}.5432:"
    )
    (root / "tcp.txt").write_text(
        f"1767225601 {route} Flags [S],\n1767225603 {route} Flags [F.],\n"
    )


def corrupt_capture(root, fault, key):
    path = root / "migration-observation.json"
    signed = json.loads(path.read_bytes())
    preview = json.loads((root / "final-preview.json").read_bytes())
    if fault == "unsigned":
        path.write_bytes(encode(signed["result"]))
    if fault == "changed":
        signed["result"]["audit"]["auditID"] = "changed"
        path.write_bytes(encode(signed))
    if fault in (
        "scope",
        "destination",
        "foreign-key",
        "wrong-job-uid",
        "changed-time",
    ):
        alter_signed_record(path, fault, signed["result"], preview, key)
    if fault == "log":
        logs = root / "postgres.jsonl"
        logs.write_bytes(logs.read_bytes() + logs.read_bytes())
    if fault in (
        "pod",
        "audit",
        "job",
        "ledger",
        "job-audit",
        "ca",
        "image",
        "status-name",
    ):
        alter_native_record(root, fault)


def alter_signed_record(path, fault, result, preview, key):

    if fault == "scope":
        preview["attempt"] = "other"
    if fault == "destination":
        result["destination"]["databaseOid"] += 1
    if fault == "foreign-key":
        key = ec.generate_private_key(ec.SECP256R1())
    if fault == "wrong-job-uid":
        result["jobUid"] = "replacement"
    if fault == "changed-time":
        result["rows"][0]["applied_at"] = "2026-01-01T00:00:01.400Z"
    sign_database_observation(path, preview, result, key)


def alter_native_record(root, fault):
    path = (
        root
        / {
            "pod": "pod.json",
            "audit": "Pod-audit.json",
            "job": "job.json",
            "ledger": "expected.json",
            "job-audit": "Job-audit.json",
            "ca": "mount.json",
            "image": "pod.json",
            "status-name": "pod.json",
        }[fault]
    )
    value = json.loads(path.read_bytes())
    if fault == "ca":
        value["digest"] = "f" * 64
    if fault == "job-audit":
        value["responseObject"]["metadata"]["uid"] = "changed"
    if fault == "status-name":
        value["status"]["containerStatuses"][0]["name"] = "other"
    if fault == "image":
        value["spec"]["containers"][0]["image"] = "other"
    if fault == "pod":
        value["metadata"]["uid"] = "replacement"
    if fault == "audit":
        value["user"]["username"] = "other"
    if fault == "job":
        value["spec"]["backoffLimit"] = 1
    if fault == "ledger":
        value[0]["sha256"] = "0" * 64
    path.write_bytes(encode(value))


def alter_network(root, case):
    path = root / "tcp.txt"
    original = path.read_text()
    opened, closed = original.splitlines(keepends=True)
    extra = {
        "other-port": original.replace(".41512 ", ".41513 "),
        "other-destination-port": original.replace(".5432:", ".5433:"),
        "reply": "1767225602 ifindex 5 link 10.0.0.6.5432 > 10.244.0.17.41512: Flags [.],\n",
        "other-server": original.replace("10.0.0.6", "10.0.0.7"),
        "other-interface": original.replace("ifindex 5 ", "ifindex 6 "),
        "other-source": original.replace("10.244.0.17", "10.244.0.23"),
        "other-link": original.replace("5 link ", "5 foreign "),
        "duplicate": original,
        "malformed": opened.replace("ifindex", "unknown"),
        "reverse-reset": "1767225602 ifindex 5 link 10.0.0.6.5432 > 10.244.0.17.41512: Flags [R.],\n",
        "reset": opened.replace("[S]", "[R.]"),
        "partial-flow": closed.replace(".41512 ", ".41513 "),
        "unrelated": original.replace("5 link ", "6 other ").replace(
            "10.244.0.17", "10.244.0.23"
        ),
    }
    path.write_text(
        closed + opened if case == "reversed" else opened + extra[case] + closed
    )


def alter_pod(root, record, change):
    path = root / f"{record}.json"
    document = parse_json(path.read_bytes())
    pod = document.get("responseObject", document)
    spec = pod["spec"]
    if change == "missing-spec":
        del pod["spec"]
    elif change == "writable-mount":
        spec["containers"][0]["volumeMounts"][0]["readOnly"] = False
    elif change == "numeric-read-only":
        spec["containers"][0]["volumeMounts"][0]["readOnly"] = 1
    elif change == "redirected-mount":
        spec["containers"][0]["volumeMounts"][0]["mountPath"] = "/other"
    elif change == "other-configmap":
        spec["volumes"][0]["configMap"]["name"] = "replacement"
    elif change == "other-key":
        spec["volumes"][0]["configMap"]["items"][0]["key"] = "other"
    elif change == "extra-container":
        spec["containers"].append({"name": "other"})
    elif change in ("initContainers", "ephemeralContainers"):
        spec[change] = [{"name": "other"}]
    elif change == "hostNetwork":
        spec[change] = True
    else:
        spec["containers"][0][change] = (
            ["other"] if change in ("args", "command") else "other"
        )
    path.write_bytes(encode(document))
