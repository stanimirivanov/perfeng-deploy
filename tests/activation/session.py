"""Enroll a synthetic disposable session with distinct credentials."""

from hashlib import sha256
import json
import shutil
from pathlib import Path


from .stage import (
    kubeconfig,
)


def save(path, data):
    path.write_text(json.dumps(data))
    return path


def enroll(session, uid, digest, *, review=None, plan=None):
    cluster = "perfeng-" + session.name + "-disposable"
    context = "kind-" + cluster
    conn = {"server": "https://127.0.0.1:6443", "certificate-authority-data": "Y2E="}
    if session.name == "two":
        conn = {
            "server": "https://127.0.0.1:6444",
            "certificate-authority-data": "Y2Ey",
        }
    files = session / "activation"
    files.mkdir()
    (session / "evidence").mkdir()
    directory = session / "workloads"
    directory.mkdir()
    registration = json.loads(Path(kubeconfig(directory, conn)).read_bytes())
    registration.update(context=context, kubeSystemUid=uid)
    save(directory / "registration.json", registration)
    config = json.loads((directory / "kubeconfig").read_bytes())
    config["current-context"] = config["contexts"][0]["name"] = context
    save(directory / "kubeconfig", config)
    for name in () if review else ("sync", "creator"):
        config["users"][0]["user"]["token"] = name + "-token"
        save(files / (name + ".kubeconfig"), config)
    first = session / "enrollment/first-create"
    first.mkdir()
    save(first / (uid + ".cluster.json"), conn)
    record = save(
        first / (uid + ".json"),
        {
            **registration,
            "clusterName": cluster,
            "target": "perfeng/" + session.name + "-disposable",
            "qualification": {
                "consumer": "perfeng-checkout",
                "auditPolicySha256": "a" * 64,
            },
        },
    )
    plan = plan or b"synthetic plan\0" + uid.encode()
    (files / "saved.tfplan").write_bytes(plan)
    save(
        session / "enrollment/activation.json",
        {
            "targetUid": uid,
            "registrationSha256": sha256(record.read_bytes()).hexdigest(),
            "appliedPlanSha256": sha256(plan).hexdigest(),
            "descriptor": digest,
            "projectUid": "project-uid",
            "phase": "root",
            "spec": {},
            "observerUid": "observer-uid",
            "creatorUid": "writer-uid",
            "syncUid": "sync-writer",
            **(review or {}),
        },
    )
    return str(directory / "registration.json")


def session_for(checkout, uid):
    source = Path(checkout[0])
    session = source / "one"
    session.mkdir(mode=0o700)
    for name in ("anonymous", "enrollment"):
        shutil.copytree(
            source, session / name, symlinks=True, ignore=shutil.ignore_patterns("one")
        )
    enroll(session, uid, checkout[1])
    return session
