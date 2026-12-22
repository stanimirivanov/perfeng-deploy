"""Separate private manifest access from signed evidence of a worker pull."""

from pathlib import Path
import os
import re
import stat

from handoff._migration_job import retained_job
from handoff._root_preview import Target as MetadataTarget
from handoff._stage_evidence import (
    OwnerEvidence,
    enrolled_keys,
    issuer_key,
    owner_claims,
    read_private,
)
from handoff._stage_metadata import metadata_reader, object_path, observe
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import ApprovedCheckout
from handoff.errors import Code, Refused
from handoff.registry import Registry
from ._access import Connection
from ._checks import access, need
from ._probe import observe as field

PULL_NAME = "perfeng-control-plane-registry"
NAMESPACE = "perf-platform"


def selected(approved: ApprovedCheckout) -> str:
    """Derive the shared migration and server pin from verified retained members."""
    job, _ = retained_job(approved)
    spec = job["spec"]["template"]["spec"]
    access(
        spec.get("imagePullSecrets") == [{"name": PULL_NAME}],
        "Deploy: verify migration pull Secret binding",
    )
    return str(spec["containers"][0]["image"])


def resolve(session: Path, image: str) -> None:
    """Use only the enrolled reader and an uncached registry transport."""
    path = session / "enrollment/control-plane-image-reader"
    diagnostic = (
        "Infrastructure: restore the private Control Plane image reader enrollment"
    )
    try:
        with os.fdopen(
            os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as stream:
            info = os.fstat(stream.fileno())
            need(
                stat.S_ISREG(info.st_mode)
                and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) == 0o600
                and 0 < info.st_size <= 8192,
                diagnostic,
            )
            data = parse_json(stream.read(8193))
        user = data.get("username")
        token = data.get("token")
        need(
            set(data) == {"username", "token"}
            and isinstance(user, str)
            and re.fullmatch("[a-zA-Z0-9-]+", user)
            and isinstance(token, str)
            and re.fullmatch("[a-zA-Z0-9_-]+", token),
            diagnostic,
        )
    except (OSError, Refused) as exc:
        raise Refused(diagnostic, code=Code.ACCESS) from exc
    Registry.verify_control_plane(image, str(user), str(token))


def cold_worker(
    session: Path, observer: Connection, uid: str, descriptor: str, image: str
) -> str:
    """Check current Secret identity and independently enrolled cold-pull attestation."""
    enrollment = session / "enrollment"
    record = parse_json(
        read_private(enrollment / "first-create" / (uid + ".worker.json"))
    )
    name = record.get("name")
    access(
        isinstance(name, str) and re.fullmatch("[a-z0-9-]+", name),
        "Infrastructure: restore worker enrollment",
    )
    worker = field(observer, "get", "node", str(name), fields=("metadata", "uid"))
    access(worker == record.get("uid"), "Infrastructure: renew stale worker enrollment")
    target = MetadataTarget(observer.path, observer.context, uid)
    with metadata_reader(target) as sock:
        meta = observe(
            sock, object_path("Secret", PULL_NAME, NAMESPACE), PULL_NAME, NAMESPACE
        )
    if not meta:
        raise Refused(
            "Infrastructure: enroll the image pull Secret before worker qualification"
        )
    scope = dict(
        descriptor=descriptor,
        targetUid=uid,
        workerUid=worker,
        image=image,
        namespace=NAMESPACE,
        secret=PULL_NAME,
        object=meta,
        cache="absent",
        result="pulled",
        source="live-worker",
    )
    claims = owner_claims(scope, "Infrastructure")
    key = issuer_key(enrolled_keys(enrollment), claims["iss"])
    try:
        token = read_private(enrollment / "cold-worker.jwt").strip()
    except OSError as exc:
        raise Refused(
            "Infrastructure: restore the independent cold-worker pull evidence before preparation",
            code=Code.ACCESS,
        ) from exc
    try:
        OwnerEvidence(token, key, claims).verify()
    except Refused as exc:
        raise Refused(
            str(exc), code=exc.code, location="Infrastructure cold-worker proof"
        ) from exc
    return meta["uid"]
