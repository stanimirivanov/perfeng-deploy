"""Deliver one authorized Database input, retaining the owner's exclusive receipt."""

from base64 import b64encode
import os
from pathlib import Path
from subprocess import SubprocessError  # noqa: S404 -- handle bounded probe failures
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from handoff._root_preview import Doc, Target
from handoff._validation import required_text
from handoff.canonical_json import encode, parse_json
from handoff.errors import Refused
from ._access import Target as Registered
from ._checks import access
from ._probe import call
from ._worklist import worklist

_NAMES = {
    "tls": "perfeng-checkout-439-postgres-server-tls",
    "password": "perfeng-postgres-auth",
}
_HOST = "postgres.perf-platform.svc.cluster.local"
_NS = "perf-platform"


def _tls(directory: Path, tmp: Path) -> dict[str, bytes]:
    chain = (directory / "tls.crt").read_bytes()
    key = (directory / "tls.key").read_bytes()
    access(b"PRIVATE KEY" not in chain, "Database: separate the server chain and key")
    cert = x509.load_pem_x509_certificate(chain)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    access(
        _HOST in names.value.get_values_for_type(x509.DNSName)
        and cert.public_key() == load_pem_private_key(key, password=None).public_key(),
        "Database: check the service SAN and key pair",
    )
    pem = tmp / "chain.pem"
    pem.write_bytes(chain)
    call(
        [
            "openssl",
            "verify",
            "-no-CApath",
            "-no-CAstore",
            "-purpose",
            "sslserver",
            "-verify_hostname",
            _HOST,
            "-CAfile",
            str(directory / "ca.crt"),
            "-untrusted",
            str(pem),
            str(pem),
        ],
    ).check_returncode()
    return {"tls.crt": chain, "tls.key": key}


def _writer(session: Path, uid: str, tmp: Path) -> Target:
    enrolled = session / "enrollment"
    observer = Target.from_registration(session / "workloads/registration.json")
    access(observer.uid == uid, "Database: target registration changed")
    connection = Registered(uid, observer.context).snapshot(
        observer.kubeconfig, session / "database/writer.kubeconfig", tmp, enrolled
    )
    target = Target(connection.path, connection.context, uid)
    actor = target.actor()
    access(
        actor.get("username") == "system:serviceaccount:perf-platform:db-writer"
        and actor.get("uid")
        == required_text(
            (enrolled / "database-writer.uid").read_text().strip(), "writer UID"
        ),
        "Database: restore the enrolled writer",
    )
    return target


def _identity(doc: Doc, body: Doc) -> tuple[str, str]:
    meta = doc.get("metadata", {})
    access(
        isinstance(meta, dict)
        and not meta.get("deletionTimestamp")
        and all(meta.get(k) == v for k, v in body["metadata"].items())
        and doc.get("immutable") is True
        and all(doc.get(k) == body[k] for k in ("kind", "apiVersion", "type", "data")),
        "Database: reconcile unexpected Secret contents or identity",
    )
    return required_text(meta.get("uid"), "Secret UID"), required_text(
        meta.get("resourceVersion"), "Secret version"
    )


def _create(target: Target, body: Doc, receipt: Path) -> Doc:
    with receipt.open("xb") as stream:
        os.fsync(stream.fileno())
        parent = os.open(receipt.parent, os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        result = target.kubectl(
            "create", "-n", _NS, "-f", "-", "-o", "json", data=encode(body)
        )
        uid, version = _identity(parse_json(result), body)
        name = body["metadata"]["name"]
        observed = target.kubectl("get", "secret", name, "-n", _NS, "-o", "json")
        access(
            _identity(parse_json(observed), body) == (uid, version),
            "Database: reconcile changed Secret",
        )
        stream.write(f"{uid} {version}\n".encode())
        os.fsync(stream.fileno())
    return {"name": name, "uid": uid, "resourceVersion": version}


def _readback(session: Path, before: Doc, receipt: Doc) -> Doc:
    current = worklist(session, "foundations")
    rows = [r for r in current["rows"] if r["requirement"]["name"] == receipt["name"]]
    access(
        current["targetUid"] == before["targetUid"]
        and current["descriptor"] == before["descriptor"]
        and len(rows) == 1
        and rows[0].get("evidenceScope", {}).get("object")
        == {k: receipt[k] for k in ("uid", "resourceVersion")},
        "Database: reconcile the original receipt with the observer before continuing",
    )
    return {**receipt, "row": rows[0]}


def _verified_tls(report: Doc, receipt: Path) -> None:
    rows = [r for r in report["rows"] if r["requirement"]["name"] == _NAMES["tls"]]
    access(
        len(rows) == 1 and rows[0]["status"] == "verified",
        "Database: verify the current TLS assertion before password delivery",
    )
    if receipt.is_symlink():
        raise Refused("Database: restore the original TLS receipt")
    if receipt.exists():
        observed = rows[0]["evidenceScope"]["object"]
        access(
            receipt.is_file()
            and receipt.read_bytes()
            == f"{observed['uid']} {observed['resourceVersion']}\n".encode(),
            "Database: reconcile the original TLS receipt",
        )


def deliver(session: Path, item: str) -> Doc:
    """Create only an absent released input under a separate Database grant."""
    report = worklist(session, "foundations")
    directory = session / "database"
    if item == "password":
        _verified_tls(report, directory / "tls.receipt")
    name = _NAMES[item]
    rows = [r for r in report["rows"] if r["requirement"]["name"] == name]
    access(
        len(rows) == 1 and rows[0]["action"] == "owner-delivery",
        "Database: observe the existing row before delivery",
    )
    row = rows[0]["requirement"]
    access(
        row["kind"] == "Secret"
        and row["namespace"] == _NS
        and row["role"] == "Database"
        and row["stage"] == "foundations"
        and rows[0]["source"] == "external",
        "Database: check released owner and scope",
    )
    with TemporaryDirectory(dir=session) as tmp:
        target = _writer(session, report["targetUid"], Path(tmp))
        try:
            values = (
                _tls(directory, Path(tmp))
                if item == "tls"
                else {"password": (directory / "password").read_bytes()}
            )
            access(
                all(values.values()) and set(row["keys"]) == set(values),
                "Database: check released keys and private inputs",
            )
            body = {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": name, "namespace": _NS},
                "type": "kubernetes.io/tls" if item == "tls" else "Opaque",
                "immutable": True,
                "data": {k: b64encode(v).decode() for k, v in values.items()},
            }
            receipt = _create(target, body, directory / (item + ".receipt"))
            return _readback(session, report, receipt)
        except (
            OSError,
            ValueError,
            TypeError,
            SubprocessError,
            x509.ExtensionNotFound,
        ) as exc:
            raise Refused(
                "Database: verify private material and reconcile the original receipt and live UID before any further create"
            ) from exc
