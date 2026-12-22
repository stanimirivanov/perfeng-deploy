"""Private owner clients and their recorded Kubernetes resource endpoint."""

from base64 import b64decode, b64encode
from hashlib import sha256
import json
from pathlib import Path
import secrets
import socket
from uuid import uuid4

from installer.owners import BOOTSTRAP, CA, DATABASE, KEYCLOAK, PREPARATION, attest
from installer.reader import NAME, NS

STORAGE_OWNER = "Storage and Operations"
REGISTRY_OWNER = "Infrastructure and Operations"
DOCKER = ".dockerconfigjson"


class Resources:
    """Issue identities only on accepted creates, visible to the stage observer."""

    def __init__(self, api):
        self.api = api
        self.tokens = {
            role: secrets.token_hex()
            for role in ("Database", REGISTRY_OWNER, STORAGE_OWNER, "kubelet")
        }
        self.objects = {}
        self.posts = []
        self.reads = []

    def request(self, args, data):
        _, token, method, path = args
        (role,) = [r for r, value in self.tokens.items() if token == value]
        name = path.split("/")[-1] if method == "GET" else data["metadata"]["name"]
        assert name in PREPARATION
        owner = {NAME: REGISTRY_OWNER, BOOTSTRAP: STORAGE_OWNER}.get(name, "Database")
        kind = "ConfigMap" if name == CA else "Secret"
        plural = kind.lower() + "s"
        collection = f"/api/v1/namespaces/{NS}/{plural}"
        if method == "GET":
            assert path == collection + "/" + name
            assert role == owner or (role == "kubelet" and name == NAME)
            self.reads.append((role, name))
            return self.objects[name]
        assert role == owner and method == "POST" and path == collection
        self.posts.append((role, name))
        assert name not in self.api.objects and name not in self.objects
        assert data["kind"] == kind and data["apiVersion"] == "v1" and data["immutable"]
        assert data["metadata"] == dict(namespace=NS, name=name)
        uid, version = str(uuid4()), str(len(self.posts))
        data["metadata"].update(uid=uid, resourceVersion=version)
        self.objects[name] = data
        self.api.objects[name] = plural, uid
        self.api.versions[name] = version
        return data


def request(endpoint, token, name, body=None):
    plural = "configmaps" if name == CA else "secrets"
    path = f"/api/v1/namespaces/{NS}/{plural}"
    method = "POST" if body else "GET"
    if not body:
        path += "/" + name
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(10)
        channel.connect(endpoint)
        channel.sendall(
            json.dumps([["owner", token, method, path], body, {}]).encode() + b"\n"
        )
        return json.load(channel.makefile("rb"))


def encode(raw):
    return b64encode(raw).decode()


def deliver(w, endpoint, name, values):
    owner = w.owners[name]
    token = w.resources.tokens[owner]
    doc = dict(apiVersion="v1", metadata=dict(namespace=NS, name=name), immutable=True)
    if name == CA:
        doc.update(kind="ConfigMap", data=values)
    else:
        doc.update(
            kind="Secret",
            type="kubernetes.io/dockerconfigjson" if name == NAME else "Opaque",
            data={key: encode(value.encode()) for key, value in values.items()},
        )
    created = request(endpoint, token, name, doc)
    observed = request(endpoint, token, name)
    assert (
        created == observed
        and observed["metadata"]["uid"]
        and observed["metadata"]["resourceVersion"]
    )
    assert observed["data"] == doc["data"] and observed["immutable"]
    assert w.api.objects[name][1] == observed["metadata"]["uid"]
    assert w.api.versions[name] == observed["metadata"]["resourceVersion"]
    return observed


def supply(w, endpoint, credential, record):
    directory = w.session / "database"
    ca = (directory / "ca.crt").read_bytes()
    assert "sha256:" + sha256(ca).hexdigest() == w.destination["tlsCaDigest"]
    deliver(w, endpoint, BOOTSTRAP, w.bootstrap)
    record("verified", "Storage and Operations bootstrap Secret")
    deliver(w, endpoint, CA, {"ca.pem": ca.decode()})
    record("verified", "Database CA")
    credentials = deliver(
        w,
        endpoint,
        DATABASE,
        {
            "migration-password": secrets.token_hex(),
            "runtime-password": secrets.token_hex(),
        },
    )
    record("verified", "Database roles Secret")
    deliver(w, endpoint, KEYCLOAK, {"password": secrets.token_hex()})
    record("verified", "Database Keycloak Secret")
    password_file = directory / "preparation.pgpass"
    with password_file.open("a") as stream:
        for role in ("migration", "runtime"):
            secret = b64decode(credentials["data"][role + "-password"]).decode()
            stream.write(
                f"{w.destination['tlsHost']}:15432:perfeng:perfeng_{role}:{secret}\n"
            )
    config = json.dumps({"auths": {"ghcr.io": {"auth": credential}}})
    pull = deliver(w, endpoint, NAME, {DOCKER: config})
    record("verified", "Infrastructure and Operations registry Secret")
    assert len(w.resources.posts) == len(PREPARATION)
    assert set(w.resources.objects) == PREPARATION
    for row in w.rows.values():
        attest(w, row, "preparation")
    return pull["metadata"]


ADMIN = "perfeng-postgres-auth"
BINDINGS = {
    "postgres": ("PGPASSWORD", ADMIN, "password"),
    "perfeng_migration": ("MIGRATION_PASSWORD", DATABASE, "migration-password"),
    "perfeng_runtime": ("RUNTIME_PASSWORD", DATABASE, "runtime-password"),
}


def login_bindings(job):
    """Match the psql container's named inputs independently of the preview."""
    pod = job["spec"]["template"]["spec"]
    (container,) = pod["containers"]
    if container["name"] != "psql" or not any(
        v.get("configMap", {}).get("name") == CA for v in pod["volumes"]
    ):
        return {}
    variables = container["env"]
    if [v for v in variables if v["name"] == "PGUSER"] != [
        dict(name="PGUSER", value="postgres")
    ]:
        return {}
    bindings = {}
    for user, (variable, name, key) in BINDINGS.items():
        matches = [v for v in variables if v["name"] == variable]
        if len(matches) != 1:
            return {}
        ref = matches[0].get("valueFrom", {}).get("secretKeyRef")
        if ref != dict(name=name, key=key) or "value" in matches[0]:
            return {}
        bindings[user] = (ref["name"], ref["key"])
    return bindings


def verify_login(w, env):
    """Check a simulated connection using the delivered value for this exact user."""
    user = env["PGUSER"]
    if user == "postgres":
        return check_password(env, w.secrets[ADMIN], "password")
    (job,) = w.jobs.values()
    bindings = login_bindings(job)
    if user not in bindings or user in w.role_logins:
        return False
    name, key = bindings[user]
    if not check_password(env, w.resources.objects[name], key):
        return False
    if (
        Path(env["PGSSLROOTCERT"]).read_text()
        != w.resources.objects[CA]["data"]["ca.pem"]
    ):
        return False
    w.role_logins.append(user)
    return True


def check_password(env, obj, key):
    secret = b64decode(obj["data"][key]).decode()
    prefix = ":".join(
        [env["PGHOST"], env["PGPORT"], env["PGDATABASE"], env["PGUSER"], ""]
    )
    entries = Path(env["PGPASSFILE"]).read_text().splitlines()
    return [line for line in entries if line.startswith(prefix)] == [prefix + secret]
