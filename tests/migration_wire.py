"""Recording Kubernetes transport and a separate synthetic SQL destination."""

from contextlib import closing, contextmanager
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import sqlite3
import ssl
from threading import Lock, Thread
from urllib.parse import urlsplit

from acquisition_wire import certificate
from activation.stage import ACCEPT, Destination

NAME = "perfeng-checkout-439-migration"
NS = "perf-platform"
PATH = f"/apis/batch/v1/namespaces/{NS}/jobs"
FENCE = NAME + "-dispatch"
FENCE_PATH = f"/api/v1/namespaces/{NS}/configmaps/{FENCE}"
VAP = "admissionregistration.k8s.io"
OWNER = "checkout-migration-creator"
WRITER = {"username": f"system:serviceaccount:{NS}:{OWNER}", "uid": "writer-uid"}
OWNER_PATH = f"/api/v1/namespaces/{NS}/serviceaccounts/{OWNER}"
CLUSTER_PATH = "/api/v1/namespaces/kube-system"
SELF_REVIEW_PATH = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
UID = "accepted-job-uid"
START = "2026-01-01T00:00:00Z"
APPLIED = "2026-01-01T00:00:02.000500Z"
END = "2026-01-01T00:00:02Z"
SQL = "CREATE TABLE effect (id INTEGER PRIMARY KEY)"
VERSION = "001_control.sql"
POD_UID = "original-migration-pod-uid"
CLIENT_ADDRESS = "10.244.0.17"
SERVER_ADDRESS = "10.244.0.19"
CLIENT_PORT = 41512
MIGRATION_XID = 401
OTHER_XID = 400
EXECUTE = (
    "duration: 0.044 ms  execute stmtcache_3b: "
    "INSERT INTO perfeng_control.schema_migrations(version,sha256) VALUES ($1,$2)"
)


def session_logs(xid, source_address=CLIENT_ADDRESS, source_port=CLIENT_PORT):
    session = {
        "session_id": "6955b901.29",
        "remote_host": source_address,
        "remote_port": source_port,
        "dbname": "perfeng",
        "user": "perfeng_migration",
        "error_severity": "LOG",
    }
    login = {
        **session,
        "line_num": 1,
        "timestamp": "2026-01-01 00:00:01.050 UTC",
        "message": (
            "connection authorized: user=perfeng_migration database=perfeng "
            "application_name=perfeng-checkout-439-migration "
            "SSL enabled (protocol=TLSv1.3, cipher=TLS_AES_256_GCM_SHA384, bits=256)"
        ),
    }
    insert = {
        **session,
        "timestamp": "2026-01-01 00:00:02.001 UTC",
        "line_num": 2,
        "txid": xid,
        "message": EXECUTE,
    }

    return login, insert


def stored_job(request, uid=UID):
    """Model the Kubernetes v1.35 defaulted response independently of the client."""
    job = deepcopy(request)
    job["metadata"].update(uid=uid, resourceVersion="15", generation=1)
    spec = job["spec"]
    spec.update(
        parallelism=1,
        completions=1,
        completionMode="NonIndexed",
        suspend=False,
        manualSelector=False,
        podReplacementPolicy="TerminatingOrFailed",
        selector={"matchLabels": {"batch.kubernetes.io/controller-uid": uid}},
    )
    template = spec["template"]
    template["metadata"].update(creationTimestamp=None)
    template["metadata"]["labels"].update(
        {
            "batch.kubernetes.io/controller-uid": uid,
            "controller-uid": uid,
            "batch.kubernetes.io/job-name": NAME,
            "job-name": NAME,
        }
    )
    pod = template["spec"]
    pod.update(
        terminationGracePeriodSeconds=30,
        dnsPolicy="ClusterFirst",
        schedulerName="default-scheduler",
        serviceAccount="default",
    )
    pod["containers"][0].update(
        terminationMessagePath="/dev/termination-log", terminationMessagePolicy="File"
    )
    pod["volumes"][0]["configMap"]["defaultMode"] = 420
    job["status"] = dict(
        succeeded=1,
        startTime=START,
        completionTime=END,
        conditions=[{"type": "Complete", "status": "True"}],
    )
    return job


def job_create_event(request, job, user):
    """Record the server response independently of the client's acknowledgement."""
    response = deepcopy(job)
    response.pop("status")
    decoded = deepcopy(request)
    decoded.update(status={}, spec=deepcopy(job["spec"]))
    del decoded["spec"]["selector"]
    decoded["spec"]["template"]["metadata"] = deepcopy(
        request["spec"]["template"]["metadata"]
    )
    return {
        "apiVersion": "audit.k8s.io/v1",
        "kind": "Event",
        "level": "RequestResponse",
        "auditID": "45f27c95-84ab-4142-a1a6-d4a659bda919",
        "stage": "ResponseComplete",
        "verb": "create",
        "requestURI": PATH,
        "user": deepcopy(user),
        "requestObject": decoded,
        "responseStatus": {"code": 201},
        "responseObject": response,
        "requestReceivedTimestamp": "2025-12-31T23:59:59.600Z",
        "stageTimestamp": "2025-12-31T23:59:59.700Z",
    }


def resource(name, kind, *, namespaced=True):
    return {
        "name": name,
        "kind": kind,
        "namespaced": namespaced,
        "verbs": ["get", "list"],
    }


def api_group(name):
    version = {"groupVersion": f"{name}/v1", "version": "v1"}
    return {"name": name, "versions": [version], "preferredVersion": version}


def discovery(path):
    if path == "/api":
        return {"kind": "APIVersions", "apiVersion": "v1", "versions": ["v1"]}
    if path == "/apis":
        return {
            "kind": "APIGroupList",
            "apiVersion": "v1",
            "groups": [api_group("batch"), api_group(VAP)],
        }
    resources = {
        "/api/v1": [
            resource("namespaces", "Namespace", namespaced=False),
            resource("serviceaccounts", "ServiceAccount"),
            resource("configmaps", "ConfigMap"),
        ],
        "/apis/batch/v1": [resource("jobs", "Job")],
        f"/apis/{VAP}/v1": [
            resource(name, kind, namespaced=False)
            for name, kind in (
                ("validatingadmissionpolicies", "ValidatingAdmissionPolicy"),
                (
                    "validatingadmissionpolicybindings",
                    "ValidatingAdmissionPolicyBinding",
                ),
            )
        ],
    }
    if path in resources:
        return {
            "kind": "APIResourceList",
            "apiVersion": "v1",
            "groupVersion": path.removeprefix("/api/").removeprefix("/apis/"),
            "resources": resources[path],
        }
    return None


class MigrationAPI:
    """Track attempted creates, accepted Jobs and committed SQL effects separately."""

    def __init__(self, path, checksum):
        self.stage = Destination()
        self.stage.objects.update(
            {
                "perfeng-control-plane-registry": ("secrets", "registry-uid"),
                "perfeng-control-plane-database": ("secrets", "database-uid"),
                "perfeng-checkout-439-postgres-ca": ("configmaps", "ca-uid"),
            }
        )
        self.stage.versions.update(dict.fromkeys(self.stage.objects, "9"))
        self.calls = []
        self.writer_calls = []
        self.writer_cluster_uid = None
        self.writer_identity = WRITER.copy()
        self.after_get = {}
        self.requests = []
        self.accepted = []
        self.guard = {}
        self.reviewed = b""
        self.job = None
        self.job_create_audit = None
        self.fence = None
        self.fence_requests = []
        self.fence_updates = []
        self.fence_ack = "acknowledged"
        self.lock = Lock()
        self.withdrawn = False
        self.ack = "lost"
        self.readers = None
        self.db_path = path / "database.sqlite"
        self.checksum = checksum
        self.other_migrator = False
        self.inserts = []
        self.authorizations = []
        self.connection = None
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute(
                "CREATE TABLE schema_migrations(version TEXT PRIMARY KEY, sha256 TEXT, applied_at TEXT, xmin INTEGER)"
            )

    def install(self, preview):
        self.reviewed = preview["requestBody"].encode()
        for index, item in enumerate(deepcopy(preview["admission"])):
            item["metadata"].update(
                uid=f"guard-{index}", generation=1, resourceVersion="9"
            )
            if item["kind"] == "ValidatingAdmissionPolicy":
                item["status"] = {"observedGeneration": 1, "typeChecking": {}}
            self.guard[item["kind"], item["metadata"]["name"]] = item
        self.fence = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": FENCE,
                "namespace": NS,
                "uid": "dispatch-uid",
                "resourceVersion": "60",
            },
            "immutable": False,
            "data": {"request-digest": preview["requestDigest"]},
        }
        return {
            "items": list(deepcopy(self.guard).values()),
            "dispatchFence": deepcopy(self.fence),
        }

    def ledger(self, *, with_xmin=False):
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT version, sha256, applied_at, xmin FROM schema_migrations ORDER BY version"
            ).fetchall()
        if with_xmin:
            return [dict(row) for row in rows]
        return [
            {key: row[key] for key in ("version", "sha256", "applied_at")}
            for row in rows
        ]

    def apply_migrations(self, xid, source_address, source_port):
        """Record inserts separately from the retained Kubernetes Pod connection."""
        with closing(sqlite3.connect(self.db_path)) as db, db:
            db.execute("BEGIN")
            if db.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0]:
                return
            db.execute(SQL)
            db.execute("INSERT INTO effect VALUES (1)")
            db.execute(
                "INSERT INTO schema_migrations VALUES (?, ?, ?, ?)",
                (VERSION, self.checksum, APPLIED, xid),
            )
        login, insert = session_logs(xid, source_address, source_port)
        self.authorizations.append(login)
        self.inserts.append(insert)

    def effects(self):
        with closing(sqlite3.connect(self.db_path)) as db, db:
            exists = db.execute(
                "SELECT COUNT(*) FROM sqlite_schema WHERE name='effect'"
            ).fetchone()[0]
            return (
                db.execute("SELECT COUNT(*) FROM effect").fetchone()[0] if exists else 0
            )

    def record(self, method, path, actor):
        call = (method, path)
        self.calls.append(call)
        if actor == "Bearer writer-token":
            self.writer_calls.append(call)

    def get(self, path, accept, actor):
        if accept == ACCEPT:
            return self.stage.response("GET", path, accept)
        discovered = discovery(path)
        if discovered:
            return 200, discovered
        fixed = {
            CLUSTER_PATH: {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": "kube-system",
                    "uid": (
                        self.writer_cluster_uid
                        if actor == "Bearer writer-token" and self.writer_cluster_uid
                        else self.stage.cluster_uid
                    ),
                },
            },
            OWNER_PATH: {
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {"name": OWNER, "namespace": NS, "uid": "writer-uid"},
            },
            **{
                f"/apis/{VAP}/v1/{resource}/{NAME}": self.guard.get((kind, NAME))
                for resource, kind in (
                    ("validatingadmissionpolicies", "ValidatingAdmissionPolicy"),
                    (
                        "validatingadmissionpolicybindings",
                        "ValidatingAdmissionPolicyBinding",
                    ),
                )
            },
            f"{PATH}/{NAME}": self.job,
            FENCE_PATH: self.fence,
        }
        result = deepcopy(fixed.get(path))
        if path == FENCE_PATH and self.readers is not None:
            self.readers.wait(timeout=10)
        if result is None:
            return 404, status("NotFound", 404)
        return 200, result

    def put(self, path, body, actor):
        with self.lock:
            self.fence_requests.append((path, body, actor))
            if (
                path != FENCE_PATH
                or actor != "Bearer writer-token"
                or self.fence is None
            ):
                return 403, status("Forbidden", 403), {}
            requested = json.loads(body)
            if (
                requested["metadata"]["resourceVersion"]
                != self.fence["metadata"]["resourceVersion"]
            ):
                return 409, status("Conflict", 409), {}
            if self.fence["immutable"] or requested != {
                **self.fence,
                "immutable": True,
            }:
                return 403, status("Forbidden", 403), {}
            requested["metadata"]["resourceVersion"] = "61"
            self.fence = requested
            self.fence_updates.append(deepcopy(requested))
            return self.fence_response(requested)

    def fence_response(self, requested):
        if self.fence_ack == "lost":
            return None, {}, {}
        reply = deepcopy(requested)
        if self.fence_ack == "wrong-uid":
            reply["metadata"]["uid"] = "replacement"
        if self.fence_ack == "wrong-digest":
            reply["data"]["request-digest"] = "wrong"
        if self.fence_ack == "stale-version":
            reply["metadata"]["resourceVersion"] = "60"
        if self.fence_ack == "numeric-immutable":
            reply["immutable"] = 1
        if self.fence_ack == "duplicate-immutable":
            return 200, b'{"immutable":false,' + json.dumps(reply).encode()[1:], {}
        if self.fence_ack == "missing-version":
            del reply["metadata"]["resourceVersion"]
        return 200, reply, {}

    def post(self, path, body, actor):
        if path == SELF_REVIEW_PATH:
            who = (
                self.writer_identity
                if actor == "Bearer writer-token"
                else {"username": "reader"}
            )
            return (
                201,
                {
                    "apiVersion": "authentication.k8s.io/v1",
                    "kind": "SelfSubjectReview",
                    "status": {"userInfo": who},
                },
                {},
            )
        with self.lock:
            self.requests.append((path, body, actor))
            if (
                self.withdrawn
                or path != PATH
                or actor != "Bearer writer-token"
                or json.loads(body) != json.loads(self.reviewed)
            ):
                return 403, status("Forbidden", 403), {}
            if self.job is not None:
                return 409, status("AlreadyExists", 409), {}
            return self.accept(body)

    def accept(self, body):
        if self.ack == "lost-before-accept":
            return None, {}, {}
        if self.ack == "redirect":
            return 307, {}, {"Location": "/unbound"}
        if self.ack == "retry":
            return 429, {}, {"Retry-After": "0"}
        request = json.loads(body)
        job = stored_job(request)
        self.job_create_audit = job_create_event(request, job, self.writer_identity)
        self.accepted.append(UID)
        if self.other_migrator:
            self.apply_migrations(OTHER_XID, "10.244.0.23", 45125)
        self.connection = {
            "podUid": POD_UID,
            "sourceAddress": CLIENT_ADDRESS,
            "sourcePort": CLIENT_PORT,
            "destinationAddress": SERVER_ADDRESS,
            "destinationPort": 5432,
            "openedAt": "2026-01-01T00:00:01Z",
            "closedAt": "2026-01-01T00:00:03Z",
        }
        self.apply_migrations(MIGRATION_XID, CLIENT_ADDRESS, CLIENT_PORT)
        self.job = job
        return (None if self.ack == "lost" else 201), self.job, {}


def status(reason, code):
    return {
        "apiVersion": "v1",
        "kind": "Status",
        "status": "Failure",
        "reason": reason,
        "code": code,
    }


@contextmanager
def serve(directory, api):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path
            actor = self.headers["Authorization"]
            api.record(self.command, path, actor)
            code, result = api.get(path, self.headers["Accept"], actor)
            api.after_get.pop(path, lambda: None)()
            self.respond(code, result, {})

        def do_POST(self):
            self.write(api.post)

        def do_PUT(self):
            self.write(api.put)

        def write(self, perform):
            path = urlsplit(self.path).path
            actor = self.headers["Authorization"]
            api.record(self.command, path, actor)
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            code, result, headers = perform(path, raw, actor)
            if code is not None:
                self.respond(code, result, headers)
            else:
                self.close_connection = True

        def respond(self, code, result, headers):
            data = result if isinstance(result, bytes) else json.dumps(result).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    pem = certificate(directory, names="IP:127.0.0.1")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pem)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield {
                "server": f"https://127.0.0.1:{server.server_port}",
                "certificate-authority": str(pem),
            }
        finally:
            server.shutdown()
            thread.join()
