"""External effects produced only by recorded installed requests."""

import secrets
from uuid import uuid4
from installer.deliveries import Resources, encode, verify_login
from contextlib import contextmanager
from pathlib import Path
import json
from cryptography.hazmat.primitives.asymmetric import ec
from activation.stage import SERVER, scope_uri
from preparation.controllers import PREFIX, reconcile
from preparation.wire import Wire, bearer

STORAGE = "e3-server-dispatch"
SECRETS = "https://127.0.0.1:6443/api/v1/namespaces/perf-platform/secrets"

ACTORS = {
    "database": ("perf-platform:db-writer", "db-uid"),
    "storage": ("perf-platform:perfeng-e3-secret-writer", "storage-uid"),
    "foundation": ("argocd:foundation-sync", "foundation-uid"),
}


class Services(Wire):
    """Reuse the recorded SQL and Kubernetes Job services without their fixture setup."""

    login_fault = None

    def __init__(self, cluster, session, digest, journey, pace):
        self.cluster = cluster
        self.api = cluster.api
        self.start_reads = len(self.api.calls)
        self.session = session
        self.enrollment = session / "enrollment"
        self.digest = digest
        self.issuer = scope_uri([self.api.cluster_uid, "Infrastructure"])
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.start_recording()
        self.response = "prompt"
        self.secrets, self.states = {}, {}
        self.syncs = []
        self.pending = {}
        self.pace = pace
        self.journey = journey
        self.rollouts = 0
        self.creates = []
        self.storage_posts = self.storage_denials = 0
        self.storage_request = self.storage_claim = None
        self.resources = Resources(self.api)
        self.worker = dict(name="worker", uid=str(uuid4()))
        self.cache = {}
        self.registry_auth = encode(("worker:" + secrets.token_hex()).encode())
        self.apps = {k: json.loads(v) for k, v in cluster.resources.items()}
        self.apps[cluster.root["metadata"]["name"]] = cluster.root
        self.reads = 0
        self.sql_reads = 0
        self.sql_cases = {}
        self.private_reads = []
        self.granted = None

    @contextmanager
    def measure_sql(self, case):
        """Count recorded psql calls without retaining queries or connection details."""
        assert case not in self.sql_cases
        self.role_logins = []
        before = self.sql_reads
        yield
        self.sql_cases[case] = self.sql_reads - before

    def record_sql(self, record):
        assert sum(self.sql_cases.values()) == self.sql_reads
        record("sql_total", self.sql_reads)
        for case, delta in self.sql_cases.items():
            record("sql_" + case, delta)

    def request(self, args, data, env):
        args[0] = Path(args[0]).name
        if args[0] == "owner":
            return self.resources.request(args, data)
        if args[0] == "psql":
            self.sql_reads += 1
            if not verify_login(self, env):
                return ""
            if self.bad == "destination":
                return "different"
            return self.run(args, env=env).stdout.decode()
        if args[0] == "curl":
            if "--data-binary" not in args:
                return self.cluster.observe_external(args).stdout.decode()
            if self.granted == SERVER or args[-1].endswith("/secrets"):
                return self.post_storage(args, data)
            return self.run(args, input=data.encode()).stdout.decode()
        return self.kubectl_request(args, data)

    def enroll_storage(self, scope, content):
        """Freeze Storage's package and Infrastructure's grant before delivery."""
        self.enroll_claim("storage", STORAGE, "storage-claim", "9", scope)
        self.storage_claim = self.approvals[STORAGE]
        expected = dict(
            apiVersion="v1",
            kind="Secret",
            type="Opaque",
            immutable=True,
            metadata=dict(
                namespace="perf-platform",
                name=SERVER,
                annotations={"perfeng.io/attempt": scope["attempt"]},
            ),
            data={"s3.json": encode(content.encode())},
        )
        self.storage_request = json.dumps(expected, sort_keys=True, indent=2) + "\n"

    def post_storage(self, args, data):
        self.storage_posts += 1
        approval = self.approvals.get(STORAGE)
        actor, uid = ACTORS["storage"]
        expected = dict(
            actor="system:serviceaccount:" + actor,
            actorUID=uid,
            descriptor=self.digest,
            targetUid=self.api.cluster_uid,
            secretName=SERVER,
            secretKey="s3.json",
            namespace="perf-platform",
        )
        if (
            self.storage_posts != 1
            or self.granted != SERVER
            or SERVER in self.secrets
            or SERVER in self.api.objects
            or args[-1] != SECRETS
            or bearer(args) != b"Authorization: Bearer storage\n"
            or not approval
            or approval is not self.storage_claim
            or approval.token != "storage"
            or approval.spent is None
            or self.patches.count(STORAGE) != 1
            or self.claims.get(STORAGE) != approval.spent
            or self.claims[STORAGE]["immutable"] is not True
            or not expected.items() <= approval.original["data"].items()
            or data != self.storage_request
        ):
            self.storage_denials += 1
            return "403"
        self.create(json.loads(data))
        return "201"

    def kubectl_request(self, args, data):
        assert args[0] == "kubectl"
        if args[6] == "config":
            return self.cluster.observe_external(args).stdout.decode()
        if "patch" in args and args[8:10] != ["patch", "applications.argoproj.io"]:
            sealed = self.seal_claim(args)
            return json.dumps(sealed) if sealed else {"returncode": 1}
        token = json.loads(Path(args[2]).read_bytes())["users"][0]["user"]["token"]
        if args[6] == "create":
            assert token == "database"
            return json.dumps(self.create(json.loads(data)))
        if args[8:10] == ["patch", "applications.argoproj.io"]:
            assert token == "foundation"
            return self.patch(args[10], json.loads(data))
        self.reads += 1
        return self.observe(args, token)

    def observe(self, args, token):
        if args[6:8] == ["get", "node"]:
            assert args[8] == self.worker["name"]
            return json.dumps(dict(metadata=self.worker))
        if args[6] == "auth" and token in ACTORS:
            actor, uid = ACTORS[token]
            return json.dumps(
                dict(
                    status=dict(
                        userInfo=dict(
                            username="system:serviceaccount:" + actor, uid=uid
                        )
                    )
                )
            )
        if args[6:8] == ["get", "secret"]:
            assert token == "database"
            self.private_reads.append(args[8])
            return json.dumps(self.secrets[args[8]])
        if args[6:8] == ["get", "appprojects.argoproj.io"]:
            return json.dumps(self.project)
        if args[6:8] == ["get", "--raw"]:
            return self.run(args).stdout.decode()
        if args[6:9] == ["get", "namespaces", "kube-system"]:
            return json.dumps(
                dict(
                    kind="Namespace",
                    metadata=dict(name="kube-system", uid=self.api.cluster_uid),
                )
            )
        if args[8:10] == ["get", "statefulset"]:
            return json.dumps(self.rollout(args[10]))
        if args[6:8] == ["get", "applications.argoproj.io"]:
            self.progress(args[8])
        doc = self.kube(args)
        return json.dumps(doc) if doc else ""

    def rollout(self, child):
        state = self.states[child]
        if child == "postgres" and self.pace != "immediate":
            self.rollouts += 1
            if self.rollouts == 1 or self.pace == "expired":
                return dict(state, status=dict(state["status"], readyReplicas=0))
            if self.pace == "drift":
                return dict(state, metadata=dict(state["metadata"], uid="replacement"))
        return state

    def progress(self, name):
        if name not in self.pending or self.granted != PREFIX + "seaweedfs":
            return
        app = self.apps[name]
        if self.pending[name]:
            self.pending[name] -= 1
            app["status"]["operationState"] = dict(
                phase="Running", operation=app["operation"]
            )
        elif self.pace == "failed":
            app["status"]["operationState"] = dict(
                phase="Failed", operation=app["operation"]
            )
        elif "operation" in app:
            self.states[name.removeprefix(PREFIX)] = reconcile(
                app, app.pop("operation")
            )
            if self.pace == "delayed" and name == PREFIX + "seaweedfs":
                app["status"]["health"]["status"] = "Progressing"
            else:
                del self.pending[name]
        else:
            app["status"]["health"]["status"] = "Healthy"
            del self.pending[name]

    def create(self, doc):
        name = doc["metadata"]["name"]
        assert name == self.granted and name not in self.secrets and doc["immutable"]
        self.creates.append(name)
        self.secrets[name] = doc
        doc["metadata"].update(uid=name + "-uid", resourceVersion="9")
        self.api.objects[name] = ("secrets", name + "-uid")
        self.api.versions[name] = "9"
        return doc

    def patch(self, name, patch):
        assert self.granted == name and name not in self.syncs
        self.syncs.append(name)
        app = self.apps[name]
        assert [p["value"] for p in patch[:2]] == [app["metadata"]["uid"], "15"]
        operation = patch[-1]["value"]
        assert operation["sync"]["revision"] == app["spec"]["source"]["targetRevision"]
        if self.pace != "immediate":
            app["operation"] = operation
            self.pending[name] = 1
            return json.dumps(app)
        self.states[name.removeprefix(PREFIX)] = reconcile(app, operation)
        # Both controller effects precede the loss of the writer response.
        return {"returncode": 1} if name == PREFIX + "postgres" else None
