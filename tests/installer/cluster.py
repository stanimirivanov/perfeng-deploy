"""Bridge clean processes to a single in-memory recording Kubernetes API."""

from contextlib import contextmanager
import json
from pathlib import Path
import socketserver
import subprocess
from tempfile import TemporaryDirectory
import threading

from activation.argo import SyncDestination, reply
from activation.stage import Destination, SERVER

# Runs only in the isolated laptop. All Kubernetes and proxy traffic goes
# through the parent recorder. Other subprocesses include real Git and Cosign.
CLIENT = """
if endpoint := os.environ.get("RECORDED_API"):
    import json, subprocess
    from unittest.mock import MagicMock
    run, start = subprocess.run, subprocess.Popen
    def recorded(argv, **kwargs):
        if argv[:2]==["openssl","verify"]:
            return run([os.environ["OPENSSL"],*argv[1:]],**kwargs)
        if Path(argv[0]).name not in ("kubectl", "curl","psql"):
            return run(argv, **kwargs)
        data = (kwargs.get("input") or b"").decode()
        with socket.socket(socket.AF_UNIX) as channel:
            channel.settimeout(10)
            channel.connect(endpoint)
            channel.sendall(json.dumps([argv, data,kwargs["env"] if argv[0]=="psql" else {}]).encode()+b"\\n")
            result = json.load(channel.makefile("rb"))
        if result is None:
            raise subprocess.TimeoutExpired(argv, 12)
        if isinstance(result, dict):
            if "stdout_hex" in result:
                assert argv[0] == "psql" and result["returncode"] == 0
                return subprocess.CompletedProcess(argv, 0,
                    stdout=bytes.fromhex(result["stdout_hex"]),
                    stderr=bytes.fromhex(result["stderr_hex"]))
            assert "patch" in argv or argv[0] == "psql"
            if not kwargs.get("check"):
                return subprocess.CompletedProcess(argv, result["returncode"], stdout=b"")
            raise subprocess.CalledProcessError(result["returncode"], argv, stderr=b"private-error")
        return subprocess.CompletedProcess(argv, 0, stdout=result.encode())
    def proxy(argv, **kwargs):
        if Path(argv[0]).name != "kubectl":
            return start(argv, **kwargs)
        assert argv[8] == "proxy" and "--reject-methods" in argv
        with socket.socket(socket.AF_UNIX) as local:
            local.bind(argv[argv.index("--unix-socket")+1])
        return MagicMock()
    subprocess.run, subprocess.Popen = recorded, proxy
"""


class Cluster(SyncDestination):
    def __init__(self, path, uid):
        super().__init__(path, self.observe_external)
        self.cluster_uid = uid
        self.api = Destination()
        self.api.cluster_uid = uid
        self.api.objects.pop(SERVER)
        self.reads = []
        self.completions = 0
        self.control_reads = 0
        self.errors = []
        self.omit = None
        self.foundation_writes = []

    def observe_external(self, args, **kwargs):
        if args[0] == "kubectl":
            assert args[6:11] == ["config", "view", "--minify", "--flatten", "--raw"]
            config = json.loads(Path(args[2]).read_bytes())
            return reply(
                args,
                config if "json" in args[11:] else config["clusters"][0]["cluster"],
            )
        assert Path(args[0]).name == "curl" and "--unix-socket" in args
        assert "--data-binary" not in args and "--request" not in args
        status, doc = self.api.response(
            "GET",
            args[-1].removeprefix("http://localhost"),
            args[args.index("--header") + 1].removeprefix("Accept: "),
        )
        return subprocess.CompletedProcess(
            args, 0, json.dumps(doc).encode() + f"\n{status}".encode()
        )

    def complete(self, operation):
        super().complete(operation)
        self.completions += 1

    def get(self, args, **kwargs):
        if args[8] == self.omit:
            return reply(args, None)
        return super().get(args, **kwargs)

    services = None

    def request(self, args, data, env):
        if self.services:
            return self.services.request(args, data, env)
        if self.patch_attempts and (
            "create" in args or "patch" in args or "--data-binary" in args
        ):
            self.foundation_writes.append(args[0])
            raise AssertionError("unexpected write after sync")
        if args[0] == "kubectl":
            assert args[6] in ("config", "get", "auth", "create", "patch")
            if args[6] == "patch":
                assert args[7:9] == [
                    "applications.argoproj.io",
                    self.root["metadata"]["name"],
                ]
                assert "sync-token" in Path(args[2]).read_text()
            if args[6] in ("get", "auth"):
                self.reads.append(args[6:9])
        try:
            return self.run(args, input=data.encode()).stdout.decode()
        except subprocess.TimeoutExpired:
            return None


@contextmanager
def endpoint(cluster):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                request = json.loads(self.rfile.readline())
                result = cluster.request(*request)
                self.wfile.write(json.dumps(result).encode())
            except Exception as error:
                cluster.errors.append(error)
                raise

    with TemporaryDirectory() as tmp:
        path = tmp + "/api"
        with socketserver.UnixStreamServer(path, Handler) as server:
            thread = threading.Thread(
                target=server.serve_forever, args=(0.05,), daemon=True
            )
            thread.start()
            try:
                yield path
            finally:
                server.shutdown()
                thread.join()
                assert not cluster.errors
