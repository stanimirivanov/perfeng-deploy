"""Process and native API support shared by the disposable rehearsals."""

from contextlib import contextmanager, suppress
import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
import time

from checkout_fixtures import REPO, checkout_registry
from handoff.canonical_json import encode


APP_HOLD = "perfeng-checkout-hold-applications"
NAMESPACE_HOLD = "perfeng-checkout-hold-namespaces"
APPLICATIONS = "/apis/argoproj.io/v1alpha1/namespaces/argocd/applications"
NAMESPACES = "/api/v1/namespaces"
SELF_REVIEW = "/apis/authentication.k8s.io/v1/selfsubjectreviews"
ACCESS_REVIEW = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"


@contextmanager
def running(command):
    with (
        TemporaryFile() as output,
        subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT
        ) as process,
    ):
        try:
            yield process, output
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)


@contextmanager
def port_forward(command, *, timeout=15):
    ready = re.compile(rb"^Forwarding from 127\.0\.0\.1:(\d{1,5}) -> \d{1,5}\r?$", re.M)
    with running(command) as (process, output):
        deadline = time.monotonic() + timeout
        offset = 0
        tail = b""
        while time.monotonic() < deadline:
            if (code := process.poll()) is not None:
                raise AssertionError(
                    f"port-forward exited before readiness (code {code})"
                )
            chunk = os.pread(output.fileno(), 8192, offset)
            offset += len(chunk)
            complete, end, tail = (tail + chunk).rpartition(b"\n")
            if end and (match := ready.search(complete)):
                port = int(match[1])
                assert 0 < port <= 65535, "port-forward reported an invalid local port"
                yield port
                return
            if not end and len(tail) > 8192:
                # Discard an oversized warning line through its next newline.
                tail = b"\x00" + tail[-128:]
            if not chunk:
                time.sleep(0.025)
        raise AssertionError("port-forward readiness timed out")


def argo_port_forward(target):
    return port_forward(
        target.command(
            "-n",
            "argocd",
            "port-forward",
            "svc/argocd-server",
            ":443",
            "--address",
            "127.0.0.1",
        )
    )


def policy_ready(target, name):
    try:
        raw = target.run(
            "--request-timeout=3s",
            "get",
            "validatingadmissionpolicy",
            name,
            "--ignore-not-found",
            "-o",
            "json",
            timeout=5,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise AssertionError(f"could not read admission policy: {name}") from None
    assert raw.strip(), f"missing admission policy: {name}"
    policy = json.loads(raw)
    status = policy.get("status", {})
    if status.get("observedGeneration") != policy["metadata"]["generation"]:
        return False
    assert "typeChecking" in status, f"admission policy was not type-checked: {name}"
    assert not status["typeChecking"].get("expressionWarnings"), (
        f"admission policy has type-checking warnings: {name}"
    )
    return True


def wait_policy(target, *names, timeout=32):
    deadline = time.monotonic() + timeout
    while True:
        pending = [name for name in names if not policy_ready(target, name)]
        if not pending:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                "admission policy generation did not become ready: "
                + ", ".join(pending)
            )
        time.sleep(min(0.25, max(0, deadline - time.monotonic())))


def require_denial(reply, label, *, policy=None, authorization=None):
    http_code, status = reply
    basis = "RBAC" if policy is None else f"admission policy {policy}"
    reason = status.get("reason")
    known_reason = (
        reason if reason in {"Forbidden", "Invalid", "Unauthorized"} else "unknown"
    )
    message = f"{label}: expected {basis} denial, got HTTP {http_code} / {known_reason}"
    assert (status.get("apiVersion"), status.get("kind"), status.get("status")) == (
        "v1",
        "Status",
        "Failure",
    ), message
    assert status.get("code") == http_code, message
    causes = status.get("details", {}).get("causes", [])
    result = {"httpCode": http_code, "reason": known_reason}
    if policy is None:
        assert authorization and authorization.get("authorization") == "denied", (
            f"{label}: Kubernetes RBAC denial requires native authorization evidence"
        )
        assert (http_code, reason) == (403, "Forbidden") and not causes, message
        result.update(layer="rbac", **authorization)
    else:
        cause = f"ValidatingAdmissionPolicy '{policy}' with binding '{policy}' denied request:"
        assert (http_code, reason) == (422, "Invalid") and any(
            row.get("message", "").startswith(cause) for row in causes
        ), message
        result.update(layer="admission", policy=policy, binding=policy)
    return result


@contextmanager
def kubernetes_api(target, *, config=None, extra_routes=()):
    # The native proxy uses the snapshotted cluster and per-actor credentials.
    # Its socket is private and its HTTP routes are confined to these controls.
    with TemporaryDirectory(prefix="perfeng-api-") as directory:
        socket = Path(directory) / "api.sock"
        extras = "".join("|" + re.escape(route) for route in extra_routes)
        routes = (
            rf"^({re.escape(APPLICATIONS)}(/[a-z0-9.-]+)?|{NAMESPACES}|"
            rf"{re.escape(SELF_REVIEW)}|{re.escape(ACCESS_REVIEW)}{extras})$"
        )
        command = target.command(
            "--request-timeout=8s",
            "proxy",
            "--unix-socket",
            socket,
            "--accept-paths",
            routes,
            config=config,
        )
        with running(command) as (process, _):
            deadline = time.monotonic() + 8
            while not socket.is_socket():
                assert process.poll() is None, (
                    "disposable Kubernetes proxy exited before readiness"
                )
                assert time.monotonic() < deadline, (
                    "disposable Kubernetes proxy readiness timed out"
                )
                time.sleep(0.025)
            yield KubernetesRequests(socket)


class KubernetesRequests:
    def __init__(self, socket):
        self.socket = socket

    def create(self, resource, *, dry=False):
        route = NAMESPACES if resource["kind"] == "Namespace" else APPLICATIONS
        if dry:
            route += "?dryRun=All"
        return self.request("POST", route, "application/json", resource)

    def patch_operation(self, name, *, dry=False):
        assert re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name)
        route = f"{APPLICATIONS}/{name}"
        if dry:
            route += "?dryRun=All"
        return self.request(
            "PATCH",
            route,
            "application/merge-patch+json",
            {"operation": {"sync": {}}},
        )

    def rbac_evidence(self, actor, verb, *, name=None):
        assert (verb == "create" and name is None) or (
            verb == "patch" and name and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name)
        ), "invalid checkout authorization probe"
        status = self.review(SELF_REVIEW, "SelfSubjectReview")
        user = status.get("userInfo", {})
        assert user.get("username") == f"system:serviceaccount:argocd:{actor}" and (
            isinstance(user.get("uid"), str) and user["uid"]
        ), "unexpected Kubernetes denial probe actor"
        attrs = {
            "verb": verb,
            "group": "argoproj.io",
            "version": "v1alpha1",
            "resource": "applications",
            "namespace": "argocd",
        }
        if name is not None:
            attrs["name"] = name
        status = self.review(
            ACCESS_REVIEW, "SelfSubjectAccessReview", spec={"resourceAttributes": attrs}
        )
        assert status.get("allowed") is False and not status.get("evaluationError"), (
            "Kubernetes authorization did not deny the exact rehearsal operation"
        )
        return {"actor": actor, "authorization": "denied"}

    def review(self, route, kind, **fields):
        # Both self-review endpoints accept non-persisted POSTs using the same
        # credential and selected cluster as the subsequent denied request.
        version = route.split("/")[2:4]
        api_version = "/".join(version)
        code, reply = self.request(
            "POST",
            route,
            "application/json",
            {"apiVersion": api_version, "kind": kind, **fields},
        )
        assert (
            (code, reply.get("apiVersion"), reply.get("kind"))
            == (201, api_version, kind)
            and all(reply.get(key) == value for key, value in fields.items())
            and isinstance(reply.get("status"), dict)
        ), "could not verify native Kubernetes self-review"
        return reply["status"]

    def request(self, method, route, media_type, data, *, accept="application/json"):
        try:
            response = subprocess.run(
                [
                    "curl",
                    "--disable",
                    "--noproxy",
                    "*",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "10",
                    "--unix-socket",
                    self.socket,
                    "--request",
                    method,
                    "--header",
                    f"Content-Type: {media_type}",
                    "--header",
                    f"Accept: {accept}",
                    *(["--data-binary", "@-"] if data is not None else []),
                    "--write-out",
                    "\n%{http_code}",
                    "http://localhost" + route,
                ],
                input=encode(data) if data is not None else None,
                capture_output=True,
                check=True,
                timeout=12,
            )
            body, code = response.stdout.rsplit(b"\n", 1)
            return int(code), json.loads(body)
        except (OSError, ValueError, subprocess.SubprocessError):
            raise AssertionError(
                "could not read a structured Kubernetes API response"
            ) from None


class HandoffCLI:
    def __init__(self, source=REPO / "src"):
        self.source = source
        self.processes = set()

    def options(self, cwd, intercept=None):
        env = {**os.environ, "PYTHONPATH": str(self.source)}
        if intercept is not None:
            env["PATH"] = str(intercept.directory) + os.pathsep + env["PATH"]
        return {
            "cwd": cwd,
            "env": env,
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
        }

    def run(self, *args, cwd, intercept=None):
        with self.start(*args, cwd=cwd, intercept=intercept) as process:
            stdout, stderr = process.communicate(timeout=120)
            return subprocess.CompletedProcess(
                process.args, process.returncode, stdout, stderr
            )

    def json(self, *args, cwd, intercept=None):
        result = self.run(*args, cwd=cwd, intercept=intercept)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    def interrupt(self, process):
        assert process in self.processes and process.poll() is None, (
            "expected the tracked live handoff process"
        )
        assert os.getsid(process.pid) == os.getpgid(process.pid) == process.pid, (
            "handoff process is outside its dedicated session"
        )
        os.killpg(process.pid, signal.SIGKILL)

    @contextmanager
    def start(self, *args, cwd, intercept):
        with subprocess.Popen(
            [sys.executable, "-m", "handoff", *args],
            **self.options(cwd, intercept),
            start_new_session=True,
        ) as process:
            self.processes.add(process)
            try:
                yield process
            finally:
                self.processes.remove(process)
                # The leader may already have exited with descendants holding its pipes.
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=5)
                wait_group_exit(process.pid)


def wait_group_exit(group):
    deadline = time.monotonic() + 5
    while group_has_live_members(group):
        assert time.monotonic() < deadline, "handoff process group did not stop"
        time.sleep(0.025)


def group_has_live_members(group):
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    # A descendant killed with its parent may be a zombie until PID 1 reaps it.
    # Completed descendants cannot hold pipes or send a late request.
    for stat in Path("/proc").glob("[0-9]*/stat"):
        with suppress(FileNotFoundError, ProcessLookupError):
            fields = stat.read_bytes().rsplit(b") ", 1)[1].split()
            if int(fields[2]) == group and fields[0] != b"Z":
                return True
    return False


def acquire_create_fixture(tmp, monkeypatch, cosign):
    source = tmp / "fixture-src"
    output = tmp / "received"
    cli = HandoffCLI(source)
    with checkout_registry(tmp, monkeypatch, cosign=cosign) as (descriptor, port, pem):
        shutil.copytree(REPO / "src/handoff", source / "handoff")
        shutil.copyfile(
            tmp / "policies/checkout-packages.json",
            source / "handoff/registry/checkout-packages.json",
        )
        options = cli.options(tmp)
        options["env"]["PYTHONPATH"] += os.pathsep + str(REPO / "tests")
        fixture_runner = Path(__file__).with_name("fixture_acquire_cli.py")
        result = subprocess.run(
            [
                sys.executable,
                fixture_runner,
                str(port),
                pem,
                "acquire-approved",
                tmp,
                descriptor,
                output,
                "--anonymous",
            ],
            **options,
            timeout=120,
        )
    assert result.returncode == 0, result.stderr
    return cli, output, descriptor
