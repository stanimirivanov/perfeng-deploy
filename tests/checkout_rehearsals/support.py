"""Process and native API support shared by the disposable rehearsals."""

from contextlib import contextmanager
import json
import os
import re
import shutil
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


def require_denial(reply, label, *, policy=None):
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
    if policy is None:
        assert (http_code, reason) == (403, "Forbidden") and not causes, message
    else:
        cause = f"ValidatingAdmissionPolicy '{policy}' with binding '{policy}' denied request:"
        assert (http_code, reason) == (422, "Invalid") and any(
            row.get("message", "").startswith(cause) for row in causes
        ), message
    return http_code, reason


@contextmanager
def kubernetes_api(target, *, config=None):
    # The native proxy uses the snapshotted cluster and per-actor credentials.
    # Its socket is private and its HTTP routes are confined to these controls.
    with TemporaryDirectory(prefix="perfeng-api-") as directory:
        socket = Path(directory) / "api.sock"
        routes = rf"^({re.escape(APPLICATIONS)}(/[a-z0-9.-]+)?|{NAMESPACES})$"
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

    def request(self, method, route, media_type, data):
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
                    "--data-binary",
                    "@-",
                    "--write-out",
                    "\n%{http_code}",
                    "http://localhost" + route,
                ],
                input=encode(data),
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
        return subprocess.run(
            [sys.executable, "-m", "handoff", *args],
            **self.options(cwd, intercept),
            timeout=120,
        )

    def json(self, *args, cwd, intercept=None):
        result = self.run(*args, cwd=cwd, intercept=intercept)
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    @contextmanager
    def start(self, *args, cwd, intercept):
        with subprocess.Popen(
            [sys.executable, "-m", "handoff", *args], **self.options(cwd, intercept)
        ) as process:
            try:
                yield process
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=5)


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
