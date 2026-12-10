"""Disposable subprocess fault injection at the native kubectl mutation boundary."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from uuid import uuid4


NAME = r"[a-z0-9][a-z0-9.-]*"
NAMESPACED_READS = {
    "applications.argoproj.io",
    "appprojects.argoproj.io",
    "serviceaccounts",
}
CLUSTER_READS = {
    "namespaces",
    "validatingadmissionpolicies.admissionregistration.k8s.io",
    "validatingadmissionpolicybindings.admissionregistration.k8s.io",
}
WHOAMI = ["auth", "whoami", "-o", "json"]
CONNECTION = [
    "config",
    "view",
    "--minify",
    "--flatten",
    "--raw",
    "-o",
    "jsonpath={.clusters[0].cluster}",
]


class Interception:
    def __init__(self, directory, target, writer, mutation, *, mode="observe"):
        self.directory = directory
        directory.mkdir(mode=0o700)
        common = ["--context", target.context, "--request-timeout=8s"]
        request, body = mutation
        (directory / "settings.json").write_text(
            json.dumps(
                {
                    "executable": target.kubectl,
                    "prefix": ["--kubeconfig", str(writer.resolve()), *common],
                    "observer": [
                        "--kubeconfig",
                        str(target.kubeconfig.resolve()),
                        *common,
                    ],
                    "request": request,
                    "body": body,
                    "mode": mode,
                }
            )
        )
        shim = directory / "kubectl"
        shim.write_text(
            f"#!{sys.executable}\n"
            "from runpy import run_path\n"
            f"run_path({str(Path(__file__).resolve())!r})['intercept_kubectl']({str(directory)!r})\n"
        )
        shim.chmod(0o700)

    def records(self):
        return [
            json.loads(path.read_bytes())
            for path in self.directory.glob("request-*.json")
        ]

    def single_request(self):
        records = self.records()
        assert records, "expected Kubernetes mutation was never intercepted"
        assert len(records) == 1, "expected exactly one intercepted Kubernetes mutation"
        record = records[0]
        assert record["matched"], (
            "intercepted Kubernetes mutation differs from the expected request"
        )
        return record

    def wait(self, process, *, accepted=False):
        deadline = time.monotonic() + 15
        while True:
            if self.records():
                record = self.single_request()
                if not accepted or record.get("acknowledgementHeld"):
                    return record
                assert not record.get("forwarded"), (
                    "kubectl did not accept and hold the intercepted acknowledgement"
                )
            assert process.poll() is None and time.monotonic() < deadline, (
                "handoff exited or timed out before the expected interception evidence"
            )
            time.sleep(0.025)

    def release(self):
        (self.directory / "go").touch()


def write_record(file, record):
    pending = file.with_suffix(".tmp")
    pending.write_text(json.dumps(record))
    pending.replace(file)


def intercept_kubectl(directory):
    control = Path(directory)
    config = json.loads((control / "settings.json").read_bytes())
    args = sys.argv[1:]
    command = [config["executable"], *args]
    if is_read_only(args, config):
        os.execv(command[0], command)  # noqa: S606 -- replay the same pinned kubectl without a shell

    record = {"matched": False}
    path = control / f"request-{uuid4().hex}.json"
    expected = config["prefix"] + config["request"]
    if without_cache(args) != expected:
        write_record(path, record)
        sys.exit("checkout rehearsal rejected an unexpected Kubernetes invocation")
    payload = sys.stdin.buffer.read()
    record.update(
        request=config["request"],
        context=args[3],
        bodySha256=sha256(payload).hexdigest(),
    )
    body = reviewed_body(payload, config)
    if body is None:
        write_record(path, record)
        sys.exit("checkout rehearsal rejected an unexpected Kubernetes request body")
    record.update(matched=True, body=body)
    write_record(path, record)
    if config["mode"] == "block":
        sys.exit("checkout rehearsal blocked a recovery mutation")
    if config["mode"] in {"pause", "pause-and-lose"}:
        deadline = time.monotonic() + 10
        while not (control / "go").exists():
            if time.monotonic() >= deadline:
                sys.exit("checkout rehearsal did not release its intercepted request")
            time.sleep(0.025)
    forward_request(command, payload, config, path, record)


def forward_request(command, payload, config, path, record):
    result = subprocess.run(command, input=payload, capture_output=True, timeout=9)
    record["forwarded"] = True
    record["kubectlExit"] = result.returncode
    if result.returncode == 0 and config["request"][0] == "create":
        record["acceptedUid"] = json.loads(result.stdout)["metadata"]["uid"]
    record["acknowledgementHeld"] = result.returncode == 0 and config["mode"] in {
        "lose",
        "pause-and-lose",
    }
    write_record(path, record)
    if record["acknowledgementHeld"]:
        # The harness reads the evidence and signals the session it started.
        while True:
            signal.pause()
    sys.stdout.buffer.write(result.stdout)
    sys.stderr.buffer.write(result.stderr)
    sys.exit(result.returncode)


def without_cache(args):
    if args[-2:-1] == ["--cache-dir"] and Path(args[-1]).is_absolute():
        return args[:-2]
    return []


def is_read_only(args, config):
    if args[:5] not in (config["prefix"], config["observer"]):
        return False
    if args[5:6] == ["--cache-dir"]:
        return args[:5] == config["observer"] and stage_metadata_proxy(args[6:])

    request = without_cache(args)[5:]
    if request in (WHOAMI, CONNECTION):
        return True
    if len(request) < 6 or request[0] != "get" or not re.fullmatch(NAME, request[2]):
        return False
    resource, flags = request[1], request[3:]
    output = ["--ignore-not-found", "-o", "json"]
    return (resource in CLUSTER_READS and flags == output) or (
        resource in NAMESPACED_READS and flags == ["--namespace", "argocd", *output]
    )


def stage_metadata_proxy(args):
    # Match the shipped private socket directory and its exact native GET filter.
    directory = r"/tmp/perfeng-stage-[a-zA-Z0-9_-]+"  # noqa: S108 -- match an already-created path
    if not args or not re.fullmatch(directory, args[0]):
        return False
    return args[1:] == [
        "proxy",
        "--unix-socket",
        f"{args[0]}/api",
        "--accept-paths",
        rf"^/api/v1/namespaces/(kube-system|{NAME}/(secrets|configmaps)/{NAME})$",
        "--reject-methods",
        r"^(.?|..|....+|[^G]..|.[^E].|..[^T])$",
    ]


def reviewed_body(payload, config):
    try:
        body = json.loads(payload)
    except (ValueError, UnicodeError):
        return None
    comparable = body
    if config["request"][0] == "patch":
        if (
            not isinstance(body, list)
            or len(body) != 3
            or not isinstance(body[1], dict)
        ):
            return None
        version = body[1].get("value")
        if not isinstance(version, str) or not version:
            return None
        # The current resourceVersion varies. Its native JSON Patch test must
        # succeed on the API server together with the reviewed UID precondition.
        comparable = [body[0], {**body[1], "value": None}, body[2]]
    if json.dumps(comparable, sort_keys=True) != json.dumps(
        config["body"], sort_keys=True
    ):
        return None
    return body
