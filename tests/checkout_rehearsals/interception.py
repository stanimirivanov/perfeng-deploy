"""Disposable subprocess fault injection at the native kubectl mutation boundary."""

from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from uuid import uuid4


class Interception:
    def __init__(self, directory, executable, prefix, request, *, mode="observe"):
        self.directory = directory
        directory.mkdir(mode=0o700)
        (directory / "settings.json").write_text(
            json.dumps(
                {
                    "executable": executable,
                    "prefix": prefix,
                    "request": request,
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

    @classmethod
    def for_writer(cls, directory, target, writer, request, *, mode):
        return cls(
            directory,
            target.kubectl,
            [
                "--kubeconfig",
                str(writer.resolve()),
                "--context",
                target.context,
                "--request-timeout=8s",
            ],
            request,
            mode=mode,
        )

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

    def wait(self, process):
        deadline = time.monotonic() + 15
        while (
            not self.records()
            and process.poll() is None
            and time.monotonic() < deadline
        ):
            time.sleep(0.025)
        self.single_request()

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
    writes = {"create", "patch", "replace", "delete", "apply"}
    if writes.isdisjoint(args[4:6]):
        os.execv(command[0], command)  # noqa: S606 -- replay the same pinned kubectl without a shell
    payload = sys.stdin.buffer.read()
    matched = args[:-2] == config["prefix"] + config["request"] and args[-2:-1] == [
        "--cache-dir"
    ]
    record = {
        "request": args[5:-2],
        "context": args[3],
        "matched": matched,
        "bodySha256": sha256(payload).hexdigest(),
    }
    if matched:
        record["body"] = json.loads(payload)
    path = control / f"request-{uuid4().hex}.json"
    write_record(path, record)
    if not matched:
        sys.exit("checkout rehearsal intercepted an unexpected Kubernetes mutation")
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
    record["acknowledgementLost"] = result.returncode == 0 and config["mode"] in {
        "lose",
        "pause-and-lose",
    }
    write_record(path, record)
    if record["acknowledgementLost"]:
        os.kill(os.getppid(), signal.SIGKILL)
        sys.exit(1)
    sys.stdout.buffer.write(result.stdout)
    sys.stderr.buffer.write(result.stderr)
    sys.exit(result.returncode)
