"""Record PATCH acceptance independently from writer exit and observer reads."""

import json
from pathlib import Path
import subprocess

from preparation.controllers import reconcile


class SyncReply:
    def __init__(self, session, wire, name, case):
        self.marker = session / "foundations" / (name + ".attempt")
        self.wire = wire
        self.name = name
        self.app = wire.apps[name]
        self.case = case
        self.requests = []
        self.effects = 0
        self.reads = 0

    def __call__(self, cmd, **kwargs):
        if cmd[0] == "kubectl" and "patch" in cmd:
            assert self.name in cmd and kwargs["check"]
            return self.send(cmd, kwargs["input"])
        if self.requests and "get" in cmd and self.name in cmd:
            config = Path(cmd[cmd.index("--kubeconfig") + 1])
            token = json.loads(config.read_bytes())["users"][0]["user"]["token"]
            if token == "test-token":
                self.reads += 1
                if self.case in ("malformed", "bad-result"):
                    doc = json.loads(json.dumps(self.app))
                    if self.case == "malformed":
                        doc["status"] = ["private-error"]
                    else:
                        doc["status"]["operationState"]["syncResult"] = None
                    return subprocess.CompletedProcess(cmd, 0, json.dumps(doc).encode())
                if self.case == "unreadable":
                    raise subprocess.CalledProcessError(1, cmd, stderr=b"private-error")
                if self.case == "absent":
                    return subprocess.CompletedProcess(cmd, 0, b"")
        return self.wire.run(cmd, **kwargs)

    def send(self, cmd, data):
        self.requests.append(data)
        assert self.requests == [self.marker.read_bytes()]
        if self.case not in ("denied", "absent"):
            self.effects += 1
            operation = json.loads(data)[-1]["value"]
            if self.case == "pending":
                self.app["operation"] = operation
            else:
                reconcile(self.app, operation)
            if self.case == "conflict":
                self.app["status"]["history"][0]["id"] = 1
        if self.case == "ack":
            return subprocess.CompletedProcess(cmd, 0, self.name.encode())
        if self.case == "timeout":
            raise subprocess.TimeoutExpired(cmd, 12)
        error = b"Forbidden" if self.case == "denied" else b"private-error"
        raise subprocess.CalledProcessError(1, cmd, stderr=error)

    def restart(self):
        if self.case == "pending":
            reconcile(self.app, self.app.pop("operation"))
        self.case = "restored"
