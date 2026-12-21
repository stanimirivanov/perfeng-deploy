"""Exercise the protected root sync through the shipped CLI and verified stages."""

from copy import deepcopy
import json
import subprocess
from pathlib import Path


from .target import (
    CREATOR,
    Destination as CreateDestination,
)
from .stage import (
    CA,
    staged_release,
)


SYNC = "system:serviceaccount:argocd:checkout-root-sync"
TRACK = "argocd.argoproj.io/tracking-id"


def release_with_due_root_input():
    candidate = staged_release()
    for row in candidate.deliveries["inputs"]:
        if row["name"] == CA:
            row["stage"] = "root"
    candidate.graph.append(
        candidate.graph[0]._replace(
            manifest={
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "new-owned-namespace"},
            }
        )
    )
    return candidate


def reply(args, doc):
    raw = json.dumps(doc).encode() if doc is not None else b""
    return subprocess.CompletedProcess(args, 0, stdout=raw)


class SyncDestination(CreateDestination):
    cluster_uid = "registered"

    def __init__(self, path, observe):
        super().__init__(path, {}, observe)
        self.members = {}
        self.patch_attempts = []
        self.apply_effect = True

    def run(self, args, **kwargs):
        if args[0] != "kubectl":
            return self.observe(args, **kwargs)
        mode = args[6]
        if mode == "config":
            return self.observe(args, **kwargs)
        if mode == "patch":
            self.patch_attempts.append(json.loads(kwargs["input"]))
            assert (
                self.root["metadata"]["resourceVersion"]
                == self.patch_attempts[-1][1]["value"]
            )
            if self.apply_effect:
                self.complete(self.patch_attempts[-1][-1]["value"])
            raise subprocess.TimeoutExpired("kubectl", 12)
        if mode == "auth" and "test-token" in Path(args[2]).read_text():
            return reply(
                args,
                {
                    "status": {
                        "userInfo": {
                            "username": "system:serviceaccount:perf-platform:stage-observer",
                            "uid": "observer-uid",
                        }
                    }
                },
            )
        if mode == "auth":
            identity = (
                {"username": SYNC, "uid": "sync-writer"}
                if Path(args[2]).name == "sync-writer"
                or (
                    Path(args[2]).name == "writer.json"
                    and "sync-token" in Path(args[2]).read_text()
                )
                else {"username": CREATOR, "uid": "writer-uid"}
            )
            return reply(args, {"status": {"userInfo": identity}})
        if mode == "create":
            try:
                self.submit(args, kwargs["input"])
            finally:
                self.root["metadata"]["resourceVersion"] = "77"
        if mode == "get":
            return self.get(args, **kwargs)
        return super().run(args, **kwargs)

    def get(self, args, **kwargs):
        kind, name = args[7:9]
        if kind == "serviceaccounts" and name != "checkout-root-creator":
            uid = "sync-writer" if name == "checkout-root-sync" else "controller-uid"
            return reply(
                args,
                {
                    "kind": "ServiceAccount",
                    "metadata": {
                        "name": name,
                        "namespace": "argocd",
                        "uid": uid,
                    },
                },
            )
        if kind.startswith("validatingadmission") or kind == "serviceaccounts":
            return super().run(args, **kwargs)
        if kind == "namespaces" and name == "kube-system":
            return reply(
                args,
                {
                    "kind": "Namespace",
                    "metadata": {"name": name, "uid": self.cluster_uid},
                },
            )
        if self.root and name == self.root["metadata"]["name"]:
            return reply(args, self.root)
        return subprocess.CompletedProcess(
            args, 0, stdout=self.resources.get(name, b"")
        )

    def complete(self, operation):
        self.root["status"] = {
            "operationState": {
                "phase": "Succeeded",
                "operation": operation,
                "startedAt": "2026-12-10T00:00:00Z",
                "syncResult": {
                    "revision": operation["sync"]["revision"],
                    "resources": [
                        {
                            "group": "argoproj.io"
                            if m["kind"] == "Application"
                            else "",
                            "kind": m["kind"],
                            "name": m["metadata"]["name"],
                            "status": "Synced",
                        }
                        for m in self.plan["adds"]
                    ],
                },
            }
        }
        for index, value in enumerate(self.plan["adds"]):
            resource = deepcopy(value)
            kind = resource["kind"]
            meta = resource["metadata"]
            group = "argoproj.io" if kind == "Application" else ""
            meta.update(uid=f"member-{index}")
            name = self.root["metadata"]["name"]
            meta.setdefault("annotations", {})[TRACK] = (
                f"{name}:{group}/{kind}:{meta.get('namespace') or self.root['spec']['destination']['namespace']}/{meta['name']}"
            )
            self.resources[meta["name"]] = json.dumps(resource).encode()

    def install(self, policies):
        for decision in policies:
            name = decision["metadata"]["name"]
            existing = self.guards[False, name]
            version = int(existing["metadata"]["generation"]) + 1
            existing["spec"] = decision["spec"]
            existing["metadata"].update(decision["metadata"], generation=version)
            existing["status"]["observedGeneration"] = version
