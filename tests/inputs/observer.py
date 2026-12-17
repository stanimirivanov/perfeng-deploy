"""Fresh interpreter fixture with only the registered metadata and identity calls."""

from importlib import resources
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from activation.stage import CA, Destination, recording_processes
from handoff.installer import main

UID = "6d979560-8077-4ee9-a2e4-f0be16412756"


def inspect_session():
    """Run the shipped entry point against the fixture's retained approval."""
    session = Path(sys.argv[1])
    api = Destination()
    api.cluster_uid = UID
    change = os.environ.get("OBSERVATION")
    if (session / "ca.crt").exists():
        api.objects[CA] = ("configmaps", "generated-ca-uid")
    else:
        api.objects.pop(CA)
    if change == "new-version":
        api.versions[CA] = "10"
    if change == "absent":
        api.objects.clear()
    if change == "unavailable":
        api.failures = {name: (403, {}) for name in api.objects}
    if change == "replaced":
        api.objects[CA] = ("configmaps", "replacement")
    original = resources.files
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            resources,
            "files",
            lambda name: (
                session / "anonymous/packages"
                if name == "handoff.registry"
                else original(name)
            ),
        )
        recording_processes(patch, api)
        recorded = subprocess.run

        def observe(args, **kwargs):
            if args[0] == "kubectl" and args[6] in ("get", "auth"):
                if args[6] == "get":
                    assert args[7:9] == ["namespaces", "kube-system"]
                    doc = {
                        "kind": "Namespace",
                        "metadata": {"name": "kube-system", "uid": UID},
                    }
                else:
                    doc = {
                        "status": {
                            "userInfo": {
                                "username": "system:serviceaccount:perf-platform:stage-observer"
                            }
                        }
                    }
                return subprocess.CompletedProcess(
                    args, 0, stdout=json.dumps(doc).encode()
                )
            return recorded(args, **kwargs)

        patch.setattr(subprocess, "run", observe)
        return main(["preflight", str(session), "--stage", "preparation"])
