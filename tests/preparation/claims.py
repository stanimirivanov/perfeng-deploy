"""Recorded Infrastructure approval for one conditional ConfigMap update."""

from copy import deepcopy
import json
from pathlib import Path


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("ambiguous patch operation")
    return obj


class Claim:
    """Keep the original approval independent of the mutable API object."""

    def __init__(self, token, name, uid, version, data):
        self.token = token
        self.original = dict(
            metadata=dict(
                name=name, namespace="perf-platform", uid=uid, resourceVersion=version
            ),
            data=deepcopy(data),
            immutable=False,
        )
        self.current = deepcopy(self.original)
        self.spent = None

    def seal(self, cmd, live):
        token = json.loads(Path(cmd[2]).read_bytes())["users"][0]["user"]["token"]
        meta = self.original["metadata"]
        if (
            cmd[1] != "--kubeconfig"
            or token != self.token
            or live != self.original
            or live["immutable"] is not False
            or cmd[6:13]
            != [
                "-n",
                meta["namespace"],
                "patch",
                "configmap",
                meta["name"],
                "--type=json",
                "-p",
            ]
            or cmd[14:] != ["-o", "json"]
        ):
            return False
        try:
            patch = json.loads(cmd[13], object_pairs_hook=unique_fields)
        except (ValueError, RecursionError):
            return False
        expected = [
            {"op": "test", "path": "/metadata/uid", "value": meta["uid"]},
            {
                "op": "test",
                "path": "/metadata/resourceVersion",
                "value": meta["resourceVersion"],
            },
            {"op": "test", "path": "/immutable", "value": False},
            {"op": "replace", "path": "/immutable", "value": True},
        ]
        # Python considers 0 and 1 equal to the JSON booleans.
        if (
            patch != expected
            or patch[2]["value"] is not False
            or patch[3]["value"] is not True
        ):
            return False
        live["immutable"] = patch[3]["value"]
        live["metadata"]["resourceVersion"] = meta["resourceVersion"] + "-sealed"
        self.spent = deepcopy(live)
        return True
