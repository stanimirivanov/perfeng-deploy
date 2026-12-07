"""Emit the public-interface observations for the selection schema pilot."""

import json
import os
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from handoff import Refused, publish
from handoff.rendering import graph, render_release

REVISION = "a" * 40
TARGET = {"kubeVersion": "1.35.0"}
SELECTION = {
    "graphRevision": REVISION,
    "target": TARGET,
    "stages": ["root"],
    "foundationApplications": [],
    "runtimeTemplates": {},
}
ROOT = {
    "metadata": {"name": "root"},
    "spec": {
        "destination": {
            "server": "https://kubernetes.default.svc",
            "namespace": "work",
        },
        "source": {},
    },
}


def observe(operation):
    try:
        operation()
    except Refused as refusal:
        diagnostic = str(refusal)
        assert (
            "untrusted-secret-canary" not in diagnostic
            and "never echo" not in diagnostic
        )
        reason = diagnostic.removeprefix(f"{refusal.location}: ")
        return refusal.code, refusal.location, reason
    except KeyError:
        return "key-error"
    return "accepted"


def emit(name, value):
    print(name + "\t" + json.dumps(value, separators=(",", ":")))


def publication(name, *, omit=None, raw=None, delivery=None, **changes):
    if raw is None:
        selection = {**SELECTION, **changes}
        if omit is not None:
            del selection[omit]
        raw = json.dumps(selection).encode()
    reads = {
        ("cat-file", "-t", REVISION): b"commit",
        ("show", f"{REVISION}:release/selection.json"): raw,
        ("show", f"{REVISION}:release/delivery.json"): json.dumps(
            {"inputs": []} if delivery is None else delivery
        ).encode(),
    }

    def run(argv, **kwargs):
        args = tuple(argv[3:])
        assert args in reads, f"unexpected external call {args}"
        return SimpleNamespace(stdout=reads[args])

    with (
        tempfile.TemporaryDirectory() as temporary,
        patch.object(subprocess, "run", run),
    ):
        path = Path(temporary)
        outcome = observe(lambda: publish(path, REVISION, path, path / "out", {}))
        assert not list(path.iterdir())
    emit("pub." + name, outcome)


def direct(name, *, omit=None, **changes):
    selection = {
        "root": ROOT,
        "target": TARGET,
        "foundationApplications": [],
        **changes,
    }
    if omit is not None:
        del selection[omit]
    emit("graph." + name, observe(lambda: graph(selection, lambda *_: [])))


def compare_refusals():
    canary = {"untrusted-secret-canary": "never echo"}
    for field in SELECTION:
        publication("missing-" + field, omit=field)
    publication("extra", **canary)
    publication("target-extra", target={**TARGET, **canary})
    publication("target-not-object", target=None)
    publication(
        "duplicate-field", raw=b'{"target":{"kubeVersion":"1","kubeVersion":"2"}}'
    )
    publication("nonfinite-NaN", raw=b'{"target":{"kubeVersion":NaN}}')
    publication("nonfinite-overflow", raw=b'{"target":{"kubeVersion":1e1000}}')
    publication(
        "version-and-delivery-malformed",
        target={"kubeVersion": False},
        delivery={"unexpected": 1},
    )
    for value in (False, 1, 1.0, "", None):
        for field, target in (
            ("kubeVersion", {"kubeVersion": value}),
            ("apiVersions", {**TARGET, "apiVersions": [value]}),
        ):
            case = f"target-{field}-{value!r}"
            publication(case, target=target)
            direct(case, target=target)
    for value in (False, 1, 1.0, "HEAD"):
        publication(f"revision-{value!r}", graphRevision=value)
    for value in (False, 0, 0.0, 1, 1.0, "HEAD"):
        policy = {"automated": {"enabled": value}}
        direct(
            f"automation-{value!r}",
            root={**ROOT, "spec": {**ROOT["spec"], "syncPolicy": policy}},
        )
    for field in ("target", "root", "foundationApplications"):
        direct("missing-" + field, omit=field)
    direct("target-no-apis")
    direct("target-empty-apis", target={**TARGET, "apiVersions": []})
    direct("target-no-version", target={})
    direct("target-not-object", target=None)
    direct("target-extra", target={**TARGET, **canary})
    direct("target-extra-and-no-version", target={"unknown": True})
    direct("extra-envelope", graphRevision=REVISION, stages=["root"])
    direct("tuple-foundations", foundationApplications=())


def deny_socket(*args, **kwargs):
    raise AssertionError("the probe must run offline")


if __name__ == "__main__":
    repo, revision, sources = sys.argv[1:]
    with (
        patch.object(socket.socket, "connect", deny_socket),
        patch.object(socket.socket, "connect_ex", deny_socket),
    ):
        compare_refusals()
        inputs = render_release(Path(repo), revision, Path(sources), os.environ)
    emit("render-release.selection-keys", sorted(inputs.selection))
    emit(
        "render-release.selection-root-is-returned-root",
        inputs.selection.get("root") == inputs.root,
    )
