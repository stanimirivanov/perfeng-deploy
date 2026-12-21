"""Observe temporary files at creation, including copies removed before return."""

import builtins
from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
from stat import S_IMODE
import subprocess


@contextmanager
def creations(monkeypatch):
    created = {}

    def record(path, fd):
        info = os.fstat(fd)
        if os.path.samestat(Path(path).stat(), info):
            target = Path(path).resolve()
            created[target] = (
                S_IMODE(info.st_mode),
                S_IMODE(target.parent.stat().st_mode),
            )

    original = os.open

    def open_fd(path, flags, *args, **kwargs):
        fd = original(path, flags, *args, **kwargs)
        if flags & os.O_CREAT:
            record(path, fd)
        return fd

    def watch(opener):
        def open_file(path, mode="r", *args, **kwargs):
            stream = opener(path, mode, *args, **kwargs)
            if not isinstance(path, int) and any(c in mode for c in "xwa"):
                record(path, stream.fileno())
            return stream

        return open_file

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", open_fd)
        patch.setattr(io, "open", watch(io.open))
        patch.setattr(builtins, "open", watch(builtins.open))
        yield created


def check_custody(files, session):
    assert files and all(path.is_relative_to(session) for path in files)
    assert all(not path.exists() and not path.parent.exists() for path in files)
    assert any(path.name == "writer.json" for path in files)
    for path, modes in files.items():
        # The public release attestation is verified in its own scratch directory.
        if path.name != "proof.json":
            assert modes == (0o600, 0o700)
            assert path.parent.name.startswith("perfeng-preparation-")


@contextmanager
def replace_reader(wire, monkeypatch):
    """Replace the registered input at the first metadata read, after the UID check."""
    source = wire.session / "workloads/kubeconfig"
    original = source.read_bytes()
    config = json.loads(original)
    config["clusters"][0]["cluster"]["server"] = "https://127.0.0.1:9999"
    replacement = source.with_suffix(".replacement")
    replacement.write_text(json.dumps(config))
    proxies = []
    popen = subprocess.Popen

    def observe(cmd, **kwargs):
        if cmd[0] == "kubectl" and "proxy" in cmd:
            path = Path(cmd[cmd.index("--kubeconfig") + 1])
            snapshot = json.loads(path.read_bytes())
            assert snapshot["clusters"] == json.loads(original)["clusters"]
            assert snapshot["users"][0]["user"] == {"token": "test-token"}
            proxies.append(path)
        return popen(cmd, **kwargs)

    def retarget(_name):
        wire.api.after_read = None
        replacement.replace(source)

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "Popen", observe)
        patch.setattr(wire.api, "after_read", retarget)
        try:
            yield
        finally:
            source.write_bytes(original)
    assert not replacement.exists()
    # Roles, cold-worker readback, Keycloak and migration all use one observer.
    assert len(proxies) == 4 and len(set(proxies)) == 1
