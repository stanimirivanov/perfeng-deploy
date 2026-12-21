"""Observe the installed read or refusal separately from its fixture setup."""

from contextlib import contextmanager
from hashlib import sha256
import socket
import subprocess


def retained(session):
    """Include new checkpoints, overwritten receipts and replaced identities."""
    return {
        path.relative_to(session): (
            path.stat().st_ino,
            sha256(path.read_bytes()).digest(),
        )
        for path in session.rglob("*")
        if path.is_file()
    }


@contextmanager
def read_only(session, monkeypatch, *, recorded_proxy=False):
    """Keep recorded reads, forbid new connections, unrecorded processes and durable effects."""
    before = retained(session)
    requests = []
    popen = subprocess.Popen

    def forbidden(*args, **kwargs):
        requests.append("protected request")
        raise AssertionError("unexpected network or subprocess")

    def launch(argv, *args, **kwargs):
        if argv[0] == "/usr/bin/git" and "cat-file" in argv:
            return popen(argv, *args, **kwargs)
        if recorded_proxy and argv[0] == "kubectl" and argv[8:9] == ["proxy"]:
            return popen(argv, *args, **kwargs)
        return forbidden()

    with monkeypatch.context() as patch:
        patch.setattr(socket, "socket", forbidden)
        patch.setattr(socket, "create_connection", forbidden)
        patch.setattr(socket, "getaddrinfo", forbidden)
        patch.setattr(subprocess, "Popen", launch)
        yield
    assert requests == []
    assert retained(session) == before, "unexpected recovery checkpoint"
