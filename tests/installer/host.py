"""Recorded local version and Docker responses for preflight."""

import subprocess

VERSIONS = {
    (
        "curl",
        "--disable",
        "--version",
    ): b"curl 8.5.0\nProtocols: http https\nFeatures: SSL UnixSockets",
    ("openssl", "version"): b"OpenSSL 3.0.13",
    ("psql", "--version"): b"psql (PostgreSQL) 17.4",
    ("git", "--version"): b"git version 2.43.0",
    ("jq", "--version"): b"jq-1.7",
    ("flock", "--version"): b"flock from util-linux 2.39.3",
    ("bash", "--version"): b"GNU bash, version 5.2.21",
}


def host_response(cmd, change):
    """Reject unexpected host commands."""
    if tuple(cmd) in VERSIONS:
        return version_reply(cmd, change)
    if change == "broken-docker" and cmd[0] == "docker":
        raise subprocess.TimeoutExpired(cmd, 90)
    if change == "malformed-tofu" and cmd[0] == "tofu":
        return b"private-test-diagnostic"
    if cmd[0] == "tofu":
        assert cmd[1:] == ["version", "-json"]
        return b'{"terraform_version":"1.13.10"}'
    if "info" in cmd:
        return b"linux"
    assert "ps" in cmd
    if change == "mapping" and "--format" in cmd:
        return b"127.0.0.1:18459->443/tcp"
    return b"node" if change == "occupied" else b""


def version_reply(cmd, change):
    data = VERSIONS[tuple(cmd)]
    if change == "missing-ssl" and cmd[0] == "curl":
        return data.replace(b"SSL", b"")
    if change == "wrong-client" and cmd[0] == "psql":
        return data.replace(b"17.4", b"16.2")
    if change == "broken-openssl" and cmd[0] == "openssl":
        raise OSError("private-test-diagnostic")
    return data
