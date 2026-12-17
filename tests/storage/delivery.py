"""Synthetic source transports and a single recorded immutable destination."""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import subprocess
from time import monotonic, time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from storage.custody import Selection, authorize, verify

import pytest

SSHD = "testcontainers/sshd@sha256:c50c0f59554dcdb2d9e5e705112144428ae9d04ac0af6322b365a18e24213a6a"
SOPS = "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b"


@dataclass(frozen=True)
class Package:
    version: str
    target: str
    body: bytes
    descriptor: str = "fixture"

    def serialize(self):
        return json.dumps(
            dict(
                version=self.version,
                target=self.target,
                descriptor=self.descriptor,
                destination="perf-platform/perfeng-s3-server-auth-v3",
                body=self.body.decode(),
            )
        ).encode()


class Destination:
    """Record the fixed-name server mount only. No Kubernetes mutation authority."""

    def __init__(self):
        self.creates = 0
        self.current = None

    def create(self, package):
        if self.current or (package.target, package.version) != ("synthetic", "v1"):
            raise ValueError("foreign or occupied destination")
        self.creates += 1
        self.current = package

    def read(self):
        return f"uid-{self.creates}", self.current.version

    def recover(self, expected, observation):
        if observation != self.read() or self.current != expected:
            raise ValueError("owner evidence differs")
        return self.current

    def replace(self, package, uid):
        if (
            self.read() != (uid, "v1")
            or package.target != self.current.target
            or package.descriptor != self.current.descriptor
            or package.version != "v2"
        ):
            raise ValueError("hold immutable replacement")
        self.creates += 1
        self.current = package


def tool(root, *cmd, data=None, **env):
    result = subprocess.run(
        cmd,
        cwd=root,
        input=data,
        capture_output=True,
        timeout=30,
        env={"PATH": os.environ["PATH"], "HOME": str(root), **env},
    )
    if result.returncode:
        # Keep fixture values out of the report.
        raise subprocess.CalledProcessError(
            result.returncode, cmd[0], stderr=result.stderr
        )
    return result.stdout


def age_key(root, name):
    path = root / name
    tool(root, "age-keygen", "-o", path)
    return tool(root, "age-keygen", "-y", path).decode().strip()


class Sftp:
    def __init__(self, root):
        self.root = root
        self.recovery = age_key(root, "recovery")
        (root / "source").chmod(0o711)
        for key in ("host", "operator", "foreign"):
            tool(root, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        (root / "known").write_text("storage " + (root / "host.pub").read_text())
        (root / "config").write_text("""HostKey /host
AuthorizedKeysFile /operator.pub
PasswordAuthentication no
PermitRootLogin no
AuthenticationMethods publickey
ChrootDirectory /var/empty
ForceCommand internal-sftp -R
Subsystem sftp internal-sftp
""")
        # Carry SSH over stdin, with no network or host port. No operator private key enters the container.
        cmd = ["docker", "run", "-i", "--rm", "--pull=never", "--network", "none"]
        for src, dst in [
            ("config", "config"),
            ("host", "host"),
            ("operator.pub", "key"),
            ("source", "var/empty/delivery"),
        ]:
            cmd.extend(["-v", f"{root / src}:/{dst}:ro"])
        self.proxy = shlex.join(
            [
                *cmd,
                "--entrypoint",
                "sh",
                SSHD,
                "-c",
                "cp /key /operator.pub && adduser -DH -u 31001 -s /bin/sh reader && passwd -d reader >/dev/null && exec /usr/sbin/sshd -i -e -f /config",
            ]
        )

    def publish(self, pkg):
        raw = pkg.serialize()
        (self.root / "source" / pkg.version).write_bytes(raw)
        (self.root / "source" / pkg.version).chmod(0o444)
        (self.root / "backup" / pkg.version).write_bytes(
            tool(self.root, "age", "-r", self.recovery, data=raw)
        )

    def fetch(self, name, identity="operator"):
        output = self.root / "received"
        output.unlink(missing_ok=True)
        tool(
            self.root,
            "sftp",
            "-b",
            "-",
            "-i",
            identity,
            "-F",
            "/dev/null",
            "-o",
            "ProxyCommand=" + self.proxy,
            "-o",
            "UserKnownHostsFile=known",
            "-o",
            "StrictHostKeyChecking=yes",
            "reader@storage",
            data=f"get /delivery/{name} received\n".encode(),
        )
        return output.read_bytes()

    def deny(self):
        with pytest.raises(subprocess.CalledProcessError) as denied:
            self.fetch("v1", "foreign")
        assert b"Permission denied" in denied.value.stderr
        foreign = self.root / "source" / "other"
        foreign.write_bytes(b"other scope")
        foreign.chmod(0o600)
        with pytest.raises(subprocess.CalledProcessError) as outside:
            self.fetch("other")
        assert b"permission denied" in outside.value.stderr.lower()

    def restore(self):
        return tool(self.root, "age", "-d", "-i", "recovery", "backup/v2")


class Sops:
    def __init__(self, root):
        self.root = root
        self.signer = Ed25519PrivateKey.generate()
        self.public = self.signer.public_key()
        self.selections = {}
        self.binary = Path(os.environ["PERFENG_TEST_SOPS"])
        assert sha256(self.binary.read_bytes()).hexdigest() == SOPS
        self.recovery = age_key(root, "recovery")
        self.operator = age_key(root, "operator")
        self.successor = age_key(root, "successor")
        self.foreign = age_key(root, "foreign")

    def encrypt(self, name, data, recipients):
        path = self.root / "source" / name
        payload = tool(
            self.root,
            self.binary,
            "encrypt",
            "--age",
            recipients,
            "--input-type",
            "json",
            "--output-type",
            "json",
            "/dev/stdin",
            data=data,
        )
        assert b"disposable-" not in payload
        path.write_bytes(payload)
        return payload

    def publish(self, pkg):
        operator = self.operator if pkg.version == "v1" else self.successor
        recipients = tuple(sorted((operator, self.recovery)))
        sealed = self.encrypt(pkg.version, pkg.serialize(), ",".join(recipients))
        actual = tuple(
            sorted(item["recipient"] for item in json.loads(sealed)["sops"]["age"])
        )
        if actual != recipients:
            raise ValueError("unexpected encrypted recipient set")
        selection = Selection(pkg.version, pkg.target, pkg.descriptor, recipients)
        self.selections[pkg.version] = selection
        token = authorize(self.signer, selection, sealed, expires=int(time()) + 3600)
        for directory in ("backup", "source"):
            (self.root / directory / (pkg.version + ".jwt")).write_text(token)
        (self.root / "backup" / pkg.version).write_bytes(sealed)

    def decrypt(self, sealed, identity):
        return tool(
            self.root,
            self.binary,
            "decrypt",
            "--input-type",
            "json",
            "--output-type",
            "json",
            "/dev/stdin",
            data=sealed,
            SOPS_AGE_KEY_FILE=str(self.root / identity),
        )

    def fetch(self, name, identity="operator", source="source"):
        selection = self.selections[name]
        token = (self.root / source / (name + ".jwt")).read_text()
        sealed = (self.root / source / name).read_bytes()
        verify(self.public, token, selection, sealed)
        raw = self.decrypt(sealed, identity)
        return Package(
            selection.version,
            selection.target,
            selection.unpack(raw),
            selection.descriptor,
        )

    def deny(self):
        with pytest.raises(subprocess.CalledProcessError) as retired:
            self.fetch("v2", "operator")
        assert b"data key" in retired.value.stderr.lower()
        assert self.fetch("v2", "successor").version == "v2"
        self.encrypt("other", b'{"version":"foreign"}', self.foreign)
        for version, key in [("other", "operator"), ("v1", "foreign")]:
            with pytest.raises(subprocess.CalledProcessError) as denied:
                self.decrypt((self.root / "source" / version).read_bytes(), key)
            assert b"data key" in denied.value.stderr.lower()

    def restore(self):
        return self.fetch("v2", "recovery", "backup")


def client_pair(directory, role):
    """Project a single test credential from the recovered server package."""
    name, _, suffix = role.partition("-")
    data = json.loads((directory / ("s3-" + (suffix or "v1") + ".json")).read_bytes())
    (account,) = [item for item in data["identities"] if item["name"] == name]
    (pair,) = account["credentials"]
    return pair


def checked(raw, expected):
    if isinstance(raw, Package):
        # SOPS has already authenticated the exact ciphertext and checked the
        # independently selected destination. Only SFTP needs the plaintext oracle.
        return raw
    decoded = json.loads(raw)
    if decoded != json.loads(expected.serialize()):
        raise ValueError("unauthorized package")
    return Package(
        expected.version, expected.target, decoded["body"].encode(), expected.descriptor
    )


def verify_source_failures(root, source, dest, observed, record):
    controls = monotonic()
    source.deny()
    assert dest.read() == observed
    (root / "source/v1").rename(root / "unavailable")
    with pytest.raises((FileNotFoundError, subprocess.CalledProcessError)):
        source.fetch("v1")
    assert dest.read() == observed
    (root / "unavailable").rename(root / "source/v1")
    record("negative_controls_seconds", round(monotonic() - controls, 3))


def deliver(root, method, first, second, record):
    for directory in ("source", "backup"):
        (root / directory).mkdir(mode=0o700)
    started = monotonic()
    source = {"sftp": Sftp, "sops": Sops}[method](root)
    source.publish(first)
    source.publish(second)
    if method == "sops":
        del source.signer
        record("storage_authority", "EdDSA over ciphertext digest and selected scope")
    record("setup_seconds", round(monotonic() - started, 3))
    dest = Destination()
    started = monotonic()
    dest.create(checked(source.fetch("v1"), first))  # discard acknowledgement
    observed = dest.read()
    record("first_delivery_seconds", round(monotonic() - started, 3))
    verify_source_failures(root, source, dest, observed, record)
    original = recover_first(source, dest, observed, first, record)
    (root / "source").rename(root / "offline")
    (root / "operator").unlink()
    started = monotonic()
    if method == "sops":
        (root / "successor").unlink()
    replacement = checked(source.restore(), second)
    dest.replace(replacement, observed[0])
    assert dest.read() == ("uid-2", "v2")
    record("independent_restore_seconds", round(monotonic() - started, 3))
    return original.body, dest.recover(replacement, dest.read()).body


def recover_first(source, dest, observed, first, record):
    before = dest.creates
    record("initial_creates", before)
    started = monotonic()
    retry = checked(source.fetch("v1"), first)
    original = dest.recover(retry, observed)
    record("retry_seconds", round(monotonic() - started, 3))
    record("replayed_creates", dest.creates - before)
    assert dest.creates == before == 1
    return original
