"""Measure the reviewed operator path without publishing raw command output."""

from hashlib import sha256
from pathlib import Path
import os

from installer.book import example

# Change only with reviewed evidence for the new handoff (see tasks/plan.md).
# The independent release identity is the subject of the archived Cosign proof.
DESCRIPTOR = "sha256:2a1fefcf8031d545ff6c8916cfe6cc5e3125c32c512539c6662cd970a8f34aac"
TARGET = "perfeng/c01-disposable"
BASELINE = [
    "verify-installer",
    "venv",
    "dependencies",
    "wheel",
    "acquire-approved",
    "acquire-approved",
    "vacancy",
    "image-reader",
    "compare-project",
    "preview-root",
    "create-root",
    "create-root",
    "preview-root-sync",
    "sync-root",
    "sync-root",
    "stage-inputs:blocked",
    "deliver-postgres-tls",
    "deliver-postgres-password",
    "deliver-seaweedfs",
    "sync-postgres",
    "sync-seaweedfs",
    "stage-inputs:blocked",
    "database-roles",
]


def validate(steps):
    """Match the entire sequence, including the first unproven transition."""
    if steps != BASELINE:
        raise ValueError("unexpected installed sequence")


def artifacts(dist):
    """Fingerprint only the three public setup inputs."""
    (wheel,) = dist.glob("*.whl")
    return {
        label: sha256(path.read_bytes()).hexdigest()
        for label, path in (
            ("wheel", wheel),
            ("requirements", dist / "installer-requirements.txt"),
            ("book", dist / "installer-runbook.md"),
        )
    }


class Journey:
    """Observe only printed calls from a single clean environment."""

    def __init__(self, dist, session):
        assert not list(session.iterdir())
        self.session = session
        self.identity = session.stat()
        self.dist = dist
        self.digests = artifacts(dist)
        self.steps = []
        self.elapsed = []
        self.host = []

    def observe(self, command, env, elapsed, result):
        """Record a capability after the process meets its exit and output checks."""
        assert self.session.samefile(env["CHECKOUT_SESSION"])
        assert os.path.samestat(self.identity, self.session.stat())
        assert Path(env["INSTALLER_FILES"]) == self.dist
        route = example(command, 1)
        operation = route if isinstance(route, str) else route.operation
        self.elapsed.append(round(1000 * elapsed))
        if result.returncode:
            operation += (
                ":blocked"
                if operation == "stage-inputs" and result.stdout
                else ":refused"
            )
        self.steps.append(operation)

    def record(self, record, env, methods):
        """Emit bounded observations only after checking identity and side effects."""
        validate(self.steps)
        assert self.digests == artifacts(self.dist)
        assert (
            env["DESCRIPTOR_DIGEST"] == DESCRIPTOR and env["CHECKOUT_TARGET"] == TARGET
        )
        assert methods and set(methods) == {"GET"}
        assert self.host == [
            "curl",
            "openssl",
            "psql",
            "git",
            "jq",
            "flock",
            "bash",
            "tofu",
            "docker",
            "docker",
            "docker",
        ]
        reservations = list(Path(env["KIND_REGISTRATIONS"]).iterdir())
        assert not reservations
        assert not (self.session.parent / "unexpected-network").exists()
        commits = (self.session.parent / "commits").read_text().splitlines()
        assert commits == ["receipt"]
        record("receipts", len(commits))
        assert not (self.session.parent / "tools/unexpected-host-call").exists()
        for label, digest in self.digests.items():
            record(label, digest)
        record("descriptor", env["DESCRIPTOR_DIGEST"])
        record("target", env["CHECKOUT_TARGET"])
        record("registry_gets", methods.count("GET"))
        record("host_reads", len(self.host))
        record("unauthorized", sum(method != "GET" for method in methods))
        record("reservations", len(reservations))
        for operation, elapsed in zip(self.steps, self.elapsed, strict=True):
            record("invocation", operation)
            record("elapsed_ms", elapsed)
