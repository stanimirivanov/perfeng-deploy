"""Bind short-lived connection snapshots to the independent target registration."""

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any
from handoff.canonical_json import encode, parse_json
from handoff._validation import mapping, required_text, objects
from ._checks import access


def _one(data: dict[str, Any], key: str) -> dict[str, Any]:
    items = objects(data.get(key), key)
    access(len(items) == 1, f"expected one {key} entry")
    return items[0]


@dataclass(frozen=True, slots=True)
class Connection:
    """Private snapshot and its pinned kubectl arguments."""

    path: Path
    context: str

    @classmethod
    def bind(
        cls,
        context: str,
        observer: Path,
        writer: Path,
        directory: Path,
        *,
        expected: object,
    ) -> "Connection":
        """Snapshot one scoped identity only after matching the caller's enrolled API and CA."""
        return cls(
            _snapshot(
                context,
                observer,
                writer,
                directory,
                mapping(expected, "enrolled connection"),
            ),
            context,
        )

    def command(self) -> list[str]:
        """Run kubectl only through this snapshot."""
        return [
            "kubectl",
            "--kubeconfig",
            str(self.path),
            "--context",
            self.context,
            "--request-timeout=8s",
        ]


@dataclass(frozen=True, slots=True)
class Target:
    """Validate a disposable registration and bind scoped connections to its UID."""

    uid: str
    context: str

    def __post_init__(self) -> None:
        access(
            re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", self.uid),
            "invalid enrolled UID",
        )
        required_text(self.context, "context")

    @classmethod
    def parse(cls, registration: object) -> "Target":
        """Read the identity shared by the observer and Infrastructure."""
        reg = mapping(registration, "registration")
        uid = required_text(reg.get("kubeSystemUid"), "target UID")
        return cls(uid, required_text(reg.get("context"), "context"))

    def verify(self, record: object) -> None:
        """Check the registered target and presence of reviewed audit metadata."""
        data = mapping(record, "Infrastructure record")
        cluster = required_text(data.get("clusterName"), "cluster")
        profile = mapping(data.get("qualification"), "qualification")
        access(
            re.fullmatch(r"perfeng-[a-z0-9-]+-disposable", cluster),
            "expected disposable checkout",
        )
        access(
            data.get("target") == "perfeng/" + cluster.removeprefix("perfeng-")
            and data.get("context") == self.context == "kind-" + cluster
            and data.get("kubeSystemUid") == self.uid
            and profile.get("consumer") == "perfeng-checkout",
            "registered checkout identity differs",
        )
        access(
            re.fullmatch(
                r"[a-f0-9]{64}",
                required_text(profile.get("auditPolicySha256"), "audit policy"),
            ),
            "registered checkout has no reviewed metadata audit",
        )

    def snapshot(
        self, observer: Path, writer: Path, tmp: Path, enrollment: Path
    ) -> Connection:
        """Verify both connections against the UID-bound enrollment before use."""
        directory = enrollment / "first-create"
        self.verify(parse_json((directory / (self.uid + ".json")).read_bytes()))
        expected = parse_json((directory / (self.uid + ".cluster.json")).read_bytes())
        return Connection.bind(self.context, observer, writer, tmp, expected=expected)


def _snapshot(
    context_name: str, observer: Path, writer: Path, tmp: Path, expected: dict[str, Any]
) -> Path:
    config = parse_json(observer.read_bytes())
    given = parse_json(writer.read_bytes())
    access(
        config.get("current-context") == given.get("current-context") == context_name
        and given.get("clusters") == config.get("clusters"),
        "writer connection differs from disposable target",
    )
    cluster = _one(config, "clusters")
    conn = mapping(cluster.get("cluster"), "cluster")
    access(conn == expected, "writer connection differs from enrollment")
    access(
        set(conn) == {"server", "certificate-authority-data"}
        and re.fullmatch(
            r"https://127\.0\.0\.1:[0-9]+", required_text(conn.get("server"), "server")
        ),
        "expected a local verified TLS connection",
    )
    context = _one(config, "contexts")
    binding = mapping(context.get("context"), "context")
    access(
        context.get("name") == context_name
        and binding.get("cluster") == required_text(cluster.get("name"), "cluster name")
        and set(binding) <= {"cluster", "user", "namespace"},
        "unexpected disposable context",
    )
    account = _one(given, "users")
    user = mapping(account.get("user"), "user")
    required_text(user.get("token"), "token")
    access(set(user) == {"token"}, "expected scoped writer token")
    config = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [cluster],
        "contexts": [
            {
                "name": context_name,
                "context": {
                    "cluster": required_text(cluster.get("name"), "cluster name"),
                    "user": "writer",
                },
            }
        ],
        "current-context": context_name,
        "users": [{"name": "writer", "user": user}],
    }
    path = tmp / "writer.json"
    with path.open("xb") as stream:
        path.chmod(0o600)
        stream.write(encode(config))
    return path
