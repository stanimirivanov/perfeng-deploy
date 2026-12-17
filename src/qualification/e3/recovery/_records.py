"""Value-free synthetic attempts and exact byte representations."""

from dataclasses import asdict, dataclass
from hashlib import sha256

from handoff.canonical_json import Encoding, encode
from handoff.errors import Code, Refused


def require(condition: bool) -> None:  # noqa: FBT001 -- assertion predicate
    if not condition:
        raise Refused("hold for independent owner resolution", code=Code.ACCESS)


def wire(value: object) -> bytes:
    return encode(value, Encoding.COMPACT_ASCII) + b"\n"


def digest(raw: bytes) -> str:
    return sha256(raw).hexdigest()


@dataclass(frozen=True)
class Attempt:
    """Registered, synthetic, non-secret CREATE scope and current writer tenure."""

    cluster: str
    anchor: str
    epoch: str
    descriptor: str
    authorization: str
    attempt: str
    principal: str = "writer-1"
    generation: int = 1

    def check_successor(self, other: "Attempt") -> None:
        """A new authorization cannot move a claim to another registration."""
        require(
            (self.cluster, self.anchor, self.epoch, self.descriptor)
            == (other.cluster, other.anchor, other.epoch, other.descriptor)
        )
        require(
            other.generation == self.generation + 1
            and other.authorization != self.authorization
        )
        require(
            other.principal not in {"owner", "operations", ""}
            and bool(other.authorization and other.attempt)
        )

    def request(self) -> bytes:
        """Bind the entire synthetic request, including framing, to the attempt."""
        return wire({"method": "POST", "route": "/synthetic", "body": asdict(self)})


@dataclass(frozen=True)
class Lease:
    """Recording API snapshot. A single conditional update claims and seals intent."""

    revision: int = 0
    head: str = ""
    phase: str = "idle"
    result: str = ""

    def record(self, scope: Attempt, phase: str, result: str = "") -> bytes:
        """Keep the original intent discoverable through its predecessor chain."""
        return wire(
            {
                "v": 1,
                "scope": asdict(scope),
                "prior": self.head,
                "stage": "synthetic",
                "operation": "create",
                "phase": phase,
                "request": digest(scope.request()),
                "result": result,
            }
        )

    def decision(
        self,
        scope: Attempt,
        action: str,
        detail: str | Attempt = "",
        *,
        observed: str = "",
    ) -> bytes:
        """Exact scoped bytes signed independently by the synthetic authority."""
        return wire(
            {
                "v": 1,
                "issuer": "owner"
                if action in {"no-effect", "confirm"}
                else "operations",
                "action": action,
                "observed": observed,
                "scope": asdict(scope),
                "prior": self.head,
                "revision": self.revision,
                "phase": self.phase,
                "observation": {
                    "no-effect": "denied-drained-no-accepted-effect",
                    "transfer": "denied-and-drained",
                }.get(action, ""),
                "detail": asdict(detail) if isinstance(detail, Attempt) else detail,
            }
        )
