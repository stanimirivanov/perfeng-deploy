"""Recording destination and protected Lease model. All identities are synthetic."""

from dataclasses import asdict
from threading import RLock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from handoff.errors import Refused, Code
from handoff.canonical_json import parse_json
from ._records import Attempt, Lease, digest, require, wire


class RecordingAPI:
    """Single API for isolated process tests. Models trusted admission and observation."""

    def __init__(self, scope: Attempt, *, owner: bytes = b"", operations: bytes = b""):
        require(not owner or owner != operations)
        self.owner = owner
        self.operations = operations
        self.lock = RLock()
        require(
            scope.generation == 1 and scope.principal not in {"owner", "operations"}
        )
        require(
            all(
                isinstance(x, str) and x
                for key, x in asdict(scope).items()
                if key != "generation"
            )
        )
        self.mode = "deploy"
        self.scope = scope
        self.lease = Lease()
        self.witness = self.lease
        self.records: dict[str, bytes] = {}
        self.archive: dict[str, bytes] = {}
        self.history: list[str] = []
        self.effects: dict[Attempt, str] = {}
        self.accepted: dict[Attempt, str] = {}
        self.forwarded: list[tuple[Attempt, bytes]] = []
        self.coordination = self.requests = 0
        self.pending_activation: tuple[Attempt, str] | None = None
        self.enabled = True
        self.used: set[str] = set()
        self.retired = {scope.principal}
        self.attempts = {scope.attempt}
        self.audit_complete = True
        self.outstanding = 0
        self.denied = False

    def counts(self) -> tuple[int, int, int, int]:
        """Coordination writes, domain requests, accepted effects, unbound forwards."""
        with self.lock:
            unbound = sum(body != scope.request() for scope, body in self.forwarded)
            return self.coordination, self.requests, len(self.accepted), unbound

    def snapshot(self, scope: Attempt) -> Lease:
        """Fail closed on target drift, rollback, missing custody or torn history."""
        with self.lock:
            require(self.enabled)
            self._verify(scope)
            return self.lease

    def _verify(self, scope: Attempt) -> None:
        require(self.mode == "deploy" and self.scope == scope)
        require(self.lease == self.witness)
        require(self.lease.revision == len(self.history))
        prior = ""
        for key in self.history:
            raw = self.read(key)
            record = parse_json(raw)
            require(raw == self.archive.get(key) and record["prior"] == prior)
            if "signed" in record:
                self._verify_decision(raw)
            prior = key
        require(prior == self.lease.head)

    def _verify_decision(self, raw: bytes) -> None:
        record = parse_json(raw)
        body = record["signed"].encode("ascii")
        decision = parse_json(body)
        key = (
            self.owner
            if decision["action"] in {"no-effect", "confirm"}
            else self.operations
        )
        require(decision["prior"] == record["prior"])
        self._authorize(key, bytes.fromhex(record["signature"]), body)

    def read(self, key: str) -> bytes:
        """Read an immutable record by its verified digest."""
        with self.lock:
            raw = self.records.get(key, b"")
            require(bool(raw) and digest(raw) == key)
            return raw

    def publish(self, scope: Attempt, raw: bytes) -> None:
        """Create a detached record. Matching retries cannot overwrite it."""
        with self.lock:
            self.snapshot(scope)
            key = digest(raw)
            if key not in self.records:
                self.records[key] = raw
                self.coordination += 1
            require(self.read(key) == raw)

    def advance(self, scope: Attempt, previous: Lease, result: str) -> Lease:
        """Conditional Lease update. Never grant a second claimant the same transition."""
        with self.lock:
            require(previous == self.snapshot(scope))
            if previous.phase == "idle":
                require(not result)
                phase = "intent"
            else:
                require(
                    previous.phase == "intent"
                    and bool(result)
                    and result == self.observe(scope)
                )
                phase = "confirmed"
            raw = previous.record(scope, phase, result)
            require(self.read(digest(raw)) == raw)
            return self._update(raw, phase, result)

    def _update(self, raw: bytes, phase: str, result: str = "") -> Lease:
        key = digest(raw)
        self.archive[key] = raw
        self.history.append(key)
        self.lease = Lease(self.lease.revision + 1, key, phase, result)
        self.witness = self.lease
        self.coordination += 1
        return self.lease

    def send(self, scope: Attempt, lease: Lease, request: bytes) -> None:
        """Check tenure at the destination, including for a paused sender."""
        with self.lock:
            require(request == scope.request())
            self.requests += 1
            if not self.enabled and scope == self.scope:
                self.denied = True
            require(self.snapshot(scope) == lease and lease.phase == "intent")
            require(scope not in self.accepted and scope not in self.effects)
            self.forwarded.append((scope, request))
            self.effects[scope] = f"effect-{len(self.accepted) + 1}"
            self.accepted[scope] = self.effects[scope]

    def observe(self, scope: Attempt) -> str:
        """Return only effects attributed to this exact synthetic attempt."""
        with self.lock:
            require(
                self.audit_complete
                and self.effects.get(scope) == self.accepted.get(scope)
            )
            return self.effects.get(scope, "")

    def _authorize(self, key: bytes, signature: bytes, body: bytes) -> None:
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature, body)
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise Refused(
                "unverified decision; keep writer held", code=Code.ACCESS
            ) from exc

    def freeze(self, signature: bytes, scope: Attempt, lease: Lease) -> None:
        """Withdraw permission without assuming this drains outstanding work."""
        with self.lock:
            self._authorize(self.operations, signature, lease.decision(scope, "freeze"))
            require(lease == self.snapshot(scope))
            self.enabled = False
            self.denied = False
            self.coordination += 1

    def _drained(self, scope: Attempt, lease: Lease) -> None:
        self._verify(scope)
        require(not self.enabled and self.lease == lease and self.denied)
        require(self.audit_complete and self.outstanding == 0)

    def _decision(
        self, lease: Lease, body: bytes, signature: bytes, phase: str, result: str = ""
    ) -> Lease:
        raw = wire(
            {
                "prior": lease.head,
                "signed": body.decode("ascii"),
                "signature": signature.hex(),
            }
        )
        require(lease == self.lease and digest(raw) not in self.records)
        self.records[digest(raw)] = raw
        self.coordination += 1
        return self._update(raw, phase, result)

    def resolve(
        self, signature: bytes, scope: Attempt, lease: Lease, decision: str
    ) -> Lease:
        """Model a protected issuer namespace, using complete recording-API evidence."""
        with self.lock:
            self._drained(scope, lease)
            observed = self.observe(scope)
            action = "confirm" if observed else "no-effect"
            body = lease.decision(scope, action, decision, observed=observed)
            self._authorize(self.owner, signature, body)
            require(
                bool(decision) and decision not in self.used and lease.phase == "intent"
            )
            result = self._decision(lease, body, signature, "resolved", observed)
            self.used.add(decision)
            return result

    def transfer(
        self, signature: bytes, scope: Attempt, lease: Lease, successor: Attempt
    ) -> Lease:
        """Commit a fenced generation change. A separate activation is required."""
        with self.lock:
            self._drained(scope, lease)
            body = lease.decision(scope, "transfer", successor)
            self._authorize(self.operations, signature, body)
            require(lease.phase in {"confirmed", "resolved"})
            require(self.observe(scope) == lease.result)
            scope.check_successor(successor)
            require(
                successor.principal not in self.retired
                and successor.attempt not in self.attempts
            )
            result = self._decision(lease, body, signature, "idle")
            self.pending_activation = (scope, lease.result)
            self.scope = successor
            self.retired.add(successor.principal)
            self.attempts.add(successor.attempt)
            self.denied = False
            return result

    def activate(self, signature: bytes, scope: Attempt, lease: Lease) -> None:
        """Recheck the transfer and witness after an interrupted grant."""
        with self.lock:
            self._verify(scope)
            self._authorize(
                self.operations, signature, lease.decision(scope, "activate")
            )
            require(not self.enabled and lease == self.lease)
            require(
                lease.phase == "idle"
                and lease.revision > 0
                and self.audit_complete
                and not self.outstanding
            )
            pending = self.pending_activation
            require(pending is not None and self.observe(pending[0]) == pending[1])
            self.pending_activation = None
            self.enabled = True
            self.coordination += 1
