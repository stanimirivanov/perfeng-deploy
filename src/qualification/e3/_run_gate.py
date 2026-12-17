"""Bind both CI destinations and the stage observer to one disposable enrollment."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from handoff.canonical_json import encode, parse_json
from handoff.errors import Code, Refused
from handoff.installer import Target
from ._writer import read
from ._foundation import StageInputs
from ._scope import need

ISSUER = "https://issuer.checkout-439.test:18459/realms/checkout-439"
API = "https://api.checkout-439.test:18459"


@dataclass(frozen=True)
class RunGate:
    """Private per-invocation snapshots. Never reopen the caller's CA for curl."""

    target: str
    ca: Path
    trust: str
    stage: StageInputs

    @classmethod
    def bind(cls, session: Path, ca: Path, tmp: Path) -> "RunGate":
        release = session / "anonymous"
        enrollment = session / "enrollment"
        descriptor = parse_json((release / "receipt.json").read_bytes())[
            "descriptor"
        ].split("@")[1]
        registration = parse_json(
            (session / "workloads/registration.json").read_bytes()
        )
        target = Target.parse(registration)
        observer = Path(registration["kubeconfig"])
        snapshot = target.snapshot(observer, observer, tmp, enrollment)
        command = snapshot.command()
        view = read(command, "config", "view", "--minify", "--raw")
        (cluster,) = view["clusters"]
        need(
            cluster["cluster"]
            == parse_json(snapshot.path.read_bytes())["clusters"][0]["cluster"]
            and view["current-context"] == target.context,
            "Infrastructure connection differs from enrollment",
        )
        need(
            read(command, "get", "ns", "kube-system")["metadata"]["uid"] == target.uid,
            "target UID differs",
        )
        need(
            read(command, "auth", "whoami")["status"]["userInfo"]["username"]
            == "system:serviceaccount:perf-platform:stage-observer",
            "restore the scoped stage observer",
        )
        path = tmp / "registration.json"
        path.write_bytes(encode({**registration, "kubeconfig": str(snapshot.path)}))
        data = ca.read_bytes()
        binding = dict(
            targetUid=target.uid,
            issuer=ISSUER,
            api=API,
            caSha256=sha256(data).hexdigest(),
        )
        gateway = enrollment / "first-create" / (target.uid + ".gateway.json")
        if not data or parse_json(gateway.read_bytes()) != binding:
            raise Refused(
                "Gateway differs from enrollment; restore the enrolled issuer, API and CA",
                code=Code.ACCESS,
            )
        trust = tmp / "gateway.pem"
        trust.write_bytes(data)
        return cls(
            target.uid,
            trust,
            sha256(encode(binding)).hexdigest(),
            StageInputs(
                release, descriptor, enrollment, path, session / "run/evidence"
            ),
        )
