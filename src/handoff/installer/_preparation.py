"""Reconcile each retained Job against its own enrolled claim and audit witness."""

from dataclasses import dataclass
from pathlib import Path
from subprocess import SubprocessError  # noqa: S404 -- bounded command failures
from tempfile import TemporaryDirectory
from time import sleep

from handoff._database_roles import DatabaseJob, NAMESPACE
from handoff._migration_job import retained_job
from handoff._migration_result import read_destination_enrollment
from handoff._root_preview import Doc, Target
from handoff._stage_evidence import (
    OwnerEvidence,
    enrolled_keys,
    issuer_key,
    owner_claims,
    read_private,
)
from handoff._stage_verifier import StageReview
from handoff._validation import required_text
from handoff.canonical_json import encode, parse_json
from handoff.delivery.checkout import approved_checkout
from handoff.dispatch import send_claimed
from handoff.errors import Code, Refused
from ._access import Connection, Target as Registered
from ._activation import bind_target
from ._checks import access
from ._image import cold_worker, selected
from ._postgres import Database
from ._migration import READS, inspect_migration


def _workspace(session: Path) -> TemporaryDirectory[str]:
    try:
        return TemporaryDirectory(prefix="perfeng-preparation-", dir=session)
    except OSError:
        raise Refused(
            "Operations: restore private session storage and reconcile the original claim before recovery",
            code=Code.IO,
        ) from None


def _ready(target: Target, binding: Doc) -> None:
    for name in ("postgres", "seaweedfs"):
        obj = parse_json(
            target.kubectl("-n", NAMESPACE, "get", "statefulset", name, "-o", "json")
        )
        meta, status = obj["metadata"], obj["status"]
        access(
            meta["name"] == name
            and meta["namespace"] == NAMESPACE
            and meta["uid"]
            == required_text(binding["statefulSets"][name], "foundation UID")
            and not meta.get("deletionTimestamp")
            and status["observedGeneration"] == meta["generation"]
            and status["readyReplicas"] == obj["spec"]["replicas"] > 0
            and status["currentRevision"] == status["updateRevision"],
            "Infrastructure: restore the enrolled Ready foundations",
        )


@dataclass(frozen=True)
class Preparation:
    session: Path
    review: StageReview
    database: Database
    grant: Doc

    def _audit(self, step: DatabaseJob, claim: Doc) -> str:
        """Authenticate Infrastructure's successful CREATE response independently."""
        target = self.review.target
        try:
            job = target.get("Job", step.slot, namespace=NAMESPACE)
            uid = required_text(
                job["metadata"].get("uid") if job else None, "original Job UID"
            )
        except Refused as exc:
            raise Refused(
                f"original {step} Job absent or unverifiable for the spent claim",
                code=Code.JOB_INVALID,
            ) from exc
        scope = dict(
            targetUid=target.uid,
            descriptor=self.review.digest,
            claimUid=claim["metadata"]["uid"],
            requestDigest=claim["data"]["requestDigest"],
            writerUid=claim["data"]["writerUid"],
            job=step.slot,
            namespace=NAMESPACE,
            source="audit.k8s.io/v1",
            stage="ResponseComplete",
            verb="create",
            code=201,
            jobUid=uid,
        )
        claims = owner_claims(scope, "Infrastructure")
        token = self.session / "evidence" / f"{step}.audit.jwt"
        try:
            access(token.is_file(), "missing CREATE audit witness")
            key = issuer_key(enrolled_keys(self.review.enrollment), claims["iss"])
            OwnerEvidence(read_private(token).strip(), key, claims).verify()
        except (OSError, Refused) as exc:
            raise Refused(
                f"missing or invalid {step} CREATE audit witness", code=Code.JOB_AUDIT
            ) from exc
        return uid

    def _writer(self, step: DatabaseJob, tmp: Path) -> Target:
        observer = self.review.target
        connection = Registered(observer.uid, observer.context).snapshot(
            observer.kubeconfig,
            self.session / "preparation" / f"{step}.kubeconfig",
            tmp,
            self.review.enrollment,
        )
        target = Target(connection.path, connection.context, observer.uid)
        target.check_identity()
        actor = target.actor()
        access(
            actor["username"] == f"system:serviceaccount:{NAMESPACE}:{step}-writer"
            and actor["uid"]
            == required_text(self.grant[step]["writerUid"], "writer UID"),
            "Infrastructure: restore the scoped preparation writer",
        )
        return target

    def reconcile(self, step: DatabaseJob, *, recover_only: bool) -> Doc:
        result = self._attempt(step, recover_only=recover_only)
        if result is not None:
            return result
        # Acknowledged POST. Only poll the local handoff, never the writer.
        token = self.session / "evidence" / f"{step}.audit.jwt"
        for _ in range(20):
            if token.is_file():
                break
            sleep(0.1)
        result = self._attempt(step, recover_only=True)
        if result is None:
            raise Refused("Infrastructure: reconcile the sealed claim")
        return result

    def _attempt(self, step: DatabaseJob, *, recover_only: bool) -> Doc | None:
        grant = self.grant[step]
        name = f"{step}-dispatch"
        with _workspace(self.session) as tmp:
            writer = self._writer(step, Path(tmp))
            claim = parse_json(
                writer.kubectl("-n", NAMESPACE, "get", "configmap", name, "-o", "json")
            )
            meta = claim["metadata"]
            access(
                meta["name"] == name
                and meta["namespace"] == NAMESPACE
                and not meta.get("deletionTimestamp")
                and meta["uid"] == required_text(grant["claimUid"], "claim UID")
                and type(claim["immutable"]) is bool,
                "Infrastructure: reconcile the original dispatch claim",
            )
            spent = claim["immutable"]
            access(
                spent or not recover_only,
                f"Database: verify the original {step} claim first",
            )
            uid = self._audit(step, claim) if spent else None
            if not spent:
                self.database.verify_empty(keycloak=step == DatabaseJob.KEYCLOAK)
            report = step.review(
                self.review,
                self.session / "evidence",
                grant["attempt"],
                uid,
                check_guards=True,
            )
            job = report.pop("job")
            del report["admission"]
            report.pop("observedUid", None)
            access(
                claim["data"] == {**report, "writerUid": grant["writerUid"]},
                "Operations: reconcile the claim with the approved request",
            )
            self._check_service(job)
            if not spent:
                access(
                    self.review.target.get("Job", step.slot, namespace=NAMESPACE)
                    is None,
                    "Infrastructure: reconcile the existing Job before any create",
                )
                send_claimed(
                    writer.kubeconfig,
                    NAMESPACE,
                    claim,
                    "/apis/batch/v1/namespaces/perf-platform/jobs",
                    encode(job),
                )
                return None
        users = (
            ("perfeng_migration", "perfeng_runtime")
            if step == DatabaseJob.ROLES
            else ("perfeng_checkout_keycloak",)
        )
        try:
            for user in users:
                self.database.verify_login(user)
        except Refused as exc:
            raise Refused(str(exc), code=Code.DATABASE_LOGIN) from exc
        except (OSError, SubprocessError) as exc:
            raise Refused(
                f"could not verify the {step} login", code=Code.DATABASE_LOGIN
            ) from exc
        return {
            **report,
            "observedUid": uid,
            "status": "verified",
            "destination": self.database.destination,
        }

    def _check_service(self, job: Doc) -> None:
        env = job["spec"]["template"]["spec"]["containers"][0]["env"]
        expected = dict(
            PGHOST=self.database.destination["tlsHost"],
            PGPORT=str(self.database.destination["tlsPort"]),
            PGDATABASE="perfeng",
            PGSSLMODE="verify-full",
            PGREQUIREAUTH="scram-sha-256",
            PGSSLROOTCERT="/etc/perfeng/postgres-trust/ca.pem",
        )
        access(
            {
                item["name"]: item.get("value")
                for item in env
                if item["name"] in expected
            }
            == expected,
            "Database: verify the retained Job destination",
        )


def _prepare(session: Path, command: str, binding: Doc, grant: Doc, tmp: Path) -> Doc:
    target = bind_target(session, tmp, binding)
    digest = required_text(binding["descriptor"], "descriptor")
    enrollment = session / "enrollment"
    access(
        target.actor()["username"]
        == "system:serviceaccount:perf-platform:stage-observer"
        and grant["targetUid"] == target.uid
        and grant["descriptor"] == digest
        and grant[DatabaseJob.ROLES]["attempt"]
        != grant[DatabaseJob.KEYCLOAK]["attempt"],
        "Operations: verify the scoped observer, release and separate attempts",
    )
    approved = approved_checkout(session / "anonymous", digest, enrollment)
    job, _ = retained_job(approved)
    destination = read_destination_enrollment(enrollment, target.uid, job)[
        "destination"
    ]
    access(
        destination == grant["destination"],
        "Database: restore the approved destination",
    )
    database = Database(destination, session / "database", grant["forwardPort"])
    review = StageReview(session / "anonymous", digest, enrollment, target)
    jobs = Preparation(session, review, database, grant)
    _ready(target, grant)
    database.verify_destination()
    if command != DatabaseJob.ROLES:
        jobs.reconcile(DatabaseJob.ROLES, recover_only=True)
    cold_worker(
        session,
        Connection(target.kubeconfig, target.context),
        target.uid,
        digest,
        selected(approved),
    )
    if command in READS:
        jobs.reconcile(DatabaseJob.KEYCLOAK, recover_only=True)
        return inspect_migration(review, job, destination, command)
    return jobs.reconcile(DatabaseJob(command), recover_only=False)


def prepare(session: Path, command: str) -> Doc:
    """Resume one fixed slot without treating absence as permission to replay."""
    enrollment = session / "enrollment"
    binding = parse_json((enrollment / "activation.json").read_bytes())
    grant = parse_json((enrollment / "preparation.json").read_bytes())
    try:
        with _workspace(session) as tmp:
            return _prepare(session, command, binding, grant, Path(tmp))
    except Refused:
        raise
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        IndexError,
        SubprocessError,
    ) as exc:
        raise Refused(
            "Operations: inspect the original claim, audit and Database connection before recovery"
        ) from exc
