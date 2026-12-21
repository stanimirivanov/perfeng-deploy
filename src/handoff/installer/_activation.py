"""Connect the installed session to the existing protected root transitions."""

from collections.abc import Generator
from contextlib import contextmanager
from hashlib import sha256, file_digest
from pathlib import Path
from tempfile import TemporaryDirectory

from handoff._root_create import (
    CreateReview,
    create_root,
    read_policy,
    render_transition,
)
from handoff._root_preview import Doc, Target
from handoff._root_sync import SyncReview, preview_sync, sync_root
from handoff._validation import required_text
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import approved_checkout
from ._access import Target as Registered
from ._checks import access
from ._project import compare
from ._handoff import reviewed, retain


class _SessionObserver(Target):
    """The installer already pinned this static, enrolled connection for the invocation."""

    @contextmanager
    def snapshot(self) -> Generator[Target]:
        """Borrow the same session file for every nested Job and migration review."""
        yield self


def bind_target(session: Path, tmp: Path, outcome: Doc) -> Target:
    """Snapshot the registered observer after verifying the applied plan."""
    enrollment = session / "enrollment"
    registration = session / "workloads/registration.json"
    scoped = Target.from_registration(registration)
    target = Registered(scoped.uid, scoped.context)
    record = enrollment / "first-create" / (target.uid + ".json")
    access(
        outcome.get("targetUid") == target.uid
        and outcome.get("registrationSha256")
        == sha256(record.read_bytes()).hexdigest(),
        "approved registration differs",
    )
    plan = session / "activation/saved.tfplan"
    access(
        plan.is_file() and not plan.is_symlink(),
        "Infrastructure: retain the original applied plan",
    )
    with plan.open("rb") as stream:
        if plan.stat().st_size <= 1024:
            cluster = target.context.removeprefix("kind-")
            text = stream.read(1024).strip()
            access(
                text
                and text
                not in {
                    cluster.encode(),
                    target.uid.encode(),
                    target.context.encode(),
                    ("perfeng/" + cluster.removeprefix("perfeng-")).encode(),
                },
                "Infrastructure: supply applied plan bytes instead of a target identifier",
            )
            stream.seek(0)
        digest = file_digest(stream, "sha256").hexdigest()
    access(
        outcome.get("appliedPlanSha256") == digest,
        "approved Infrastructure plan differs",
    )
    observer = target.snapshot(scoped.kubeconfig, scoped.kubeconfig, tmp, enrollment)
    bound = _SessionObserver(observer.path, target.context, target.uid)
    bound.check_identity()
    return bound


def _transition(command: str, review: CreateReview, outcome: Doc, session: Path) -> Doc:
    files = session / "activation"
    grant = files / "create.json"
    if command == "preview-root":
        return render_transition(
            review,
            outcome["projectUid"],
            required_text(outcome.get("creatorUid"), "creator UID"),
        )
    if command == "preview-root-sync":
        return preview_sync(
            SyncReview(review, read_policy(grant), session / "evidence"),
            required_text(outcome.get("syncUid"), "sync UID"),
        )
    target = review.target
    with TemporaryDirectory(dir=session) as tmp:
        name = "creator" if command == "create-root" else "sync"
        writer = Registered(target.uid, target.context).snapshot(
            target.kubeconfig,
            files / (name + ".kubeconfig"),
            Path(tmp),
            review.enrollment,
        )
        if command == "create-root":
            return create_root(review, grant, writer.path)
        access(command == "sync-root", "unexpected activation command")
        return sync_root(
            SyncReview(review, read_policy(grant), session / "evidence"),
            files / "sync.json",
            writer.path,
        )


def activate(session: Path, command: str) -> Doc:
    """Revalidate the selected release and Infrastructure binding on every invocation."""
    enrollment = session / "enrollment"
    outcome = parse_json((enrollment / "activation.json").read_bytes())
    digest = required_text(outcome.get("descriptor"), "approved descriptor")
    directory = session / "anonymous"
    checked = approved_checkout(directory, digest, enrollment)
    with TemporaryDirectory(dir=session) as tmp:
        target = bind_target(session, Path(tmp), outcome)
        reviewed(session, outcome, checked, target)
        project = target.get("AppProject", checked.root["spec"]["project"])
        report = compare(checked, project or {}, outcome)
        if command == "compare-project":
            return {"clusterUid": target.uid, "descriptor": digest, **report}
        access(
            report["phase"] == "root" and report["matches"],
            "Infrastructure: reconcile the root-only AppProject",
        )
        result = _transition(
            command,
            CreateReview(directory, digest, enrollment, target),
            outcome,
            session,
        )
        if command == "sync-root":
            retain(
                session / "activation/root-members.json",
                {
                    "descriptor": digest,
                    "targetUid": target.uid,
                    "rootUid": result["rootUid"],
                    "members": result["members"],
                    "operation": result["operation"],
                    "startedAt": result["startedAt"],
                },
            )
        return result
