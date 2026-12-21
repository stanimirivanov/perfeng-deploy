"""Select a read-only checkpoint and return its verified identity."""

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TypedDict, NotRequired
from subprocess import SubprocessError  # noqa: S404 -- bound probe failures
from handoff._validation import required_text
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import approved_checkout, ApprovedCheckout
from handoff.errors import Code, Refused
from ._access import Target
from ._host import tools, fresh
from ._checks import access
from ._probe import observe
from ._permissions import preparation_reads, workload_access
from ._image import resolve, selected, cold_worker


class Result(TypedDict):
    """JSON identity of the completed probe."""

    descriptor: str
    checked: str
    owner: str
    nextAction: str
    result: str
    deferred: NotRequired[list[str]]
    image: NotRequired[str]
    secretUid: NotRequired[str]
    target: NotRequired[str]
    targetUid: NotRequired[str]


def _live(
    session: Path,
    writer: Path | None,
    approved: ApprovedCheckout,
    temp: Path,
    result: Result,
) -> None:
    reg = parse_json((session / "workloads/registration.json").read_bytes())
    target = Target.parse(reg)
    observer_path = Path(required_text(reg.get("kubeconfig"), "observer kubeconfig"))
    enrollment = session / "enrollment"
    actor_fields = ("status", "userInfo", "username")
    with TemporaryDirectory(dir=temp) as private:
        observer = target.snapshot(
            observer_path, observer_path, Path(private), enrollment
        )
        observer_name = observe(observer, "auth", "whoami", fields=actor_fields)
        access(
            observer_name == "system:serviceaccount:perf-platform:stage-observer",
            "Operations: restore the scoped stage observer",
        )
        if writer is None:
            access(
                observe(
                    observer,
                    "get",
                    "namespace",
                    "kube-system",
                    fields=("metadata", "uid"),
                )
                == target.uid,
                "Infrastructure: recheck the registered target UID",
            )
            image = selected(approved)
            preparation_reads(observer, approved)
            secret = cold_worker(
                session, observer, target.uid, result["descriptor"], image
            )
            result.update(
                {
                    "checked": "cold-worker",
                    "targetUid": target.uid,
                    "image": image,
                    "secretUid": secret,
                    "nextAction": "Verify due preparation inputs before approving the Job",
                }
            )
            return
        k = target.snapshot(observer.path, writer, temp, enrollment)
        uid: str = observe(
            k, "get", "namespace", "kube-system", fields=("metadata", "uid")
        )
        access(
            uid == target.uid,
            "Infrastructure: live target UID differs; recheck enrollment",
        )
        actor = observe(k, "auth", "whoami", fields=actor_fields)
        access(
            actor == "system:serviceaccount:argocd:workload-sync",
            "Operations: supply the scoped workload-sync writer",
        )
        workload_access(observer=observer, writer=k, approved=approved)
    result.update(
        {
            "checked": "workload-access",
            "targetUid": uid,
            "nextAction": "Refresh workload evidence before guarded sync",
        }
    )


def preflight(
    session: Path,
    *,
    target: str | None = None,
    writer: Path | None = None,
    reader: Path | None = None,
    checkpoint: str | None = None,
) -> Result:
    """Verify retained bytes and at most one read-only host or enrolled probe.

    Raises Refused on unavailable dependencies and invalid or stale evidence.
    """
    if (
        sum(
            (
                target is not None,
                writer is not None,
                checkpoint in ("image-reader", "cold-worker"),
            )
        )
        > 1
    ):
        raise Refused("select one preflight mode")
    access(
        checkpoint
        in (
            None,
            "vacancy",
            "workload-access",
            "retained-release",
            "cold-worker",
            "image-reader",
        ),
        "Deploy: select a supported preflight checkpoint",
    )
    release = session / "anonymous"
    failure = (
        "Operations: restore the approved receipt, current policy and retained release"
    )
    try:
        receipt = parse_json((release / "receipt.json").read_bytes())
        descriptor = required_text(receipt.get("descriptor"), "descriptor").partition(
            "@"
        )[2]
        approved = approved_checkout(release, descriptor, session / "enrollment")
        result: Result = {
            "descriptor": descriptor,
            "checked": "retained-release",
            "result": "passed",
            "owner": "Infrastructure",
            "nextAction": "Check host vacancy",
        }
        if checkpoint == "image-reader":
            image = selected(approved)
            resolve(session, image)
            result.update(
                {
                    "checked": "image-reader",
                    "image": image,
                    "nextAction": "Recheck vacancy under the provider lock before reservation",
                }
            )
            return result
        failure = "Infrastructure: check local tools and access to the selected host"
        tools()
        with TemporaryDirectory(dir=session) as tmp:
            if target is not None:
                fresh(target, Path(tmp), reader)
                result.update(
                    {
                        "checked": "vacancy",
                        "deferred": [
                            "image-reader",
                            "registered target and grants",
                            "worker pull",
                            "database login",
                            "Gateway trust and Console login",
                        ],
                        "target": target,
                        "nextAction": "Verify private image access before reservation",
                    }
                )
            elif writer is not None or checkpoint == "cold-worker":
                failure = "Infrastructure: restore the registered observer and scoped writer or cold-worker evidence"
                _live(session, writer, approved, Path(tmp), result)
    except (OSError, SubprocessError) as exc:
        raise Refused(failure, code=Code.IO) from exc
    return result
