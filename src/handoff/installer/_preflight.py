"""Select a read-only checkpoint and return its verified identity."""

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TypedDict, NotRequired
from subprocess import SubprocessError  # noqa: S404 -- bound probe failures
from handoff._validation import required_text
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import approved_checkout
from handoff.errors import Code, Refused
from ._access import Target
from ._host import tools, fresh
from ._checks import access
from ._probe import call, observe


class Result(TypedDict):
    """JSON identity of the completed probe."""

    descriptor: str
    checked: str
    target: NotRequired[str]
    targetUid: NotRequired[str]


def _live(session: Path, writer: Path, names: list[str], temp: Path) -> str:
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
    k = target.snapshot(observer_path, writer, temp, enrollment)
    uid: str = observe(k, "get", "namespace", "kube-system", fields=("metadata", "uid"))
    access(
        uid == target.uid,
        "Infrastructure: live target UID differs; recheck enrollment",
    )
    actor = observe(k, "auth", "whoami", fields=actor_fields)
    access(
        actor == "system:serviceaccount:argocd:workload-sync",
        "Operations: supply the scoped workload-sync writer",
    )
    access(names, "Deploy: approved release has no workload Applications")
    for name in names:
        for verb in ("get", "patch"):
            permission = call(
                [
                    *k.command(),
                    "-n",
                    "argocd",
                    "auth",
                    "can-i",
                    verb,
                    "applications.argoproj.io/" + name,
                ]
            )
            access(
                permission.returncode == 0 and permission.stdout.strip() == b"yes",
                f"Infrastructure: verify workload-sync {verb} permission on {name}",
            )
    return uid


def preflight(
    session: Path,
    *,
    target: str | None = None,
    writer: Path | None = None,
    reader: Path | None = None,
) -> Result:
    """Verify retained bytes and at most one read-only host or enrolled probe.

    Raises Refused on unavailable dependencies and invalid or stale evidence.
    """
    if target is not None and writer is not None:
        raise Refused("select one preflight mode")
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
        result: Result = {"descriptor": descriptor, "checked": "retained-release"}
        failure = "Infrastructure: check local tools and access to the selected host"
        tools()
        with TemporaryDirectory(dir=session) as tmp:
            if target is not None:
                fresh(target, Path(tmp), reader)
                result.update({"checked": "vacancy", "target": target})
            elif writer is not None:
                failure = "Infrastructure: restore the registered observer and scoped writer enrollment"
                names = [
                    a["name"]
                    for a in approved.index["applications"]
                    if a["stage"] == "workloads"
                ]
                uid = _live(session, writer, names, Path(tmp))
                result.update({"checked": "workload-access", "targetUid": uid})
    except (OSError, SubprocessError) as exc:
        raise Refused(failure, code=Code.IO) from exc
    return result
