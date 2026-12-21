"""Compare the two enrolled actors against the approved release's named rights."""

from dataclasses import dataclass
from typing import Literal

from handoff._stage_verifier import RowCheck
from handoff.delivery.checkout import ApprovedCheckout
from ._access import Connection
from ._checks import access
from ._probe import authorized

_MUTATIONS = ("patch", "update", "delete")
_BROAD = ("get", "list", "watch", "create", *_MUTATIONS, "deletecollection")
_INPUTS = {"Secret": "secrets", "ConfigMap": "configmaps"}


@dataclass(frozen=True, order=True)
class Resource:
    """An empty name asks about the whole namespaced resource."""

    namespace: str
    resource: str
    name: str = ""

    def attributes(self, verb: str) -> dict[str, str]:
        result = {
            "namespace": self.namespace,
            "resource": self.resource,
            "verb": verb,
            "version": "v1",
        }
        if self.resource == "applications":
            result.update(group="argoproj.io", version="v1alpha1")
        if self.name:
            result["name"] = self.name
        return result


@dataclass(frozen=True)
class Reviewer:
    """Use only the connection that supplied this actor's verified identity."""

    connection: Connection
    actor: Literal["observer", "writer"]

    def check(self, item: Resource, verb: str, *, allowed: bool = False) -> None:
        decision = authorized(self.connection, item.attributes(verb))
        expected = "allow" if allowed else "deny"
        failure = "inconclusive review" if decision is None else "unexpected permission"
        access(
            decision is allowed,
            f"Infrastructure: {failure} for {self.actor} {verb} on {item.namespace}/"
            f"{item.resource}/{item.name or '*'} (expected {expected}). "
            "Check the review service and scoped bindings, then repeat preflight.",
        )

    def deny(self, item: Resource, verbs: tuple[str, ...]) -> None:
        for verb in verbs:
            self.check(item, verb)


def _inputs(approved: ApprovedCheckout, stage: str) -> dict[Resource, bool]:
    order = {s: i for i, s in enumerate(approved.stages)}
    access(stage in order, "Deploy: restore the selected preflight stage")
    due: dict[Resource, bool] = {}
    for group in ("requirements", "controllerReadiness"):
        for row in approved.handoff[group]:
            item = Resource(row["namespace"], _INPUTS[row["kind"]], row["name"])
            selected = RowCheck.select(row, order, order[stage])
            due[item] = bool(selected.consumers) or due.get(item, False)
    return due


def preparation_reads(observer: Connection, approved: ApprovedCheckout) -> None:
    """Keep the cold-worker checkpoint limited to its existing preparation probes."""
    reader = Reviewer(observer, "observer")
    for item, due in _inputs(approved, "preparation").items():
        if due:
            reader.check(item, "get", allowed=True)
            reader.deny(item, _MUTATIONS)
    for namespace in ("perf-platform", "perf-generators"):
        reader.deny(Resource(namespace, "secrets"), ("list", "create", "get", "watch"))
    reader.check(Resource("argocd", "applications"), "patch")


def _applications(approved: ApprovedCheckout) -> dict[str, bool]:
    root = approved.root["metadata"]["name"]
    selected = {root: False}
    for app in approved.index["applications"]:
        name = app["name"]
        workload = app["stage"] == "workloads"
        access(
            selected.setdefault(name, workload) == workload,
            "Deploy: correct the conflicting Application stages and repeat preflight",
        )
    access(
        any(selected.values()), "Deploy: approved release has no workload Applications"
    )
    return selected


def workload_access(
    *, observer: Connection, writer: Connection, approved: ApprovedCheckout
) -> None:
    """Require only due observer reads and named workload writer get/patch."""
    reader = Reviewer(observer, "observer")
    sync = Reviewer(writer, "writer")
    inputs = _inputs(approved, "workloads")
    applications = _applications(approved)
    broad = {Resource(ns, "secrets") for ns in ("perf-platform", "perf-generators")}
    for item, due in sorted(inputs.items()):
        reader.check(item, "get", allowed=due)
        sync.check(item, "get")
        for actor in (reader, sync):
            actor.deny(item, (*_MUTATIONS, "list", "watch"))
        broad.add(Resource(item.namespace, item.resource))
    for name, selected in sorted(applications.items()):
        app = Resource("argocd", "applications", name)
        reader.check(app, "patch")
        sync.check(app, "get", allowed=selected)
        sync.check(app, "patch", allowed=selected)
        for actor in (reader, sync):
            actor.deny(app, ("update", "delete", "list", "watch"))
    for resource in [*sorted(broad), Resource("argocd", "applications")]:
        for actor in (reader, sync):
            actor.deny(resource, _BROAD)
