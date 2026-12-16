"""Derive complete Argo project scopes from the verified checkout graph."""

from handoff._validation import required_text
from handoff._root_hold import root_project
from handoff._root_preview import Doc
from handoff.canonical_json import parse_json
from handoff.delivery.checkout import ApprovedCheckout
from ._checks import access


def _scope(checked: ApprovedCheckout, stages: set[str]) -> Doc:
    names = {a["name"] for a in checked.index["applications"] if a["stage"] in stages}
    apps = {
        obj["metadata"]["name"]: obj["spec"]
        for raw in checked.enrollment.values()
        if (obj := parse_json(raw))["kind"] == "Application"
        and obj["metadata"]["name"] in names
    }
    access(apps.keys() == names, "incomplete phase Applications")
    server = checked.root["spec"]["destination"]["server"]
    namespaces = set()
    repos = set()
    kinds = set()
    for spec in apps.values():
        access(
            spec["destination"]["server"] == server
            and spec["project"] == checked.root["spec"]["project"],
            "foreign phase Application",
        )
        namespaces.add(spec["destination"]["namespace"])
        repos.add(spec["source"]["repoURL"])
    for row in checked.index["members"]:
        if row["artifact"] != "workload" or row["application"] not in apps:
            continue
        obj = parse_json(checked.members[row["path"]])
        if "namespace" in obj["metadata"]:
            namespaces.add(obj["metadata"]["namespace"])
        kinds.add((obj["apiVersion"].rpartition("/")[0], obj["kind"]))
    return {
        "sourceRepos": sorted(repos),
        "destinations": [
            {"namespace": name, "server": server} for name in sorted(namespaces)
        ],
        "namespaceResourceWhitelist": [
            {"group": group, "kind": kind} for group, kind in sorted(kinds)
        ],
    }


def compare(checked: ApprovedCheckout, project: Doc, outcome: Doc) -> Doc:
    """Expose desired, allowed and live state without editing an Infrastructure object."""
    specs = {
        "root": root_project(checked.root),
        "foundations": _scope(checked, {"foundations"}),
        "workloads": _scope(checked, {"foundations", "workloads"}),
    }
    meta = project.get("metadata", {})
    phase = required_text(outcome.get("phase"), "approved phase")
    access(phase in specs, "unknown enrolled phase")
    access(
        bool(meta.get("uid"))
        and meta["uid"] == outcome.get("projectUid")
        and not meta.get("ownerReferences")
        and not meta.get("deletionTimestamp"),
        "missing, replaced or foreign AppProject",
    )
    return {
        "projectUid": meta["uid"],
        "phase": phase,
        "desired": specs,
        "observed": project.get("spec"),
        "approved": outcome.get("spec"),
        "matches": project.get("spec") == specs[phase] == outcome.get("spec"),
    }
