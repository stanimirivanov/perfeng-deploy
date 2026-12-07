"""Compose local adapters to render the selected release and native preparation."""

from collections.abc import Mapping
from pathlib import Path
import tempfile
from handoff._validation import mapping, objects, only, strings
from handoff.canonical_json import parse_json
from handoff.models import ReleaseInputs
from ._git import Tools, Sources, commit
from ._preparation import installer_root, preparation
from ._graph import graph
from ._renderers import OfflineRenderer

ENVIRONMENT = "https://github.com/stanimirivanov/perfeng-environment.git"
KUBERNETES = "https://github.com/stanimirivanov/perfeng-k8s.git"


def render_release(
    repo: Path, revision: str, sources: Path, environment: Mapping[str, str]
) -> ReleaseInputs:
    """Render the immutable Deploy selection using checked local source histories."""
    tools = Tools(environment)
    commit(tools, repo, revision)

    def read_selection(path: str) -> bytes:
        return tools.bytes(["git", "-C", repo, "show", f"{revision}:release/{path}"])

    selection = parse_json(read_selection("selection.json"))
    only(
        selection,
        {
            "graphRevision",
            "enrollmentProject",
            "externalizedProjectDigest",
            "componentSboms",
            "target",
            "stages",
            "foundationApplications",
            "runtimeTemplates",
        },
        "selection",
    )
    root = installer_root(selection.get("graphRevision"), ENVIRONMENT)
    mapping(selection.get("target"), "target")
    strings(selection.get("stages"), "stages")
    strings(selection.get("foundationApplications"), "foundationApplications")
    mapping(selection.get("runtimeTemplates"), "runtimeTemplates")
    deliveries = parse_json(read_selection("delivery.json"))
    only(deliveries, {"inputs", "contracts"}, "delivery policy")
    objects(deliveries.get("inputs"), "inputs")
    store = Sources(sources, [ENVIRONMENT, KUBERNETES], tools)
    selection["root"] = root
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary)
        records, applications = graph(selection, OfflineRenderer(store, tools, scratch))

    def selected_component() -> dict[str, object]:
        data = store.file_at(
            ENVIRONMENT, selection["graphRevision"], "deployments/checkout-439.json"
        )
        return mapping(
            parse_json(data).get("controlPlane"), "selected Control Plane release"
        )

    native = preparation(read_selection, store, revision, records, selected_component)
    return ReleaseInputs(
        root, selection, deliveries, revision, records, native, applications
    )
