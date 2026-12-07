"""Compose local adapters to render the selected release and native preparation."""

from collections.abc import Mapping
from importlib.resources import files
from pathlib import Path
import tempfile
from handoff._validation import mapping, objects, only, required_text, strings
from handoff.canonical_json import parse_json
from handoff.models import ReleaseInputs
from ._git import Tools, Sources, commit
from ._legacy import native_checkout, installer_root, preparation
from ._graph import graph
from ._renderers import OfflineRenderer


def render_release(
    repo: Path, revision: str, sources: Path, environment: Mapping[str, str]
) -> ReleaseInputs:
    """Render the immutable Deploy selection using checked local source histories."""
    tools = Tools(environment)
    commit(tools, repo, revision)
    selection = parse_json(
        tools.bytes(["git", "-C", repo, "show", f"{revision}:release/selection.json"])
    )
    only(
        selection,
        {
            "root",
            "target",
            "stages",
            "foundationApplications",
            "namedPreparation",
            "runtimeTemplates",
        },
        "selection",
    )
    mapping(selection.get("root"), "root")
    mapping(selection.get("target"), "target")
    strings(selection.get("stages"), "stages")
    strings(selection.get("foundationApplications"), "foundationApplications")
    required_text(selection.get("namedPreparation"), "native revision")
    deliveries = parse_json(
        tools.bytes(["git", "-C", repo, "show", f"{revision}:release/delivery.json"])
    )
    only(deliveries, {"inputs", "contracts"}, "delivery policy")
    objects(deliveries.get("inputs"), "inputs")
    policy = parse_json(files(__package__).joinpath("native-policy.json").read_bytes())
    store = Sources(sources, policy["repositories"], tools)
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary)
        checkout = native_checkout(
            selection["namedPreparation"], store, scratch, policy
        )
        root = installer_root(selection["root"], checkout, tools, policy["revision"])
        records, applications = graph(selection, OfflineRenderer(store, tools, scratch))
        native = preparation(policy["revision"], checkout, tools, policy["steps"])
    return ReleaseInputs(
        root, selection, deliveries, revision, records, native, applications
    )
