"""Publish a release-bound operator handoff. No cluster connection is used."""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import tempfile

import yaml

from .inventory import build_inventory, compare_inventories
from .render import Refusal, commit, graph, installer_root, native_checkout, only, preparation, run, runtime_jobs


def read_json(repo, revision, path):
    return json.loads(run(["git", "-C", repo, "show", f"{revision}:{path}"]))


def encode(value):
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_release(repo, revision, sources):
    commit(repo, revision)
    selection = read_json(repo, revision, "release/selection.json")
    only(
        selection,
        {"root", "target", "stages", "foundationApplications", "namedPreparation"},
        "selection",
    )
    deliveries = read_json(repo, revision, "release/delivery.json")
    only(deliveries, {"inputs", "contracts"}, "delivery policy")
    with tempfile.TemporaryDirectory() as scratch:
        checkout = native_checkout(selection["namedPreparation"], sources, scratch)
        root = encode(installer_root(selection["root"], checkout))
        records, applications = graph(selection, sources, scratch)
        records.extend(list(runtime_jobs(records)))
        records.extend(preparation(selection["namedPreparation"], checkout))
    identity = {
        "deployRevision": revision,
        "rootSHA256": hashlib.sha256(root.encode()).hexdigest(),
        "target": selection["target"],
    }
    handoff = build_inventory(
        identity,
        records,
        stages=selection["stages"],
        classifications=deliveries["inputs"],
        contracts=deliveries.get("contracts", []),
    )
    handoff["applications"] = applications
    return root, handoff


def previous_handoff(repo, revision, sources):
    """Reproduce the trusted prior release with its own publisher."""
    commit(repo, revision)
    with tempfile.TemporaryDirectory() as scratch:
        checkout = Path(scratch) / "previous"
        output = Path(scratch) / "publication"
        run(["git", "clone", "--quiet", "--local", "--no-checkout", repo, checkout])
        run(["git", "-C", checkout, "checkout", "--quiet", "--detach", revision])
        run([
            sys.executable, "-m", "handoff", "--release", revision, "--sources",
            sources.resolve(), "--output", output,
        ], cwd=checkout)
        old = json.loads((output / "handoff.json").read_text())
        if old["release"]["deployRevision"] != revision:
            raise Refusal("previous handoff does not identify the selected release")
        return old


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True, help="full Deploy Git commit")
    parser.add_argument(
        "--sources",
        type=Path,
        required=True,
        help="directory of matching local Git clones",
    )
    parser.add_argument(
        "--output", type=Path, required=True, help="new directory for the publication"
    )
    parser.add_argument(
        "--previous", help="previous Deploy commit for responsibility review"
    )
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    out = args.output.resolve()
    try:
        if out.exists():
            raise Refusal(
                "choose a new output directory; existing publications are retained"
            )
        root, handoff = render_release(repo, args.release, args.sources)
        artifacts = {"root.json": root, "handoff.json": encode(handoff)}
        if args.previous:
            old = previous_handoff(repo, args.previous, args.sources)
            artifacts["changes.json"] = encode(compare_inventories(old, handoff))
        with tempfile.TemporaryDirectory(dir=out.parent) as temp:
            bundle = Path(temp) / "bundle"
            bundle.mkdir()
            for filename, content in artifacts.items():
                (bundle / filename).write_text(content, encoding="utf-8")
            bundle.rename(out)
    except (
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        OSError,
        yaml.YAMLError,
    ) as exc:
        # Parsing errors can contain snippets of raw input. Publish only bounded diagnostics.
        detail = (
            str(exc)
            if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError)
            else "malformed release inputs or output path; review the selected source"
        )
        parser.exit(1, f"handoff refused: {detail}\n")


if __name__ == "__main__":
    main()
