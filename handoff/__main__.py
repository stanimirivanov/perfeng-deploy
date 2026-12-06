"""Publish a release-bound operator handoff. No cluster connection is used."""

import argparse
import json
import sys
import tempfile
from pathlib import Path

import yaml

from .bundle import encode, retain, verify
from .inventory import compare_inventories
from .render import (
    Refusal,
    commit,
    graph,
    installer_root,
    native_checkout,
    only,
    preparation,
    run,
)


def read_json(repo, revision, path):
    return json.loads(run(["git", "-C", repo, "show", f"{revision}:{path}"]))


def render_release(repo, revision, sources, directory):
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
        root = installer_root(selection["root"], checkout)
        records, applications = graph(selection, sources, scratch)
        native = preparation(selection["namedPreparation"], checkout)
    return retain(
        directory, root, selection, deliveries, revision, records, native, applications
    )


def inspect_bundle(mode, args):
    parser = argparse.ArgumentParser(prog=f"python -m handoff {mode}")
    parser.add_argument("directory", type=Path)
    parser.add_argument("digest")
    if mode == "compare":
        parser.add_argument("new_directory", type=Path)
        parser.add_argument("new_digest")
    options = parser.parse_args(args)
    old = verify(options.directory, options.digest, reproduce=mode == "verify")
    if mode == "compare":
        result = compare_inventories(
            old, verify(options.new_directory, options.new_digest, reproduce=False)
        )
    else:
        result = old
    sys.stdout.buffer.write(encode(result))


def main():
    if sys.argv[1:2] == ["acquire-stream"]:
        from .acquire import command

        return command(sys.argv[2:])
    if sys.argv[1:2] in (["verify"], ["compare"]):
        return inspect_bundle(sys.argv[1], sys.argv[2:])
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
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    out = args.output.resolve()
    if out.exists():
        raise Refusal(
            "choose a new output directory; existing publications are retained"
        )
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        bundle = Path(temp) / "bundle"
        bundle.mkdir()
        identity = render_release(repo, args.release, args.sources, bundle)
        verify(bundle, identity)
        bundle.rename(out)
    print(identity)


if __name__ == "__main__":
    try:
        main()
    except (
        ValueError,
        KeyError,
        TypeError,
        IndexError,
        OSError,
        yaml.YAMLError,
    ) as exc:
        detail = (
            str(exc)
            if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError)
            else "malformed release inputs or output path; review the selected source"
        )
        sys.exit(f"handoff refused: {detail}")
