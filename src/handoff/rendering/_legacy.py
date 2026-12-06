"""Execute only the installed, reviewed native-preparation renderer revision."""

import json
import re
import sys
from pathlib import Path
from typing import Any
import yaml
from handoff._validation import SourceRefusal as Refusal
from handoff.models import Record
from ._git import Sources, Tools, commit

Doc = dict[str, Any]


def native_checkout(
    revision: str, sources: Sources, scratch: Path, policy: Doc
) -> Path:
    if revision != policy["revision"]:
        raise Refusal(
            "review the native preparation renderer before selecting a new revision"
        )
    repo = sources.repository(policy["repository"])
    commit(sources.tools, repo, revision)
    root = Path(scratch) / "preparation"
    sources.tools.run(
        [
            "git",
            "clone",
            "--quiet",
            "--local",
            "--no-hardlinks",
            "--no-checkout",
            str(repo),
            str(root),
        ]
    )
    sources.tools.run(
        ["git", "-C", root, "remote", "set-url", "origin", policy["repository"]]
    )
    sources.tools.run(["git", "-C", root, "checkout", "--quiet", "--detach", revision])
    return root


def installer_root(selected: Doc, checkout: Path, tools: Tools, revision: str) -> Doc:
    # The reviewed installer defines all publishable fields and their values.
    # A new release may select a different immutable graph at the same locator.
    canonical = yaml.safe_load(
        tools.run(
            [
                sys.executable,
                "scripts/gitops.py",
                "render-checkout-root",
                "--named-checkout",
                "--revision",
                revision,
            ],
            cwd=checkout,
        )
    )
    try:
        revision = selected["spec"]["source"]["targetRevision"]
    except (KeyError, TypeError):
        raise Refusal("invalid installer root source") from None
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise Refusal("installer root must select a full immutable revision")
    canonical["spec"]["source"]["targetRevision"] = revision
    # JSON comparison distinguishes malformed numeric flags from booleans.
    if json.dumps(selected, sort_keys=True) != json.dumps(canonical, sort_keys=True):
        raise Refusal("installer root differs from its reviewed manual Application")
    if not isinstance(canonical, dict):
        raise Refusal("invalid installer root")
    return canonical


def preparation(
    revision: str, root: Path, tools: Tools, steps: list[str]
) -> list[Record]:
    records = []
    for step in steps:
        output = tools.run(
            [
                sys.executable,
                "scripts/gitops.py",
                "render-checkout-preparation",
                "--named-checkout",
                "--revision",
                revision,
                "--step",
                step,
            ],
            cwd=root,
        )
        stage = "preparation-inputs" if step == "configmaps" else "preparation"
        for obj in yaml.safe_load_all(output):
            records.append(
                Record(
                    "named-preparation",
                    revision,
                    stage,
                    obj["metadata"]["namespace"],
                    obj,
                )
            )
    return records
