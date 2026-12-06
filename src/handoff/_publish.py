"""Publish a verified V1 directory through one atomic filesystem transition."""

import tempfile
from collections.abc import Mapping
from pathlib import Path
from .errors import Refused
from .release import retain, verify
from .rendering import render_release


def publish(
    repo: Path,
    revision: str,
    sources: Path,
    output: Path,
    environment: Mapping[str, str],
) -> str:
    """Render, retain and verify a release before exposing the new output path."""
    out = output.resolve()
    if out.exists():
        raise Refused(
            "choose a new output directory; existing publications are retained"
        )
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        bundle = Path(temp) / "bundle"
        bundle.mkdir()
        identity = retain(bundle, render_release(repo, revision, sources, environment))
        verify(bundle, identity)
        bundle.rename(out)
    return identity
