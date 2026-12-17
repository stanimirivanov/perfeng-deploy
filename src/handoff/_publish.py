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
    """Render, retain and verify a release before exposing the new output path.

    Args:
        repo: Deploy Git checkout containing the immutable selection.
        revision: Full Deploy commit identifier.
        sources: Directory containing the reviewed component Git histories.
        output: New destination directory on the same filesystem as its parent.
        environment: Caller environment from which the adapter selects tool PATH.
    Returns:
        SHA-256 descriptor digest for the new directory.
    Raises:
        Refused: The selection, derived handoff, or destination is invalid.
        OSError: An input or destination filesystem operation failed.
    """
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


def publish_oci(
    repo: Path,
    revision: str,
    sources: Path,
    output: Path,
    environment: Mapping[str, str],
) -> str:
    """Render the immutable selection once and publish its V2 OCI layout."""
    from .oci_release import build_layout

    return build_layout(render_release(repo, revision, sources, environment), output)
