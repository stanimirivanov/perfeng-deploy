"""Ports for release source extraction and bounded text rendering tools."""

from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

__all__ = ["SourceStore", "ToolRunner", "Renderer"]


class ToolRunner(Protocol):
    """Run one reviewed executable with bounded time and an isolated environment."""

    def run(
        self,
        args: Sequence[str | Path],
        *,
        cwd: Path | None = None,
        input_text: str | None = None,
    ) -> str:
        """Return stdout on successful completion."""
        ...


class SourceStore(Protocol):
    """Materialize an immutable source into a new private directory."""

    def extract(self, source: dict[str, Any], directory: Path) -> None:
        """Extract only the selected Git tree."""
        ...


class Renderer(Protocol):
    """Render one Application source under an explicit destination and target."""

    def __call__(
        self, source: dict[str, Any], namespace: str, name: str, target: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Return the manifests in render order."""
        ...
