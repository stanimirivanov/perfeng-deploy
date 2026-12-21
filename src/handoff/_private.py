"""Create short-lived connection material inside the caller's private directory."""

import os
from pathlib import Path


def write_private(path: Path, data: bytes) -> None:
    """Create an owner-only file without opening or replacing an existing entry."""
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
