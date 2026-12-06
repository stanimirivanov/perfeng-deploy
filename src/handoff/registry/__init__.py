"""Read authorized, digest-addressed objects from the installed GHCR policy."""

from ._transport import Registry, Response, header, reference

__all__ = ["Registry", "Response", "header", "reference"]
