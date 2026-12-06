"""Validation shared by release and transport adapters."""

from typing import Any
from .errors import Code, Refused


class SourceRefusal(Refused):
    """The selected Git or Kubernetes input cannot be rendered safely."""

    default_code = Code.SOURCE


class InventoryRefusal(Refused):
    """Manifest coverage or an input delivery classification is incomplete."""

    default_code = Code.INVENTORY


class BundleRefusal(Refused):
    """Retained release content fails the descriptor contract."""

    default_code = Code.BUNDLE


def require(condition: object, reason: str) -> None:
    if not condition:
        raise Refused(reason, code=Code.REGISTRY)


def only(mapping: Any, allowed: set[str], label: str) -> None:
    if not isinstance(mapping, dict) or set(mapping) - allowed:
        raise SourceRefusal(f"unsupported {label}; review its render semantics")
