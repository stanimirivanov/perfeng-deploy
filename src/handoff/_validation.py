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


def require_access(condition: object, reason: str) -> None:
    """Hold an unverified target or credential operation without suggesting a registry retry."""
    if not condition:
        raise Refused(reason, code=Code.ACCESS)


def require(condition: object, reason: str) -> None:
    if not condition:
        raise Refused(reason, code=Code.REGISTRY)


def only(mapping: Any, allowed: set[str], label: str) -> None:
    if not isinstance(mapping, dict) or set(mapping) - allowed:
        raise SourceRefusal(f"unsupported {label}; review its render semantics")


def mapping(value: object, field: str) -> dict[str, Any]:
    """Require an external object without echoing its contents in diagnostics."""
    if not isinstance(value, dict):
        raise Refused(f"expected object for {field}")
    return value


def objects(value: object, field: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise Refused(f"expected objects for {field}")
    return value


def strings(value: object, field: str) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item for item in value
    ):
        raise Refused(f"expected names for {field}")
    return value


def required_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise Refused(f"expected a value for {field}")
    return value
