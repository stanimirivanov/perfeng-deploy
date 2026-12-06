"""Strict metadata decoding and named JSON encodings for retained release bytes."""

import json
import math
from enum import Enum
from typing import Any
from .errors import Code, Refused

__all__ = ["Encoding", "encode", "parse_json"]


class Encoding(Enum):
    """Retained V1 bytes and compact ASCII request bytes are distinct formats."""

    RETAINED_V1 = "retained-v1"
    COMPACT_ASCII = "compact-ascii"


def encode(value: object, profile: Encoding = Encoding.RETAINED_V1) -> bytes:
    """Encode deterministic JSON. V1 includes a final newline in its digest."""
    try:
        if profile is Encoding.COMPACT_ASCII:
            return json.dumps(
                value,
                separators=(",", ":"),
                sort_keys=True,
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
        if profile is not Encoding.RETAINED_V1:
            raise Refused("unsupported JSON encoding profile", code=Code.INPUT)
        return (
            json.dumps(
                value, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False
            )
            + "\n"
        ).encode()
    except Refused:
        raise
    except (ValueError, TypeError, RecursionError) as exc:
        raise Refused(
            "value cannot be encoded as release JSON", code=Code.JSON_SYNTAX
        ) from exc


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise Refused("non-finite JSON number", code=Code.JSON_NUMBER)
    return value


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise Refused("duplicate JSON field", code=Code.JSON_DUPLICATE)
        result[key] = value
    return result


def parse_json(raw: bytes) -> dict[str, Any]:
    """Decode a UTF-8 object and refuse ambiguous keys and non-finite numbers.

    Args:
        raw: External metadata bytes.
    Returns:
        A JSON object with unique names at every nesting level.
    Raises:
        Refused: The input has invalid encoding, syntax, shape or numbers.
    """
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_float=_finite,
            parse_constant=_finite,
        )
    except Refused:
        raise
    except (ValueError, RecursionError) as exc:
        raise Refused("invalid JSON metadata", code=Code.JSON_SYNTAX) from exc
    if not isinstance(value, dict):
        raise Refused("expected metadata object", code=Code.JSON_OBJECT)
    return value
