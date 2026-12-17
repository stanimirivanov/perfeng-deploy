"""Names and typed wire shapes shared by publication and derivation."""

from dataclasses import dataclass
from typing import Any, NamedTuple, NotRequired, TypedDict

__all__ = ["Record", "Reference", "Requirement", "Inventory", "ReleaseInputs"]


class Record(NamedTuple):
    """A selected manifest together with its revision and effective destination."""

    application: str
    revision: str
    stage: str
    namespace: str
    manifest: dict[str, Any]


@dataclass(frozen=True, slots=True)
class Reference:
    """One external object requirement before namespace and stage resolution."""

    namespace: str | None
    kind: str
    name: str
    keys: tuple[str, ...]
    whole: bool
    optional: bool


class Requirement(TypedDict):
    """An operator obligation and the selected workloads that caused it."""

    namespace: str
    kind: str
    name: str
    consumers: list[dict[str, Any]]
    keys: list[str]
    wholeObject: bool
    optional: bool
    deadline: str
    stage: str
    role: str
    procedure: str
    source: NotRequired[str]
    producer: NotRequired[dict[str, Any]]
    producerStage: NotRequired[str]
    readiness: NotRequired[str]


class Inventory(TypedDict):
    """Serialized V1 handoff prior to attachment of Application provenance."""

    release: dict[str, Any]
    requirements: list[Requirement]
    applications: NotRequired[list[dict[str, Any]]]
    controllerReadiness: list[Requirement]


@dataclass(frozen=True, slots=True)
class ReleaseInputs:
    """Verified render inputs and selected members for one V1 publication."""

    root: dict[str, Any]
    selection: dict[str, Any]
    deliveries: dict[str, Any]
    revision: str
    graph: list[Record]
    native: list[Record]
    applications: list[dict[str, Any]]
