"""Fail closed with a safe diagnostic at the checkout boundary."""

from handoff.errors import Code, Refused


def need(condition: object, diagnostic: str, *, code: Code = Code.HOST) -> None:
    """Reject unmet prerequisites without echoing private inputs."""
    if not condition:
        raise Refused(diagnostic, code=code)


def access(condition: object, message: str) -> None:
    """Identify failures in the enrolled access contract."""
    need(condition, message, code=Code.ACCESS)
