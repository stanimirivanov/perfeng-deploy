"""Stable refusal categories, safe operator diagnostics and remediation."""

from enum import StrEnum

__all__ = ["Code", "Refused", "catalog"]


class Code(StrEnum):
    """Machine-readable failure categories independent of diagnostic wording."""

    POLICY_TIME = "policy-freshness"
    HOST = "checkout-host"
    ACCESS = "checkout-access"
    IO = "input-output"
    INPUT = "invalid-input"
    JSON_SYNTAX = "invalid-json"
    JSON_OBJECT = "json-object-required"
    JSON_DUPLICATE = "duplicate-json-field"
    JSON_NUMBER = "non-finite-json-number"
    SOURCE = "render-source"
    REGISTRY = "registry-refused"
    BUNDLE = "bundle-integrity"
    INVENTORY = "inventory-refused"
    DEADLINE = "deadline-exceeded"
    MIGRATION_HOLD = "migration-hold"


def catalog() -> dict[Code, str]:
    """Return the operator action associated with each stable refusal code."""
    return {
        Code.POLICY_TIME: "Operations must renew the selected policy before retry.",
        Code.HOST: "Restore the stated host prerequisite and repeat preflight.",
        Code.ACCESS: "Infrastructure must check the enrolled target and scoped access.",
        Code.IO: "Verify source readability, the output path and transport availability.",
        Code.INPUT: "Check required fields and argument formats.",
        Code.JSON_SYNTAX: "Supply valid UTF-8 JSON.",
        Code.JSON_OBJECT: "Supply a JSON object at the top level.",
        Code.JSON_DUPLICATE: "Remove duplicate object keys.",
        Code.JSON_NUMBER: "Supply a finite JSON number.",
        Code.SOURCE: "Verify the selected immutable source and render tools.",
        Code.REGISTRY: "Verify the package, pull grant and approved descriptor.",
        Code.BUNDLE: "Obtain the complete approved bundle and verify its digest.",
        Code.INVENTORY: "Review the selected manifest and its delivery classification.",
        Code.DEADLINE: "Check connectivity and the encryptor before retrying.",
        Code.MIGRATION_HOLD: "Do not resubmit. Reconcile the original claim, Job audit and database effect with Infrastructure and Database.",
    }


class Refused(ValueError):
    """A safe diagnostic with a stable category and optional resource location."""

    default_code = Code.INPUT

    def __init__(
        self, message: str, *, code: Code | None = None, location: str | None = None
    ):
        """Attach a refusal category and a safe operator-visible location."""
        self.code = code or self.default_code
        self.location = location
        super().__init__(f"{location}: {message}" if location else message)
