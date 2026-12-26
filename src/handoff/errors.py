"""Stable refusal categories, safe operator diagnostics and remediation."""

from enum import StrEnum

__all__ = ["Code", "Refused", "catalog"]


class Code(StrEnum):
    """Machine-readable failure categories independent of diagnostic wording."""

    POLICY_TIME = "policy-freshness"
    HOST = "checkout-host"
    ACCESS = "checkout-access"
    FOUNDATION_INTERNAL = "foundation-internal"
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
    JOB_PENDING = "job-pending"
    JOB_INVALID = "job-invalid"
    JOB_FAILED = "job-failed"
    JOB_AUDIT = "job-audit"
    DATABASE_OBSERVATION = "database-observation"
    DATABASE_LOGIN = "database-login"
    MIGRATION_HOLD = "migration-hold"


def catalog() -> dict[Code, str]:
    """Return the operator action associated with each stable refusal code."""
    return {
        Code.POLICY_TIME: "Operations must renew the selected policy before retry.",
        Code.HOST: "Restore the stated host prerequisite and repeat preflight in a fresh shell.",
        Code.ACCESS: "Infrastructure must check the enrolled target and scoped access.",
        Code.FOUNDATION_INTERNAL: "Retain the session and original attempt. Contact Deploy before recovery and do not resubmit.",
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
        Code.JOB_PENDING: "Infrastructure must retain the claim, Job UID and audit. Wait for the original Job to finish, then repeat the same check. Do not resubmit.",
        Code.JOB_INVALID: "Infrastructure must reconcile the original Job UID, status and CREATE audit. Keep the claim sealed. Do not resubmit.",
        Code.JOB_FAILED: "Infrastructure and Database must retain the Job, logs, claim and audit and resolve any partial effects. Do not resubmit.",
        Code.JOB_AUDIT: "Infrastructure must retain the spent claim and Job UID, restore the signed CREATE audit witness and repeat the check. Do not resubmit.",
        Code.DATABASE_OBSERVATION: "Retain the session and original attempt. Database must reconcile the PostgreSQL observation before readback. Do not resubmit.",
        Code.DATABASE_LOGIN: "Database must retain the claim, Job UID and audit and reconcile TLS, login and privileges before readback. Do not resubmit.",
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
