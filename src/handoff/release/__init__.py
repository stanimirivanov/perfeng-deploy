"""Retain or inspect release data without access to Git or a registry."""

from ._bundle import compare, retain, verify

__all__ = ["compare", "retain", "verify"]
