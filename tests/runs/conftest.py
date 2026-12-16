"""Recorded external boundaries for CI Run submission."""

import pytest
from stage_lab import StageLab


@pytest.fixture
def lab(tmp_path, monkeypatch):
    return StageLab(tmp_path, monkeypatch)
