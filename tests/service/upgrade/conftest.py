"""Fixtures shared by the upgrade session tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.service.upgrade.helpers import Project, make_project


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Project:
    return make_project(tmp_path, monkeypatch)
