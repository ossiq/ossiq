"""Fixtures shared by the prefetch tests."""

from unittest.mock import patch

import pytest

from ossiq.domain.diagnostics import SourceFetch


@pytest.fixture(autouse=True)
def no_repository_lookup():
    """Every scan asks changelog IQ for repository facts; no scan in this file may reach it for real."""
    with patch("ossiq.service.project.scan.fetch.prefetch_package_meta", return_value=SourceFetch({})):
        yield
