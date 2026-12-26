"""Keeps the package deep-dive tests off changelog IQ."""

from unittest.mock import patch

import pytest

from ossiq.domain.diagnostics import SourceFetch


@pytest.fixture(autouse=True)
def no_maintenance_verdicts(monkeypatch):
    """Keep every test here off changelog IQ; one that needs a verdict patches it over this."""
    monkeypatch.setattr("ossiq.service.package.prospective.prefetch_remote_maintenance", lambda *args: SourceFetch({}))


@pytest.fixture(autouse=True)
def no_similarity_lookup():
    """Keep every test off changelog IQ; the look-alike tests below supply an answer."""
    with patch("ossiq.service.package.prospective.fetch_package_batch", return_value=SourceFetch({})) as fetch:
        yield fetch
