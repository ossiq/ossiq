# pylint: disable=protected-access
"""
Tests for NpmBatchStrategy in ossiq.clients.client_npm module.
"""

from unittest.mock import MagicMock

from ossiq.clients.batch import ChunkResult
from ossiq.clients.client_npm import NpmBatchStrategy


def make_chunk_result(data: dict) -> ChunkResult:
    return ChunkResult(data=[data], success=True)


class TestPrepareItem:
    def test_returns_name_unchanged(self):
        """prepare_item is an identity — the name is used as the key in process_response."""
        strategy = NpmBatchStrategy(MagicMock())
        assert strategy.prepare_item("lodash") == "lodash"

    def test_scoped_package_name_unchanged(self):
        """Scoped NPM packages (@scope/name) pass through unchanged."""
        strategy = NpmBatchStrategy(MagicMock())
        assert strategy.prepare_item("@babel/core") == "@babel/core"


class TestConfig:
    def test_chunk_size_is_one(self):
        """Each package is fetched individually since NPM has no bulk endpoint."""
        strategy = NpmBatchStrategy(MagicMock())
        assert strategy.config.chunk_size == 1

    def test_has_multiple_workers(self):
        """Multiple workers enable parallel fetches."""
        strategy = NpmBatchStrategy(MagicMock())
        assert strategy.config.max_workers > 1


class TestPerformRequest:
    def test_gets_package_by_name(self):
        """perform_request issues a GET to {base_url}/{name}."""
        session = MagicMock()
        strategy = NpmBatchStrategy(session)

        strategy.perform_request(["lodash"])

        url = session.get.call_args[0][0]
        assert url == f"{strategy.base_url}/lodash"

    def test_scoped_package_url_escapes_the_slash_as_npm_does(self):
        session = MagicMock()
        strategy = NpmBatchStrategy(session)

        strategy.perform_request(["@babel/core"])

        url = session.get.call_args[0][0]
        assert url == f"{strategy.base_url}/@babel%2Fcore"

    def test_a_scope_with_its_own_registry_is_asked_there_and_the_rest_are_not(self):
        session = MagicMock()
        strategy = NpmBatchStrategy(session, "https://default.example", {"@acme": "https://acme.example/npm"})

        strategy.perform_request(["@acme/lib"])
        strategy.perform_request(["@babel/core"])
        strategy.perform_request(["lodash"])

        urls = [call.args[0] for call in session.get.call_args_list]
        assert urls == [
            "https://acme.example/npm/@acme%2Flib",
            "https://default.example/@babel%2Fcore",
            "https://default.example/lodash",
        ]

    def test_uses_configured_timeout(self):
        """perform_request uses the configured request_timeout."""
        session = MagicMock()
        strategy = NpmBatchStrategy(session)

        strategy.perform_request(["lodash"])

        assert session.get.call_args[1]["timeout"] == strategy.config.request_timeout


class TestProcessResponse:
    def test_maps_name_to_raw_json(self):
        """process_response returns {name: raw_registry_json}."""
        strategy = NpmBatchStrategy(MagicMock())
        raw = {"name": "lodash", "dist-tags": {"latest": "4.17.21"}}
        response = make_chunk_result(raw)

        result = strategy.process_response(["lodash"], response)

        assert result == {"lodash": raw}

    def test_key_is_source_item(self):
        """The key in the returned dict is the prepared item (package name)."""
        strategy = NpmBatchStrategy(MagicMock())
        raw = {"name": "@babel/core"}
        response = make_chunk_result(raw)

        result = strategy.process_response(["@babel/core"], response)

        assert "@babel/core" in result
