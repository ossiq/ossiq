"""The shared session factory, and the pool size every batch strategy has to fit in."""

import importlib
import inspect
import pkgutil
from unittest.mock import MagicMock

import pytest
import requests
from requests.adapters import HTTPAdapter

import ossiq.clients
from ossiq.clients.batch import BatchStrategy
from ossiq.clients.common import PrefixAuth, credential_for, get_user_agent, make_session, nerf_dart
from ossiq.domain.common import RegistryCredential
from ossiq.settings import Settings


def test_a_session_keeps_the_pool_size_per_host_and_leaves_retries_to_batch_client():
    session = make_session(4)

    adapter = session.get_adapter("https://registry.npmjs.org/zod")
    assert isinstance(adapter, HTTPAdapter)

    assert adapter.poolmanager.connection_pool_kw["maxsize"] == 4
    assert adapter.max_retries.total == 0
    assert session.headers["User-Agent"] == get_user_agent()


def every_strategy() -> list[type[BatchStrategy]]:
    for module in pkgutil.iter_modules(ossiq.clients.__path__):
        importlib.import_module(f"ossiq.clients.{module.name}")
    found, pending = [], list(BatchStrategy.__subclasses__())
    while pending:
        strategy = pending.pop()
        pending.extend(strategy.__subclasses__())
        if strategy.__module__.startswith("ossiq.") and not inspect.isabstract(strategy):
            found.append(strategy)
    return sorted(found, key=lambda strategy: strategy.__qualname__)


@pytest.mark.parametrize("strategy", every_strategy(), ids=lambda strategy: strategy.__qualname__)
def test_every_strategy_fits_its_workers_in_the_default_pool(strategy: type[BatchStrategy]):
    # More workers than pooled connections and urllib3 opens and drops extra ones, with a warning each time.
    required = [p for p in inspect.signature(strategy).parameters.values() if p.default is p.empty]

    config = strategy(*(MagicMock() for _ in required)).config

    assert config.max_workers <= Settings().http_pool_size


def bearer(token: str) -> RegistryCredential:
    return RegistryCredential("test", f"Bearer {token}")


class TestNerfDart:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://npm.corp/", "//npm.corp"),
            ("https://npm.corp:8443/repo/npm-group/left-pad", "//npm.corp:8443/repo/npm-group/left-pad"),
            ("https://bob:secret@npm.corp/repo/?a=1#frag", "//npm.corp/repo"),
        ],
    )
    def test_drops_scheme_userinfo_query_and_trailing_slash(self, url, expected):
        assert nerf_dart(url) == expected


class TestCredentialFor:
    def test_the_longest_prefix_the_url_sits_under_wins(self):
        credentials = {"//npm.corp/": bearer("host"), "//npm.corp/repo/": bearer("repo")}

        assert credential_for("https://npm.corp/repo/left-pad", credentials) == bearer("repo")
        assert credential_for("https://npm.corp/other/left-pad", credentials) == bearer("host")

    def test_a_prefix_matches_on_a_path_boundary_only(self):
        assert credential_for("https://npm.corp/repository/x", {"//npm.corp/repo/": bearer("t")}) is None

    def test_the_port_is_part_of_the_host(self):
        assert credential_for("https://npm.corp:9000/x", {"//npm.corp/": bearer("t")}) is None

    def test_another_host_gets_none(self):
        assert credential_for("https://api.npmjs.org/downloads", {"//registry.npmjs.org/": bearer("t")}) is None


class TestPrefixAuth:
    def prepared(self, url: str, auth: PrefixAuth) -> requests.PreparedRequest:
        return requests.Session().prepare_request(requests.Request("GET", url, auth=auth))

    def test_a_matching_url_gets_the_header(self):
        auth = PrefixAuth({"//npm.corp/": bearer("tok")})

        assert self.prepared("https://npm.corp/left-pad", auth).headers["Authorization"] == "Bearer tok"

    def test_another_host_gets_no_header(self):
        auth = PrefixAuth({"//npm.corp/": bearer("tok")})

        assert "Authorization" not in self.prepared("https://api.npmjs.org/x", auth).headers

    def test_a_credential_with_no_header_sends_none(self):
        auth = PrefixAuth({"//npm.corp/": RegistryCredential("test", None, missing_variable="NPM_TOKEN")})

        assert "Authorization" not in self.prepared("https://npm.corp/x", auth).headers
