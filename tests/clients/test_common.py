"""The shared session factory, and the pool size every batch strategy has to fit in."""

import importlib
import inspect
import pkgutil
from unittest.mock import MagicMock

import pytest
from requests.adapters import HTTPAdapter

import ossiq.clients
from ossiq.clients.batch import BatchStrategy
from ossiq.clients.common import get_user_agent, make_session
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
