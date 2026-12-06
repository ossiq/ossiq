"""Shared test fixtures."""

import os
from pathlib import Path

import pytest
import requests_cache

import ossiq.settings
from ossiq.adapters.package_managers.npm.settings import npm_config_get
from ossiq.adapters.package_managers.pip.settings import pip_config_list


@pytest.fixture(scope="session")
def httpserver_listen_address() -> tuple[str, None]:
    """Bind the shared test HTTP server by IP so no test pays for resolving `localhost`.

    The server listens on IPv4 only, but on Windows `localhost` is tried as ::1 first and the refused
    attempt costs ~2s per connection, enough to outlast the timers that timing-sensitive tests set.
    """
    return "127.0.0.1", None


@pytest.fixture(autouse=True)
def uninstall_requests_cache():
    """Remove the global HTTP cache that any CLI invocation installs.

    Left installed, it outlives the test and replays a cached response to a later test that
    requests the same test-server URL.
    """
    yield
    requests_cache.uninstall_cache()


@pytest.fixture(autouse=True)
def clean_ossiq_env(monkeypatch):
    """Strip OSSIQ_* and GITHUB_TOKEN so Settings() never picks up the host environment.

    Also turns the GitHub login flow off: a scan without a token must never start a device-flow
    login (or touch the real keychain) from inside a test. Tests that exercise it opt back in.
    """
    for key in list(os.environ):
        if key.startswith("OSSIQ_"):
            monkeypatch.delenv(key)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    # The package managers' own registry settings: a developer's mirror must not steer a scan under test.
    for name in ("npm_config_registry", "NPM_CONFIG_REGISTRY", "UV_DEFAULT_INDEX", "UV_INDEX_URL", "PIP_INDEX_URL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OSSIQ_GITHUB_AUTH", "off")


@pytest.fixture(autouse=True)
def isolated_config_dir(tmp_path_factory, monkeypatch):
    """Point the config paths at a temp dir so no test reads or writes the developer's real ones.

    The dir is separate from each test's own `tmp_path`, which tests are free to list or assert empty.
    """
    home = tmp_path_factory.mktemp("ossiq-home")
    config_dir = home / ".config" / "ossiq"
    monkeypatch.setattr(ossiq.settings, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(ossiq.settings, "CONFIG_PATH", config_dir / "config")
    monkeypatch.setattr(ossiq.settings, "LEGACY_CONFIG_PATH", home / ".ossiq" / "config")


@pytest.fixture(scope="session")
def empty_config_dir(tmp_path_factory) -> Path:
    return tmp_path_factory.mktemp("empty-config")


@pytest.fixture(autouse=True)
def clean_uv_env(monkeypatch, empty_config_dir: Path):
    """Keep the host's uv settings out of every scan.

    Every uv project reads its release cutoff from the user's and the system's `uv.toml` too, so a
    developer's own `exclude-newer` would otherwise hold back releases in unrelated tests.
    """
    for key in ("UV_EXCLUDE_NEWER", "UV_CONFIG_FILE", "UV_NO_CONFIG"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(empty_config_dir))
    monkeypatch.setenv("XDG_CONFIG_DIRS", str(empty_config_dir))


@pytest.fixture(autouse=True)
def clean_npm_pip_env(monkeypatch, empty_config_dir: Path):
    """Keep the host's npm and pip release cutoffs out of every scan, as clean_uv_env does for uv's."""
    cutoff_keys = {
        "npm_config_min_release_age",
        "npm_config_before",
        "npm_config_min_release_age_exclude",
        # pnpm reads both prefixes.
        *(
            f"{prefix}_config_{name}"
            for prefix in ("npm", "pnpm")
            for name in ("minimum_release_age", "minimum_release_age_strict", "minimum_release_age_exclude")
        ),
    }
    for key in list(os.environ):
        # npm reads its variables in any case.
        if key.lower() in cutoff_keys or key == "PIP_UPLOADED_PRIOR_TO":
            monkeypatch.delenv(key)
    monkeypatch.setenv("npm_config_userconfig", str(empty_config_dir / "npmrc"))
    # Also spares every npm scan from asking npm where its global npmrc lives.
    monkeypatch.setenv("npm_config_globalconfig", str(empty_config_dir / "global-npmrc"))
    monkeypatch.setenv("PIP_CONFIG_FILE", os.devnull)
    # Tests stand in a different npm, so one test's answer must not reach the next.
    npm_config_get.cache_clear()
    pip_config_list.cache_clear()
