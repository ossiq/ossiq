"""Tests for Settings loading: config file, env vars, and CLI precedence."""

from pathlib import Path

import pytest
import requests
from rich.text import Text
from typer.testing import CliRunner

import ossiq.settings
from ossiq.adapters.api_epss import EpssApiFirstOrg
from ossiq.adapters.api_npm import PackageRegistryApiNpm
from ossiq.adapters.api_osv import CveApiOsv
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.cli import app
from ossiq.clients.client_changelogiq import API_URL as CHANGELOGIQ_API
from ossiq.clients.client_epss import EpssBatchStrategy
from ossiq.clients.client_npm import NpmBatchStrategy
from ossiq.clients.client_osv import OsvBatchStrategy
from ossiq.clients.client_pypi import PYPI_REGISTRY, PypiSimpleIndexBatchStrategy
from ossiq.domain.exceptions import InvalidConfiguration
from ossiq.settings import Settings, default_config_dir

runner = CliRunner()


@pytest.fixture
def legacy_config() -> Path:
    """The legacy ~/.ossiq/config location (redirected to a temp dir by the autouse fixture)."""
    path = ossiq.settings.LEGACY_CONFIG_PATH
    path.parent.mkdir(parents=True)
    return path


@pytest.fixture
def new_config() -> Path:
    """The new config file location (redirected to a temp dir by the autouse fixture)."""
    path = ossiq.settings.CONFIG_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@pytest.fixture
def config_file(tmp_path) -> Path:
    path = tmp_path / "config"
    path.write_text("# comment\n\nOSSIQ_GITHUB_TOKEN=ghp_from_an_old_config\nOSSIQ_COOLDOWN_PERIOD=14\n")
    return path


def test_load_reads_config_file_and_ignores_a_key_that_no_longer_exists(config_file):
    settings = Settings.load(config_file)
    assert not hasattr(settings, "github_token")
    assert settings.cooldown_period == 14


def test_env_var_overrides_config_file(config_file, monkeypatch):
    monkeypatch.setenv("OSSIQ_COOLDOWN_PERIOD", "3")
    settings = Settings.load(config_file)
    assert settings.cooldown_period == 3


def test_load_with_missing_default_file_uses_defaults(tmp_path, monkeypatch):
    monkeypatch.setattr(ossiq.settings, "CONFIG_PATH", tmp_path / "absent")
    settings = Settings.load()
    assert settings.cooldown_period == 7


def test_env_var_works_without_config_file(tmp_path, monkeypatch):
    monkeypatch.setattr(ossiq.settings, "CONFIG_PATH", tmp_path / "absent")
    monkeypatch.setenv("OSSIQ_COOLDOWN_PERIOD", "11")
    assert Settings.load().cooldown_period == 11


def test_load_creates_config_dir_if_missing(tmp_path, monkeypatch):
    config_path = tmp_path / "newdir" / "config"
    monkeypatch.setattr(ossiq.settings, "CONFIG_PATH", config_path)
    Settings.load()
    assert config_path.parent.exists()


def test_cache_destination_defaults_under_config_dir():
    assert Settings().cache_destination == str(ossiq.settings.CONFIG_PATH.parent / "cache.sqlite3")


def test_cli_config_option_reaches_settings(config_file):
    result = runner.invoke(app, ["--no-cache", "--config", str(config_file), "--verbose", "help"])
    assert result.exit_code == 0
    assert "cooldown_period: 14" in result.output


def test_cli_config_value_not_clobbered_by_typer_defaults(tmp_path):
    # Regression: typer defaults used to silently override config-file values (e.g. cache_ttl)
    path = tmp_path / "config"
    path.write_text("OSSIQ_CACHE_TTL=48\n")
    result = runner.invoke(app, ["--no-cache", "--config", str(path), "--verbose", "help"])
    assert result.exit_code == 0
    assert "cache_ttl: 48" in result.output


def test_cli_flag_overrides_config_file(config_file):
    result = runner.invoke(
        app, ["--no-cache", "--config", str(config_file), "--cooldown-period", "1", "--verbose", "help"]
    )
    assert result.exit_code == 0
    # Anchored on the setting: the output also holds a temp path, whose digits can contain "14".
    assert "cooldown_period: 1" in result.output
    assert "cooldown_period: 14" not in result.output


def test_cli_rejects_missing_config_file():
    result = runner.invoke(app, ["--no-cache", "--config", "/nonexistent/ossiq-config", "help"])
    assert result.exit_code == 2


def test_cli_reads_legacy_config_by_default(legacy_config):
    legacy_config.write_text("OSSIQ_COOLDOWN_PERIOD=37\n")
    result = runner.invoke(app, ["--no-cache", "--verbose", "help"])
    assert result.exit_code == 0
    assert "37" in result.output


def test_default_config_dir_follows_xdg_config_home(tmp_path):
    environ = {"XDG_CONFIG_HOME": str(tmp_path / "xdg")}
    assert default_config_dir(environ, tmp_path / "home") == tmp_path / "xdg" / "ossiq"


@pytest.mark.parametrize("environ", [{}, {"XDG_CONFIG_HOME": ""}, {"XDG_CONFIG_HOME": "relative/dir"}])
def test_default_config_dir_falls_back_to_home_dot_config(environ, tmp_path):
    assert default_config_dir(environ, tmp_path) == tmp_path / ".config" / "ossiq"


def test_legacy_config_alone_still_works(legacy_config):
    legacy_config.write_text("OSSIQ_COOLDOWN_PERIOD=21\n")
    assert Settings.load().cooldown_period == 21


def test_new_config_beats_legacy_key_by_key(legacy_config, new_config):
    legacy_config.write_text("OSSIQ_COOLDOWN_PERIOD=10\nOSSIQ_CACHE_TTL=5\n")
    new_config.write_text("OSSIQ_COOLDOWN_PERIOD=20\n")
    settings = Settings.load()
    assert settings.cooldown_period == 20
    assert settings.cache_ttl == 5  # a key only the legacy file sets still comes through


def test_env_var_beats_both_config_files(legacy_config, new_config, monkeypatch):
    legacy_config.write_text("OSSIQ_COOLDOWN_PERIOD=10\n")
    new_config.write_text("OSSIQ_COOLDOWN_PERIOD=20\n")
    monkeypatch.setenv("OSSIQ_COOLDOWN_PERIOD", "3")
    assert Settings.load().cooldown_period == 3


def test_load_with_neither_config_file_creates_only_the_new_dir():
    assert Settings.load().cooldown_period == 7
    assert ossiq.settings.CONFIG_PATH.parent.is_dir()
    assert not ossiq.settings.LEGACY_CONFIG_PATH.parent.exists()


def test_load_never_writes_to_the_legacy_config(legacy_config):
    legacy_config.write_text("OSSIQ_COOLDOWN_PERIOD=10\n")
    before = legacy_config.read_bytes()
    Settings.load()
    assert legacy_config.read_bytes() == before


def test_explicit_config_file_replaces_both_default_files(legacy_config, new_config, tmp_path):
    legacy_config.write_text("OSSIQ_CACHE_TTL=5\n")
    new_config.write_text("OSSIQ_COOLDOWN_PERIOD=20\n")
    explicit = tmp_path / "explicit"
    explicit.write_text("OSSIQ_HTTP_POOL_SIZE=99\n")
    settings = Settings.load(explicit)
    assert settings.http_pool_size == 99
    assert settings.cache_ttl == 24
    assert settings.cooldown_period == 7


def test_bare_settings_reads_neither_config_file(legacy_config, new_config):
    legacy_config.write_text("OSSIQ_COOLDOWN_PERIOD=10\n")
    new_config.write_text("OSSIQ_COOLDOWN_PERIOD=20\n")
    assert Settings().cooldown_period == 7


def test_cache_destination_follows_config_path(tmp_path, monkeypatch):
    monkeypatch.setattr(ossiq.settings, "CONFIG_PATH", tmp_path / "elsewhere" / "config")
    assert Settings().cache_destination == str(tmp_path / "elsewhere" / "cache.sqlite3")


def test_endpoint_defaults_match_the_clients_own_defaults():
    session = requests.Session()
    settings = Settings()

    assert settings.npm_registry_url == NpmBatchStrategy(session).base_url
    assert settings.pypi_json_url == PYPI_REGISTRY
    assert settings.pypi_simple_url == PypiSimpleIndexBatchStrategy(session).base_url
    assert settings.osv_api_url == OsvBatchStrategy(session).base_url
    assert settings.epss_api_url == EpssBatchStrategy(session).base_url
    assert settings.changelogiq_api_url == CHANGELOGIQ_API


def test_endpoint_env_vars_reach_the_adapters(monkeypatch):
    for name, url in {
        "NPM_REGISTRY_URL": "http://npm.test",
        "PYPI_JSON_URL": "http://pypi.test/pypi",
        "PYPI_SIMPLE_URL": "http://pypi.test/simple",
        "OSV_API_URL": "http://osv.test/v1",
        "EPSS_API_URL": "http://epss.test/epss",
    }.items():
        monkeypatch.setenv(f"OSSIQ_{name}", url)
    settings = Settings()

    assert PackageRegistryApiNpm(settings)._strategy.base_url == "http://npm.test"
    pypi = PackageRegistryApiPypi(settings)
    assert settings.pypi_json_url == "http://pypi.test/pypi"
    index = pypi._index_batch_client.strategy
    assert isinstance(index, PypiSimpleIndexBatchStrategy)
    assert index.base_url == "http://pypi.test/simple"
    assert CveApiOsv(settings)._strategy.base_url == "http://osv.test/v1"
    assert EpssApiFirstOrg(settings)._strategy.base_url == "http://epss.test/epss"


class TestInvalidConfiguration:
    """A mistyped setting is a message with a fix, not a stack trace - above all for a safety policy."""

    def test_a_bad_value_names_the_variable_and_what_is_allowed(self, monkeypatch):
        monkeypatch.setenv("OSSIQ_SKIP_PYPI_ENRICHMENT", "sometimes")

        with pytest.raises(InvalidConfiguration) as error:
            Settings.load()

        assert "OSSIQ_SKIP_PYPI_ENRICHMENT" in str(error.value)
        assert "valid boolean" in str(error.value)

    def test_the_offending_value_is_never_echoed(self, monkeypatch):
        monkeypatch.setenv("OSSIQ_SKIP_PYPI_ENRICHMENT", "hunter2-secret")

        with pytest.raises(InvalidConfiguration) as error:
            Settings.load()

        assert "hunter2-secret" not in str(error.value)

    def test_every_bad_setting_is_reported_at_once(self, monkeypatch):
        monkeypatch.setenv("OSSIQ_SKIP_PYPI_ENRICHMENT", "never")
        monkeypatch.setenv("OSSIQ_COOLDOWN_PERIOD", "soon")

        with pytest.raises(InvalidConfiguration) as error:
            Settings.load()

        assert "OSSIQ_SKIP_PYPI_ENRICHMENT" in str(error.value) and "OSSIQ_COOLDOWN_PERIOD" in str(error.value)

    def test_a_bad_value_in_the_config_file_is_reported_the_same_way(self, tmp_path):
        path = tmp_path / "config"
        path.write_text("OSSIQ_COOLDOWN_PERIOD=soon\n")

        with pytest.raises(InvalidConfiguration, match="OSSIQ_COOLDOWN_PERIOD"):
            Settings.load(path)

    def test_the_cli_shows_the_panel_and_exits_with_an_error(self, monkeypatch):
        monkeypatch.setenv("OSSIQ_SKIP_PYPI_ENRICHMENT", "sometimes")

        result = runner.invoke(app, ["status", "."])

        assert result.exit_code == 1
        assert "Invalid Configuration" in result.output
        assert "OSSIQ_SKIP_PYPI_ENRICHMENT" in result.output
        assert "Traceback" not in result.output


def test_the_http_pool_size_defaults_to_16():
    assert Settings().http_pool_size == 16


def test_cli_flag_sets_the_http_pool_size():
    result = runner.invoke(app, ["--no-cache", "--http-pool-size", "4", "--verbose", "help"])

    assert result.exit_code == 0
    assert "http_pool_size: 4" in result.output


def test_an_http_pool_size_below_one_is_refused():
    result = runner.invoke(app, ["--no-cache", "--http-pool-size", "0", "help"])

    assert result.exit_code != 0
    # Rich colors the error under CI (GITHUB_ACTIONS) and splits the option name across ANSI codes.
    assert "--http-pool-size" in Text.from_ansi(result.output).plain
