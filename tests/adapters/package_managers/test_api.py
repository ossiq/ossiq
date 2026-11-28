"""The factory hands each package manager the registry its own project config names, unless that is unsafe."""

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from ossiq.adapters.package_managers.api import create_package_managers, with_project_registry
from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.settings import Settings

NPM = ProjectPackagesRegistry.NPM
PYPI = ProjectPackagesRegistry.PYPI
PIP_PROBE = "ossiq.adapters.package_managers.pip.settings.subprocess.run"


@pytest.fixture(autouse=True)
def no_user_npm_config(tmp_path_factory, monkeypatch):
    absent = str(tmp_path_factory.mktemp("npm") / "absent")
    monkeypatch.setenv("npm_config_userconfig", absent)
    monkeypatch.setenv("npm_config_globalconfig", absent)


def npm_project(tmp_path: Path, npmrc: str) -> str:
    (tmp_path / "package.json").write_text('{"name": "p", "version": "1.0.0"}')
    (tmp_path / ".npmrc").write_text(npmrc)
    return str(tmp_path)


def uv_project(tmp_path: Path, index_url: str) -> str:
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "p"\nversion = "0.1.0"\n\n[[tool.uv.index]]\nurl = "{index_url}"\ndefault = true\n'
    )
    (tmp_path / "uv.lock").write_text("version = 1\n")
    return str(tmp_path)


def scoped(project: str, settings: Settings | None = None) -> Settings:
    (manager,) = create_package_managers(project, settings or Settings())
    return manager.settings


class TestNpmProject:
    def test_follows_the_registry_of_the_project_npmrc(self, tmp_path):
        project = npm_project(tmp_path, "registry=http://verdaccio:4873/\n")

        assert scoped(project).npm_registry_url == "http://verdaccio:4873"

    def test_an_explicit_setting_wins(self, tmp_path):
        project = npm_project(tmp_path, "registry=http://verdaccio:4873/\n")

        assert scoped(project, Settings(npm_registry_url="http://explicit.test")).npm_registry_url == (
            "http://explicit.test"
        )

    def test_an_explicit_environment_variable_wins(self, tmp_path, monkeypatch):
        monkeypatch.setenv("OSSIQ_NPM_REGISTRY_URL", "http://env.test")
        project = npm_project(tmp_path, "registry=http://verdaccio:4873/\n")

        assert scoped(project).npm_registry_url == "http://env.test"

    def test_a_registry_with_credentials_in_its_url_is_left_alone(self, tmp_path):
        project = npm_project(tmp_path, "registry=http://user:pass@verdaccio:4873/\n")

        assert scoped(project).npm_registry_url == Settings().npm_registry_url

    def test_a_registry_with_a_token_is_left_alone(self, tmp_path):
        project = npm_project(tmp_path, "registry=http://verdaccio:4873/\n//verdaccio:4873/:_authToken=secret\n")

        assert scoped(project).npm_registry_url == Settings().npm_registry_url

    def test_a_project_naming_no_registry_keeps_the_settings(self, tmp_path):
        project = npm_project(tmp_path, "min-release-age=7\n")
        settings = Settings()

        assert scoped(project, settings) is settings


class TestUvProject:
    def test_derives_the_json_api_from_a_simple_url(self, tmp_path):
        result = scoped(uv_project(tmp_path, "http://pypi:8080/simple"))

        assert result.pypi_simple_url == "http://pypi:8080/simple"
        assert result.pypi_json_url == "http://pypi:8080/pypi"

    def test_a_trailing_slash_is_dropped(self, tmp_path):
        assert scoped(uv_project(tmp_path, "http://pypi:8080/simple/")).pypi_json_url == "http://pypi:8080/pypi"

    def test_a_prefix_before_simple_is_kept(self, tmp_path):
        result = scoped(uv_project(tmp_path, "https://mirror.test/api/simple"))

        assert result.pypi_json_url == "https://mirror.test/api/pypi"

    def test_an_index_whose_json_api_cannot_be_derived_changes_nothing(self, tmp_path):
        settings = Settings()

        assert scoped(uv_project(tmp_path, "http://pypi:8080/root/pypi/+simple/"), settings) is settings

    def test_credentials_in_the_url_change_nothing(self, tmp_path):
        settings = Settings()

        assert scoped(uv_project(tmp_path, "https://user:pass@mirror.test/simple"), settings) is settings

    def test_an_explicit_json_url_wins_while_the_simple_url_is_followed(self, tmp_path):
        result = scoped(
            uv_project(tmp_path, "http://pypi:8080/simple"), Settings(pypi_json_url="http://json.test/pypi")
        )

        assert result.pypi_simple_url == "http://pypi:8080/simple"
        assert result.pypi_json_url == "http://json.test/pypi"


def test_pip_follows_the_index_url_pip_resolves(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n")
    answer = subprocess.CompletedProcess([], 0, stdout=":env:.index-url='http://pypi:8080/simple'\n")

    with patch(PIP_PROBE, return_value=answer):
        result = scoped(str(tmp_path))

    assert result.pypi_json_url == "http://pypi:8080/pypi"


class TestWithProjectRegistry:
    def test_a_url_that_is_not_http_is_left_alone(self):
        settings = Settings()

        assert with_project_registry(settings, NPM, "${NPM_REGISTRY}") is settings
        assert with_project_registry(settings, PYPI, "file:///srv/simple") is settings

    def test_no_url_is_no_change(self):
        settings = Settings()

        assert with_project_registry(settings, PYPI, None) is settings
