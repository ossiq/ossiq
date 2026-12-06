"""The factory hands each package manager the registry its own project config names, unless that is unsafe."""

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.adapters.package_managers.api import create_package_managers, with_project_registry
from ossiq.adapters.package_managers.npm.settings import npm_config_get
from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.exceptions import UnusableRegistryUrl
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

    def test_a_registry_with_credentials_in_its_url_is_followed_without_them(self, tmp_path):
        project = npm_project(tmp_path, "registry=http://user:pass@verdaccio:4873/\n")

        # The credential travels apart from the URL, so no secret reaches Settings or a log line.
        assert scoped(project).npm_registry_url == "http://verdaccio:4873"

    def test_a_registry_with_a_token_is_followed(self, tmp_path):
        project = npm_project(tmp_path, "registry=http://verdaccio:4873/\n//verdaccio:4873/:_authToken=secret\n")

        assert scoped(project).npm_registry_url == "http://verdaccio:4873"

    def test_the_token_comes_from_the_same_npmrc_by_prefix(self, tmp_path):
        project = npm_project(tmp_path, "registry=http://verdaccio:4873/\n//verdaccio:4873/:_authToken=secret\n")
        (manager,) = create_package_managers(project, Settings())

        credential = manager.registry_credentials()["//verdaccio:4873/"]

        assert credential.authorization == "Bearer secret"

    def test_a_registry_named_by_an_unset_variable_stops_the_scan(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MIRROR_URL", raising=False)
        project = npm_project(tmp_path, "registry=${MIRROR_URL}\n")

        with pytest.raises(UnusableRegistryUrl) as raised:
            scoped(project)

        assert (raised.value.line, raised.value.variable) == ("registry=${MIRROR_URL}", "MIRROR_URL")

    def test_an_explicit_registry_url_wins_over_an_unusable_one(self, tmp_path, monkeypatch):
        monkeypatch.delenv("MIRROR_URL", raising=False)
        project = npm_project(tmp_path, "registry=${MIRROR_URL}\n")

        assert scoped(project, Settings(npm_registry_url="http://mine.test")).npm_registry_url == "http://mine.test"

    def test_a_project_naming_no_registry_keeps_the_settings(self, tmp_path):
        project = npm_project(tmp_path, "min-release-age=7\n")
        settings = Settings()

        assert scoped(project, settings) is settings


def json_root(settings: Settings) -> str | None:
    return PackageRegistryApiPypi(settings).json_root_for("demo")


class TestUvProject:
    def test_derives_the_json_api_from_a_simple_url(self, tmp_path):
        result = scoped(uv_project(tmp_path, "http://pypi:8080/simple"))

        assert result.pypi_simple_url == "http://pypi:8080/simple"
        assert json_root(result) == "http://pypi:8080/pypi"

    def test_a_trailing_slash_is_dropped(self, tmp_path):
        assert json_root(scoped(uv_project(tmp_path, "http://pypi:8080/simple/"))) == "http://pypi:8080/pypi"

    def test_a_prefix_before_simple_is_kept(self, tmp_path):
        assert (
            json_root(scoped(uv_project(tmp_path, "https://mirror.test/api/simple"))) == "https://mirror.test/api/pypi"
        )

    def test_an_index_whose_json_api_cannot_be_derived_is_followed_without_one(self, tmp_path):
        # Never paired with pypi.org's JSON API: that would ask the public index about a private name.
        result = scoped(uv_project(tmp_path, "http://pypi:8080/root/pypi/+simple/"))

        assert result.pypi_simple_url == "http://pypi:8080/root/pypi/+simple"
        assert json_root(result) is None

    def test_credentials_in_the_url_are_dropped_from_the_settings_and_the_index_is_followed(self, tmp_path):
        result = scoped(uv_project(tmp_path, "https://__token__:s3cret@mirror.test/simple"))

        assert result.pypi_simple_url == "https://mirror.test/simple"
        assert json_root(result) == "https://mirror.test/pypi"
        assert "s3cret" not in result.model_dump_json()

    def test_an_explicit_json_url_wins_while_the_simple_url_is_followed(self, tmp_path):
        result = scoped(
            uv_project(tmp_path, "http://pypi:8080/simple"), Settings(pypi_json_url="http://json.test/pypi")
        )

        assert result.pypi_simple_url == "http://pypi:8080/simple"
        assert json_root(result) == "http://json.test/pypi"

    def test_a_file_index_stops_the_scan(self, tmp_path):
        # Scanning pypi.org instead would send it every name the project installs from its own index.
        with pytest.raises(UnusableRegistryUrl) as raised:
            scoped(uv_project(tmp_path, "file:///srv/wheels"))

        assert (raised.value.line, raised.value.variable) == ("index-url=file:///srv/wheels", None)


def test_pip_follows_the_index_url_pip_resolves(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.0.0\n")
    answer = subprocess.CompletedProcess([], 0, stdout=":env:.index-url='http://pypi:8080/simple'\n")

    with patch(PIP_PROBE, return_value=answer):
        result = scoped(str(tmp_path))

    assert json_root(result) == "http://pypi:8080/pypi"


def test_a_requirements_index_naming_an_unset_variable_stops_the_scan(tmp_path, monkeypatch):
    monkeypatch.delenv("ACME_HOST", raising=False)
    (tmp_path / "requirements.txt").write_text("--extra-index-url https://${ACME_HOST}/simple\nrequests==2.0.0\n")

    with patch(PIP_PROBE, return_value=subprocess.CompletedProcess([], 0, stdout="")):
        with pytest.raises(UnusableRegistryUrl) as raised:
            scoped(str(tmp_path))

    assert (raised.value.line, raised.value.variable) == ("extra-index-url=https://${ACME_HOST}/simple", "ACME_HOST")


class TestWithProjectRegistry:
    @pytest.mark.parametrize(
        ("url", "pins", "extras", "line"),
        [
            ("file:///srv/simple", None, (), "index-url=file:///srv/simple"),
            (None, {"acme-lib": "file:///srv/acme"}, (), "acme-lib index=file:///srv/acme"),
            (None, None, ["file:///srv/extra"], "extra-index-url=file:///srv/extra"),
        ],
    )
    def test_a_pypi_index_that_is_not_http_stops_the_scan(self, url, pins, extras, line):
        with pytest.raises(UnusableRegistryUrl) as raised:
            with_project_registry(Settings(), PYPI, url, pins, extras)

        assert raised.value.line == line

    def test_an_explicit_index_setting_wins_over_an_unusable_one(self):
        settings = Settings(pypi_simple_url="http://mine.test/simple")

        assert with_project_registry(settings, PYPI, "file:///srv/simple") is settings

    def test_a_login_naming_an_unset_variable_is_kept_for_the_refusal_to_name(self):
        result = with_project_registry(Settings(), PYPI, "https://ci:${ACME_PASSWORD}@acme.test/simple")

        assert result.pypi_simple_url == "https://acme.test/simple"

    def test_an_npm_registry_that_is_not_http_stops_the_scan_without_its_userinfo(self):
        with pytest.raises(UnusableRegistryUrl) as raised:
            with_project_registry(Settings(), NPM, "ftp://bob:secret@mirror.test/")

        assert (raised.value.line, raised.value.variable) == ("registry=ftp://mirror.test/", None)

    def test_an_npm_registry_with_an_unset_variable_in_its_host_stops_the_scan(self):
        with pytest.raises(UnusableRegistryUrl) as raised:
            with_project_registry(Settings(), NPM, "https://${MIRROR_HOST}/npm/")

        assert raised.value.variable == "MIRROR_HOST"

    def test_no_url_is_no_change(self):
        settings = Settings()

        assert with_project_registry(settings, PYPI, None) is settings

    def test_npm_scopes_are_adopted_with_userinfo_and_trailing_slash_dropped(self):
        scopes = {"@acme": "https://bob:pw@npm.pkg.github.com/", "@b": "http://b.test/npm"}

        result = with_project_registry(Settings(), NPM, None, scopes)

        assert result.npm_scoped_registries == {"@acme": "https://npm.pkg.github.com", "@b": "http://b.test/npm"}
        assert result.npm_registry_url == Settings().npm_registry_url

    def test_a_scope_that_is_not_http_stops_the_scan(self):
        # Falling back to the default registry would send @acme names to npmjs and the public services.
        scopes = {"@acme": "${ACME_REGISTRY}", "@b": "http://b.test/"}

        with pytest.raises(UnusableRegistryUrl) as raised:
            with_project_registry(Settings(), NPM, None, scopes)

        assert (raised.value.line, raised.value.variable) == ("@acme:registry=${ACME_REGISTRY}", "ACME_REGISTRY")

    def test_an_explicit_scope_setting_wins_over_an_unusable_scope(self):
        settings = Settings(npm_scoped_registries={"@acme": "http://mine.test"})

        assert with_project_registry(settings, NPM, None, {"@acme": "${ACME_REGISTRY}"}) is settings

    def test_scopes_are_followed_beside_the_default_registry(self):
        result = with_project_registry(Settings(), NPM, "http://mirror.test/", {"@acme": "http://acme.test/"})

        assert (result.npm_registry_url, result.npm_scoped_registries) == (
            "http://mirror.test",
            {"@acme": "http://acme.test"},
        )

    def test_scopes_an_explicit_setting_names_win(self):
        settings = Settings(npm_scoped_registries={"@acme": "http://mine.test"})

        assert with_project_registry(settings, NPM, None, {"@acme": "http://project.test/"}) is settings

    def test_pypi_pins_and_extra_indexes_are_followed_with_their_logins_dropped(self):
        result = with_project_registry(
            Settings(),
            PYPI,
            "http://mirror.test/simple",
            {"acme-lib": "http://u:secret@acme.test/simple/"},
            ["http://extra.test/simple"],
        )

        assert result.pypi_package_indexes == {"acme-lib": "http://acme.test/simple"}
        assert result.pypi_extra_index_urls == ["http://extra.test/simple"]
        assert "secret" not in result.model_dump_json()

    def test_pypi_pins_and_extras_an_explicit_setting_names_win(self):
        settings = Settings(pypi_package_indexes={"acme-lib": "http://mine.test/simple"}, pypi_extra_index_urls=[])

        result = with_project_registry(
            settings, PYPI, None, {"acme-lib": "http://project.test/simple"}, ["http://x/simple"]
        )

        assert result is settings

    def test_a_pypi_project_with_none_of_it_keeps_the_settings(self):
        settings = Settings()

        assert with_project_registry(settings, PYPI, None) is settings


class TestNpmProbeCache:
    def test_each_scan_asks_npm_again(self, tmp_path):
        probe = "ossiq.adapters.package_managers.npm.settings.subprocess.run"
        answer = subprocess.CompletedProcess([], 0, stdout="/old\n")
        with patch(probe, return_value=answer):
            assert npm_config_get(tmp_path, "globalconfig") == "/old"

        answer = subprocess.CompletedProcess([], 0, stdout="/new\n")
        with patch(probe, return_value=answer):
            assert npm_config_get(tmp_path, "globalconfig") == "/old"  # the same scan keeps its answer
            list(create_package_managers(str(tmp_path), Settings()))  # an empty tree: no manager, no probe
            assert npm_config_get(tmp_path, "globalconfig") == "/new"
