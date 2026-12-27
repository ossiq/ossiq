"""Tests for unit_of_work/project_sources.py — ignore_packages normalization."""

import shutil
from datetime import date, timedelta
from pathlib import Path

import pytest
from requests.adapters import HTTPAdapter

from ossiq.domain.common import CapReach, ProjectPackagesRegistry
from ossiq.domain.exceptions import InvalidPolicyFile, UnknownProjectPackageManager
from ossiq.domain.policy import Policy
from ossiq.domain.provenance import TrustTier
from ossiq.settings import Settings
from ossiq.sources.project_sources import ProjectSources
from ossiq.strategy.overrides import StrategyPlan
from ossiq.strategy.pyramid import UpdateStrategy

PEP621_NO_LOCKFILE_TESTDATA = Path(__file__).parents[2] / "testdata" / "pypi" / "pep621-no-lockfile"


class TestProjectSourcesIgnorePackages:
    """ignore_packages is normalized to canonical form at construction time."""

    def make_sources(self, ignore_packages: tuple[str, ...]) -> ProjectSources:
        # A real Settings, not a mock: the API clients read cutoff_date when they are constructed.
        return ProjectSources(
            settings=Settings(),
            project_path="/tmp/fake",
            ignore_packages=ignore_packages,
        )

    def test_empty_ignore_packages_stays_empty(self):
        sources = self.make_sources(())
        assert sources.ignore_packages == ()

    def test_already_canonical_name_is_unchanged(self):
        sources = self.make_sources(("requests",))
        assert sources.ignore_packages == ("requests",)

    def test_uppercase_name_is_lowercased(self):
        sources = self.make_sources(("Requests",))
        assert sources.ignore_packages == ("requests",)

    def test_underscores_normalized_to_dashes(self):
        sources = self.make_sources(("my_package",))
        assert sources.ignore_packages == ("my-package",)

    def test_mixed_separators_normalized(self):
        sources = self.make_sources(("My_Mixed.Package",))
        assert sources.ignore_packages == ("my-mixed-package",)

    def test_multiple_packages_all_normalized(self):
        sources = self.make_sources(("Sphinx", "requests_toolbelt", "urllib3"))
        assert set(sources.ignore_packages) == {"sphinx", "requests-toolbelt", "urllib3"}


def test_prerelease_flag_and_cutting_edge_override_both_name_packages():
    sources = ProjectSources(
        settings=Settings(),
        project_path="/tmp/fake",
        allow_prerelease_packages=("a",),
        strategy=StrategyPlan(default=UpdateStrategy.STANDARD, overrides={"b": UpdateStrategy.CUTTING_EDGE}),
    )

    assert [sources.prereleases.allowed(name) for name in ("a", "b", "c")] == [True, True, False]


class TestProjectSourcesPep621Detection:
    """A fresh uv init-style project (pyproject.toml with [project].dependencies, no lockfile)
    used to fail with UnknownProjectPackageManager - see PLAN.md item #17 / api_pep621.py."""

    def test_enter_succeeds_instead_of_raising_unknown_package_manager(self):
        sources = ProjectSources(settings=Settings(), project_path=str(PEP621_NO_LOCKFILE_TESTDATA))
        with sources:
            assert sources.packages_manager.package_manager_type.name == "pep621"

    def test_poetry_only_manifest_still_fails_cleanly_naming_inspected_files(self, tmp_path):
        """A Poetry-only pyproject.toml (no [project] table) is explicitly out of scope for the
        PEP 621 adapter and must keep failing - but with a message naming what was inspected,
        not silently miscategorized as PEP 621."""
        (tmp_path / "pyproject.toml").write_text(
            '[tool.poetry]\nname = "demo"\nversion = "0.1.0"\n\n'
            '[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "^2.31.0"\n'
        )
        sources = ProjectSources(settings=Settings(), project_path=str(tmp_path))
        with pytest.raises(UnknownProjectPackageManager) as exc_info:
            with sources:
                pass
        hint = exc_info.value.hint
        assert hint is not None
        assert "pyproject.toml" in hint
        assert "requirements.txt" in hint


MIXED_TESTDATA = Path(__file__).parents[2] / "testdata" / "mixed"


class TestProjectSourcesWarnings:
    """Architecture rule 3: lower layers return diagnostics, they never print. __enter__ used to
    call ui.system.show_warning directly, which reached stderr even for the JSON front doors."""

    def test_multiple_registries_collects_a_warning_instead_of_printing(self):
        sources = ProjectSources(settings=Settings(), project_path=str(MIXED_TESTDATA))
        with sources:
            pass

        assert len(sources.warnings) == 1
        assert "multiple registry types" in sources.warnings[0]

    def test_narrowed_registry_is_not_ambiguous(self):
        sources = ProjectSources(
            settings=Settings(),
            project_path=str(MIXED_TESTDATA),
            narrow_package_registry=ProjectPackagesRegistry.PYPI,
        )
        with sources:
            pass

        assert sources.warnings == []

    def test_single_registry_project_warns_about_nothing(self):
        sources = ProjectSources(settings=Settings(), project_path=str(PEP621_NO_LOCKFILE_TESTDATA))
        with sources:
            pass

        assert sources.warnings == []


class TestProjectSourcesPolicyFile:
    """The project's .ossiq.yaml reaches the scan through the sources, and the cooldown keeps its order."""

    @pytest.fixture
    def project(self, tmp_path) -> Path:
        path = tmp_path / "project"
        shutil.copytree(PEP621_NO_LOCKFILE_TESTDATA, path)
        return path

    def write_policy(self, project: Path, body: str) -> None:
        (project / ".ossiq.yaml").write_text(f"version: 1\npolicy:\n{body}", encoding="utf-8")

    def test_without_a_file_there_is_no_policy(self, project):
        sources = ProjectSources(settings=Settings(), project_path=str(project))
        with sources:
            assert sources.policy == Policy()
            assert sources.settings.cooldown_period == Settings().cooldown_period

    def test_the_file_sets_the_policy_and_the_cooldown(self, project):
        self.write_policy(project, "  cooldown:\n    days: 14\n  build:\n    minimum: provenance\n")

        sources = ProjectSources(settings=Settings(), project_path=str(project))
        with sources:
            assert sources.policy.min_build is TrustTier.PROVENANCE
            assert sources.settings.cooldown_period == 14

    def test_a_file_without_a_cooldown_leaves_the_machines_setting(self, project):
        self.write_policy(project, "  build:\n    minimum: provenance\n")

        sources = ProjectSources(settings=Settings(cooldown_period=3), project_path=str(project))
        with sources:
            assert sources.settings.cooldown_period == 3

    def test_a_setting_beats_the_file(self, project):
        self.write_policy(project, "  cooldown:\n    days: 14\n")

        sources = ProjectSources(settings=Settings(cooldown_period=3), project_path=str(project))
        with sources:
            assert sources.settings.cooldown_period == 3

    def test_the_environment_beats_the_file(self, project, monkeypatch):
        self.write_policy(project, "  cooldown:\n    days: 14\n")
        monkeypatch.setenv("OSSIQ_COOLDOWN_PERIOD", "5")

        sources = ProjectSources(settings=Settings(), project_path=str(project))
        with sources:
            assert sources.settings.cooldown_period == 5

    def test_a_flag_beats_the_file_even_when_it_asks_for_zero(self, project):
        self.write_policy(project, "  cooldown:\n    days: 14\n")
        settings = Settings().model_copy(update={"cooldown_period": 0})

        sources = ProjectSources(settings=settings, project_path=str(project))
        with sources:
            assert sources.settings.cooldown_period == 0

    def test_the_files_pool_size_reaches_the_clients_sessions(self, project):
        (project / ".ossiq.yaml").write_text("version: 1\nhttp:\n  pool-size: 4\n", encoding="utf-8")

        sources = ProjectSources(settings=Settings(), project_path=str(project))
        with sources:
            assert sources.settings.http_pool_size == 4
            adapter = sources.cve_database.session.get_adapter("https://api.osv.dev")
            assert isinstance(adapter, HTTPAdapter)
            assert adapter.poolmanager.connection_pool_kw["maxsize"] == 4

    @pytest.mark.parametrize(
        "manifest, content, config, expected",
        [
            ("requirements.txt", "idna==3.4\n", "", CapReach.VERSION),  # no lockfile to hold the version picked
            ("requirements.txt", "idna==3.4\n", "upgrade:\n  raise-caps-to: line\n", CapReach.LINE),
            ("package.json", '{"name": "app"}', "", CapReach.LINE),
            ("package.json", '{"name": "app"}', "upgrade:\n  raise-caps-to: major\n", CapReach.MAJOR),
        ],
    )
    def test_the_file_beats_how_far_the_package_manager_raises_a_cap(
        self, tmp_path, manifest, content, config, expected
    ):
        (tmp_path / ".git").mkdir()
        (tmp_path / manifest).write_text(content, encoding="utf-8")
        (tmp_path / ".ossiq.yaml").write_text(f"version: 1\n{config}", encoding="utf-8")

        sources = ProjectSources(settings=Settings(), project_path=str(tmp_path))
        with sources:
            assert sources.cap_reach is expected

    def test_a_setting_beats_the_files_pool_size(self, project):
        (project / ".ossiq.yaml").write_text("version: 1\nhttp:\n  pool-size: 4\n", encoding="utf-8")

        sources = ProjectSources(settings=Settings(http_pool_size=32), project_path=str(project))
        with sources:
            assert sources.settings.http_pool_size == 32

    def test_an_expired_exception_is_a_warning_on_the_sources(self, project):
        yesterday = date.today() - timedelta(days=1)
        self.write_policy(
            project, f"  exceptions:\n    - package: left-pad\n      reason: old\n      expires: {yesterday}\n"
        )

        sources = ProjectSources(settings=Settings(), project_path=str(project))
        with sources:
            assert sources.policy.exceptions == ()
            assert "left-pad" in sources.warnings[0]

    def test_a_broken_file_stops_the_scan_before_anything_is_read(self, project):
        self.write_policy(project, "  cooldwn:\n    days: 14\n")

        sources = ProjectSources(settings=Settings(), project_path=str(project))
        with pytest.raises(InvalidPolicyFile), sources:
            pass


class TestProjectSourcesNpmLogin:
    """The `.npmrc` of an npm project decides which registry is asked and with which token, end to end."""

    @pytest.fixture(autouse=True)
    def no_user_npm_config(self, tmp_path_factory, monkeypatch):
        absent = str(tmp_path_factory.mktemp("npm") / "absent")
        monkeypatch.setenv("npm_config_userconfig", absent)
        monkeypatch.setenv("npm_config_globalconfig", absent)

    @pytest.fixture
    def project(self, tmp_path, httpserver):
        (tmp_path / "package.json").write_text('{"name": "p", "version": "1.0.0"}')
        (tmp_path / ".npmrc").write_text(
            f"registry={httpserver.url_for('/repo/')}\n"
            f"//{httpserver.host}:{httpserver.port}/repo/:_authToken=${{NPM_TOKEN}}\n"
        )
        return str(tmp_path)

    def test_the_registry_the_npmrc_names_is_asked_with_the_token_it_sets(self, project, httpserver, monkeypatch):
        monkeypatch.setenv("NPM_TOKEN", "s3cr3t")
        httpserver.expect_request("/repo/ok", headers={"Authorization": "Bearer s3cr3t"}).respond_with_json(
            {"name": "ok", "dist-tags": {"latest": "1.0.0"}}
        )

        sources = ProjectSources(settings=Settings(), project_path=project)
        with sources:
            fetch = sources.packages_registry.packages_info_batch(["ok"])

        assert sources.packages_registry.registry_url == httpserver.url_for("/repo").rstrip("/")
        assert list(fetch.data) == ["ok"]
        # Nothing about the token reaches the settings the other clients are built from.
        assert "s3cr3t" not in sources.settings.model_dump_json()

    def test_a_scope_line_routes_that_scope_to_its_registry_with_its_own_token(self, tmp_path, httpserver, monkeypatch):
        monkeypatch.setenv("ACME_TOKEN", "acme-s3cr3t")
        (tmp_path / "package.json").write_text('{"name": "p", "version": "1.0.0"}')
        (tmp_path / ".npmrc").write_text(
            f"@acme:registry={httpserver.url_for('/acme/')}\n"
            f"//{httpserver.host}:{httpserver.port}/acme/:_authToken=${{ACME_TOKEN}}\n"
        )
        packument = {"name": "@acme/lib", "dist-tags": {"latest": "1.0.0"}}
        httpserver.expect_request("/acme/@acme/lib", headers={"Authorization": "Bearer acme-s3cr3t"}).respond_with_json(
            packument
        )
        httpserver.expect_request("/lodash").respond_with_json({"name": "lodash", "dist-tags": {"latest": "1.0.0"}})

        sources = ProjectSources(
            settings=Settings(npm_registry_url=httpserver.url_for("/")), project_path=str(tmp_path)
        )
        with sources:
            fetch = sources.packages_registry.packages_info_batch(["@acme/lib", "lodash"])

        assert sources.settings.npm_scoped_registries == {"@acme": httpserver.url_for("/acme").rstrip("/")}
        assert sorted(fetch.data) == ["@acme/lib", "lodash"]
        assert "acme-s3cr3t" not in sources.settings.model_dump_json()

    def test_a_token_variable_that_is_not_set_leaves_the_registry_asked_without_one(
        self, project, httpserver, monkeypatch
    ):
        monkeypatch.delenv("NPM_TOKEN", raising=False)
        httpserver.expect_request("/repo/ok").respond_with_json({"name": "ok", "dist-tags": {"latest": "1.0.0"}})

        sources = ProjectSources(settings=Settings(), project_path=project)
        with sources:
            fetch = sources.packages_registry.packages_info_batch(["ok"])

        assert list(fetch.data) == ["ok"]
        assert "Authorization" not in httpserver.log[0][0].headers
        credential = sources.packages_registry.registry_credential_for(sources.packages_registry.registry_url)
        assert credential is not None
        assert credential.missing_variable == "NPM_TOKEN"
