"""Tests for reading uv's settings, indexes and release cutoff."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ossiq.adapters.package_managers.api_uv import PackageManagerPythonUv
from ossiq.adapters.package_managers.uv.settings import (
    UV_CONFIG_FILE_ENV,
    UV_DEFAULT_INDEX_ENV,
    UV_EXCLUDE_NEWER_ENV,
    UV_EXCLUDE_NEWER_EXCEPTION_SETTING,
    UV_INDEX_URL_ENV,
    UV_NO_CONFIG_ENV,
    locked_uv_settings,
    merge_uv_settings,
    project_owns_uv_settings,
    project_uv_settings,
    release_cutoff_from_uv_settings,
    uv_default_index,
    uv_indexes,
    uv_settings_layers,
)
from ossiq.domain.exceptions import PackageManagerLockfileParsingError
from ossiq.settings import Settings

# ============================================================================
# Release cutoff (exclude-newer)
# ============================================================================

CUTOFF_NOW = datetime(2026, 10, 1, tzinfo=UTC)
SEPT_18 = datetime(2026, 9, 18, tzinfo=UTC)
# What uv 0.12 writes to uv.lock for `exclude-newer = "7 days"`: the timestamp is a placeholder.
LOCKED_SPAN = {"exclude-newer": "0001-01-01T00:00:00Z", "exclude-newer-span": "P7D"}


class TestReleaseCutoffFromUvSettings:
    """Pure merge of uv settings + lockfile options into a ReleaseCutoff."""

    def test_no_setting_means_no_cutoff(self):
        assert release_cutoff_from_uv_settings({}, {}, env_exclude_newer=None, now=CUTOFF_NOW) is None

    def test_absolute_global_cutoff(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "2026-09-18T00:00:00Z"}, {}, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is not None
        assert cutoff.source == "uv exclude-newer"
        assert cutoff.cutoff_for("idna") == SEPT_18

    def test_uv_drops_a_file_with_no_upload_time_unless_the_package_is_exempt(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "2026-09-18T00:00:00Z", "exclude-newer-package": {"six": False}},
            {},
            env_exclude_newer=None,
            now=CUTOFF_NOW,
        )
        assert cutoff is not None
        assert not cutoff.admits("idna", None)
        assert cutoff.admits("six", None)

    def test_env_overrides_file_setting(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "2026-09-01T00:00:00Z"},
            {},
            env_exclude_newer="2026-09-18T00:00:00Z",
            now=CUTOFF_NOW,
        )
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_friendly_span_is_read_from_the_setting_not_the_lockfile(self):
        # The lockfile still carries the span the project was last locked with.
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "10 days"}, LOCKED_SPAN, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is not None
        assert cutoff.default == CUTOFF_NOW - timedelta(days=10)

    def test_value_uv_rejects_is_no_cutoff(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "1 month"}, LOCKED_SPAN, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is None

    def test_false_switches_the_cutoff_off_despite_the_lockfile(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": False}, LOCKED_SPAN, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is None

    def test_lockfile_stands_in_when_no_setting_mentions_a_cutoff(self):
        # Config OSS IQ cannot see (e.g. `uv lock --config-file`) still lands in the lockfile.
        cutoff = release_cutoff_from_uv_settings({}, LOCKED_SPAN, env_exclude_newer=None, now=CUTOFF_NOW)
        assert cutoff is not None
        assert cutoff.default == CUTOFF_NOW - timedelta(days=7)

    def test_lockfile_absolute_cutoff_stands_in(self):
        cutoff = release_cutoff_from_uv_settings(
            {}, {"exclude-newer": "2026-09-18T00:00:00Z"}, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_per_package_entries(self):
        uv_settings = {
            "exclude-newer": "2026-09-18T00:00:00Z",
            "exclude-newer-package": {"Six": False, "IDNA": "3 days", "Typing_Extensions": "2026-09-01T00:00:00Z"},
        }
        cutoff = release_cutoff_from_uv_settings(uv_settings, {}, env_exclude_newer=None, now=CUTOFF_NOW)
        assert cutoff is not None
        assert cutoff.cutoff_for("six") is None
        assert cutoff.cutoff_for("idna") == CUTOFF_NOW - timedelta(days=3)
        assert cutoff.cutoff_for("typing-extensions") == datetime(2026, 9, 1, tzinfo=UTC)
        assert cutoff.cutoff_for("requests") == SEPT_18

    def test_locked_per_package_entries_stand_in(self):
        lock_options = {
            "exclude-newer-package": {
                "idna": {"timestamp": "0001-01-01T00:00:00Z", "span": "P3D"},
                "requests": "2026-09-01T00:00:00Z",
                "six": False,
            }
        }
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "2026-09-18T00:00:00Z"}, lock_options, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is not None
        assert cutoff.cutoff_for("idna") == CUTOFF_NOW - timedelta(days=3)
        assert cutoff.cutoff_for("requests") == datetime(2026, 9, 1, tzinfo=UTC)
        assert cutoff.cutoff_for("six") is None

    def test_only_lifting_overrides_is_no_cutoff(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer-package": {"six": False}}, {}, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is None


class TestMergeUvSettings:
    def test_highest_layer_setting_the_key_wins(self):
        merged = merge_uv_settings([{}, {"exclude-newer": "9 days"}, {"exclude-newer": "30 days"}])
        assert merged["exclude-newer"] == "9 days"

    def test_false_in_a_higher_layer_wins(self):
        merged = merge_uv_settings([{"exclude-newer": False}, {"exclude-newer": "9 days"}])
        assert merged["exclude-newer"] is False

    def test_per_package_tables_merge_with_the_higher_layer_winning(self):
        # Matches uv 0.12: project { bbb, shared=6 } over user { aaa, shared=4 }.
        merged = merge_uv_settings(
            [
                {"exclude-newer-package": {"bbb": "3 days", "Shared": "6 days"}},
                {"exclude-newer-package": {"aaa": "2 days", "shared": "4 days"}},
            ]
        )
        assert merged["exclude-newer-package"] == {"aaa": "2 days", "bbb": "3 days", "shared": "6 days"}

    def test_no_layers_is_no_settings(self):
        assert merge_uv_settings([]) == {}


class TestLockedUvSettings:
    def test_span_replaces_the_placeholder_timestamp(self):
        assert locked_uv_settings(LOCKED_SPAN) == {"exclude-newer": "P7D"}

    def test_absolute_timestamp_is_kept(self):
        assert locked_uv_settings({"exclude-newer": "2026-09-18T00:00:00Z"}) == {
            "exclude-newer": "2026-09-18T00:00:00Z"
        }


class TestUvSettingsLayers:
    """Discovery of the settings files uv reads, against real directory trees."""

    def write(self, path: Path, text: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def environ(self, tmp_path: Path, **extra: str) -> dict[str, str]:
        # uv reads APPDATA and PROGRAMDATA on Windows and the XDG variables elsewhere; pointing both
        # at the same directories keeps one tree valid on every platform.
        home, etc = str(tmp_path / "home"), str(tmp_path / "etc")
        return {"XDG_CONFIG_HOME": home, "APPDATA": home, "XDG_CONFIG_DIRS": etc, "PROGRAMDATA": etc, **extra}

    def test_project_user_and_system_layers_in_precedence_order(self, tmp_path: Path):
        project = tmp_path / "project"
        self.write(project / "pyproject.toml", '[tool.uv]\nexclude-newer = "3 days"\n')
        self.write(tmp_path / "home" / "uv" / "uv.toml", 'exclude-newer = "9 days"\n')
        self.write(tmp_path / "etc" / "uv" / "uv.toml", 'exclude-newer = "30 days"\n')
        layers = uv_settings_layers(project, self.environ(tmp_path))
        assert [layer["exclude-newer"] for layer in layers] == ["3 days", "9 days", "30 days"]

    def test_uv_toml_replaces_tool_uv_in_the_same_directory(self, tmp_path: Path):
        project = tmp_path / "project"
        self.write(project / "pyproject.toml", '[tool.uv]\nexclude-newer = "3 days"\n')
        self.write(project / "uv.toml", 'exclude-newer = "5 days"\n')
        assert uv_settings_layers(project, self.environ(tmp_path)) == [{"exclude-newer": "5 days"}]

    def test_walks_up_past_a_pyproject_without_tool_uv(self, tmp_path: Path):
        project = tmp_path / "parent" / "child"
        self.write(project / "pyproject.toml", '[project]\nname = "child"\n')
        self.write(tmp_path / "parent" / "uv.toml", 'exclude-newer = "5 days"\n')
        assert project_uv_settings(project) == {"exclude-newer": "5 days"}

    def test_config_file_env_replaces_discovery(self, tmp_path: Path):
        project = tmp_path / "project"
        self.write(project / "pyproject.toml", '[tool.uv]\nexclude-newer = "3 days"\n')
        self.write(tmp_path / "home" / "uv" / "uv.toml", 'exclude-newer = "9 days"\n')
        custom = self.write(tmp_path / "custom.toml", 'exclude-newer = "11 days"\n')
        environ = self.environ(tmp_path, **{UV_CONFIG_FILE_ENV: str(custom)})
        assert uv_settings_layers(project, environ) == [{"exclude-newer": "11 days"}]

    def test_no_config_env_switches_discovery_off(self, tmp_path: Path):
        project = tmp_path / "project"
        self.write(project / "pyproject.toml", '[tool.uv]\nexclude-newer = "3 days"\n')
        assert uv_settings_layers(project, self.environ(tmp_path, **{UV_NO_CONFIG_ENV: "1"})) == []


class TestUvDefaultIndex:
    entry = {
        "index": [
            {"name": "extra", "url": "http://extra.test/simple"},
            {"url": "http://mirror.test/simple", "default": True},
        ]
    }

    def test_the_default_entry_of_the_settings_wins_over_the_others(self):
        assert uv_default_index([self.entry], {}) == "http://mirror.test/simple"

    def test_the_environment_beats_the_settings_and_default_index_beats_index_url(self):
        environ = {UV_DEFAULT_INDEX_ENV: "http://env.test/simple", UV_INDEX_URL_ENV: "http://old.test/simple"}

        assert uv_default_index([self.entry], environ) == "http://env.test/simple"
        assert uv_default_index([self.entry], {UV_INDEX_URL_ENV: "http://old.test/simple"}) == "http://old.test/simple"

    def test_a_default_entry_beats_the_legacy_index_url_of_the_same_layer(self):
        layer = {**self.entry, "index-url": "http://legacy.test/simple"}

        assert uv_default_index([layer], {}) == "http://mirror.test/simple"
        assert uv_default_index([{"index-url": "http://legacy.test/simple"}], {}) == "http://legacy.test/simple"

    def test_the_higher_layer_wins(self):
        assert uv_default_index([{"index-url": "http://high.test/simple"}, self.entry], {}) == "http://high.test/simple"

    def test_nothing_named_is_none(self):
        assert uv_default_index([{"index": [{"url": "http://extra.test/simple"}]}, {}], {}) is None

    def test_reads_the_project_pyproject(self, tmp_path: Path):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "p"\n\n[[tool.uv.index]]\nurl = "http://pypi:8080/simple"\ndefault = true\n'
        )

        assert PackageManagerPythonUv.registry_url(str(tmp_path)) == "http://pypi:8080/simple"


class TestUvIndexes:
    """Every index uv is told about, with the setting that names it and the name its login variables use."""

    def test_reads_the_environment_before_the_settings(self):
        environ = {
            UV_DEFAULT_INDEX_ENV: "https://default.test/simple",
            "UV_INDEX": "acme=https://acme.test/simple https://bare.test/simple?a=b",
            "UV_EXTRA_INDEX_URL": "https://extra.test/simple",
        }
        layer = {"index": [{"name": "corp", "url": "https://corp.test/simple"}], "index-url": "https://old.test/simple"}

        found = uv_indexes([layer], environ)

        assert [(i.url, i.name) for i in found] == [
            ("https://default.test/simple", None),
            ("https://acme.test/simple", "acme"),
            ("https://bare.test/simple?a=b", None),
            ("https://extra.test/simple", None),
            ("https://corp.test/simple", "corp"),
            ("https://old.test/simple", None),
        ]

    def test_names_the_setting_each_index_came_from(self):
        layer = {"index": [{"name": "corp", "url": "https://corp.test/simple"}, {"url": "https://anon.test/simple"}]}

        sources = [i.source for i in uv_indexes([layer], {UV_INDEX_URL_ENV: "https://x.test/simple"})]

        assert sources == [
            "`UV_INDEX_URL`",
            "the `corp` index in your uv settings",
            "`[[tool.uv.index]]` in your uv settings",
        ]

    def test_the_extra_index_urls_of_a_layer_are_indexes_too(self):
        found = uv_indexes([{"extra-index-url": ["https://a.test/simple", "https://b.test/simple"]}], {})

        assert [i.url for i in found] == ["https://a.test/simple", "https://b.test/simple"]

    def test_an_entry_with_no_url_is_skipped_and_nothing_is_nothing(self):
        assert uv_indexes([{"index": [{"name": "broken"}]}], {}) == []

    def test_a_project_s_credentials_come_from_its_uv_settings_and_the_environment(self, tmp_path: Path, monkeypatch):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "p"\n\n[[tool.uv.index]]\nname = "acme"\nurl = "https://pkgs.test/simple"\n'
        )
        monkeypatch.setenv("UV_INDEX_ACME_USERNAME", "ci")
        monkeypatch.setenv("UV_INDEX_ACME_PASSWORD", "tok")

        credentials = PackageManagerPythonUv(str(tmp_path), Settings()).registry_credentials()

        assert credentials["//pkgs.test"].authorization is not None
        assert "tok" not in repr(credentials)


class TestUvPackagePinsAndExtras:
    """Which packages uv sends to an index of their own, and which indexes it asks for every package."""

    PYPROJECT = """[project]
name = "p"
version = "1"

[[tool.uv.index]]
name = "acme"
url = "https://acme.test/simple"
explicit = true

[[tool.uv.index]]
name = "extra"
url = "https://extra.test/simple"

[tool.uv.sources]
Acme_Lib = { index = "acme" }
"""
    LOCK = """version = 1
revision = 3

[[package]]
name = "acme-lib"
version = "1.0.0"
source = { registry = "https://acme.test/simple" }

[[package]]
name = "extra-lib"
version = "1.0.0"
source = { registry = "https://extra.test/simple" }

[[package]]
name = "requests"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "gone-lib"
version = "1.0.0"
source = { registry = "https://removed.test/simple" }
"""

    @pytest.fixture
    def project(self, tmp_path: Path) -> str:
        (tmp_path / "pyproject.toml").write_text(self.PYPROJECT)
        (tmp_path / "uv.lock").write_text(self.LOCK)
        return str(tmp_path)

    def test_a_package_the_lock_records_at_a_configured_index_is_pinned_to_it(self, project):
        pins = PackageManagerPythonUv.registry_scopes(project)

        assert pins["extra-lib"] == "https://extra.test/simple"

    def test_tool_uv_sources_pins_a_package_by_the_name_of_its_index(self, project):
        assert PackageManagerPythonUv.registry_scopes(project)["acme-lib"] == "https://acme.test/simple"

    def test_a_package_from_the_default_index_or_an_index_no_longer_configured_is_not_pinned(self, project):
        pins = PackageManagerPythonUv.registry_scopes(project)

        assert "requests" not in pins and "gone-lib" not in pins

    def test_the_extra_indexes_leave_out_an_explicit_one_and_the_default(self, project):
        assert PackageManagerPythonUv.extra_index_urls(project) == ["https://extra.test/simple"]

    def test_a_default_index_in_the_settings_is_not_an_extra_and_what_it_serves_is_not_pinned(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "p"\n\n[[tool.uv.index]]\nurl = "https://corp.test/simple"\ndefault = true\n'
        )
        (tmp_path / "uv.lock").write_text(
            'version = 1\n\n[[package]]\nname = "a"\nsource = { registry = "https://corp.test/simple" }\n'
        )

        assert PackageManagerPythonUv.extra_index_urls(str(tmp_path)) == []
        assert PackageManagerPythonUv.registry_scopes(str(tmp_path)) == {}

    def test_no_lock_and_no_pyproject_pin_nothing(self, tmp_path):
        assert PackageManagerPythonUv.registry_scopes(str(tmp_path)) == {}


class TestPackageManagerReleaseCutoff:
    """Reading the cutoff from a real project tree."""

    def append_pyproject(self, project_dir: str, text: str) -> None:
        pyproject = Path(project_dir) / "pyproject.toml"
        pyproject.write_text(pyproject.read_text() + text)

    def test_no_config_means_no_cutoff(self, uv_project_with_lockfile, settings):
        assert PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff() is None

    def test_reads_tool_uv_section(self, uv_project_with_lockfile, settings):
        self.append_pyproject(uv_project_with_lockfile, '\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n')
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18
        # The project's own `[tool.uv]` is what uv reads, so an exception written there takes effect.
        assert cutoff.exception_setting == UV_EXCLUDE_NEWER_EXCEPTION_SETTING

    def test_uv_toml_replaces_tool_uv(self, uv_project_with_lockfile, settings):
        self.append_pyproject(uv_project_with_lockfile, '\n[tool.uv]\nexclude-newer = "2026-09-01T00:00:00Z"\n')
        (Path(uv_project_with_lockfile) / "uv.toml").write_text('exclude-newer = "2026-09-18T00:00:00Z"\n')
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18
        # An exception written to `[tool.uv]` would be ignored, so none is offered.
        assert cutoff.exception_setting is None

    def test_an_unreadable_lockfile_leaves_the_settings_to_decide(self, uv_project_with_lockfile, settings):
        self.append_pyproject(uv_project_with_lockfile, '\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n')
        (Path(uv_project_with_lockfile) / "uv.lock").write_text("not [valid toml")
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_user_level_config_applies(self, uv_project_with_lockfile, settings, monkeypatch, tmp_path):
        # The case that broke `apply`: a cooldown set once, globally, for every project.
        (tmp_path / "uv").mkdir()
        (tmp_path / "uv" / "uv.toml").write_text('exclude-newer = "2026-09-18T00:00:00Z"\n')
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path))  # where uv looks on Windows
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_env_var_wins(self, uv_project_with_lockfile, settings, monkeypatch):
        monkeypatch.setenv(UV_EXCLUDE_NEWER_ENV, "2026-09-18T00:00:00Z")
        self.append_pyproject(uv_project_with_lockfile, '\n[tool.uv]\nexclude-newer = "2026-09-01T00:00:00Z"\n')
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_malformed_uv_toml_raises(self, uv_project_with_lockfile, settings):
        (Path(uv_project_with_lockfile) / "uv.toml").write_text("exclude-newer = \n")
        with pytest.raises(PackageManagerLockfileParsingError):
            PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()


class TestProjectOwnsUvSettings:
    """An exemption goes into this project's `[tool.uv]` only when that is what uv reads."""

    def project(self, root: Path, pyproject: str = '[project]\nname = "demo"\n') -> Path:
        project = root / "demo"
        project.mkdir()
        (project / "pyproject.toml").write_text(pyproject)
        return project

    def test_its_own_tool_uv_table(self, tmp_path):
        project = self.project(tmp_path, '[project]\nname = "demo"\n\n[tool.uv]\nexclude-newer = "7 days"\n')
        assert project_owns_uv_settings(project, {}) is True

    def test_no_project_level_settings_anywhere(self, tmp_path):
        assert project_owns_uv_settings(self.project(tmp_path), {}) is True

    def test_a_uv_toml_beside_it_wins(self, tmp_path):
        project = self.project(tmp_path, '[project]\nname = "demo"\n\n[tool.uv]\n')
        (project / "uv.toml").write_text('exclude-newer = "7 days"\n')
        assert project_owns_uv_settings(project, {}) is False

    def test_settings_in_a_parent_directory_would_be_hidden_by_a_new_table(self, tmp_path):
        (tmp_path / "uv.toml").write_text('exclude-newer = "7 days"\n')
        assert project_owns_uv_settings(self.project(tmp_path), {}) is False

    def test_a_config_file_or_no_config_takes_project_settings_away(self, tmp_path):
        project = self.project(tmp_path, '[project]\nname = "demo"\n\n[tool.uv]\n')
        assert project_owns_uv_settings(project, {UV_CONFIG_FILE_ENV: str(tmp_path / "ci.toml")}) is False
        assert project_owns_uv_settings(project, {UV_NO_CONFIG_ENV: "1"}) is False

    def test_the_cutoff_then_names_no_exception_setting(self, tmp_path, settings):
        project = self.project(tmp_path)
        (tmp_path / "uv.toml").write_text('exclude-newer = "2026-09-18T00:00:00Z"\n')

        cutoff = PackageManagerPythonUv(str(project), settings).release_cutoff()

        assert cutoff is not None and cutoff.default == SEPT_18
        assert cutoff.exception_setting is None
