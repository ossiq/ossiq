"""npm's `min-release-age`, `before` and `min-release-age-exclude`, read the way npm flattens its config."""

import subprocess
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest

from ossiq.adapters.package_managers.api_npm import PackageManagerJsNpm
from ossiq.adapters.package_managers.npm.settings import (
    BEFORE_SOURCE,
    MIN_RELEASE_AGE_EXCEPTION_SETTING,
    MIN_RELEASE_AGE_SOURCE,
    effective_exclude,
    npm_config_layers,
    npm_date,
    npm_supports_release_age_exclude,
    read_npmrc,
    registry_from_npm_layers,
    release_age_exclude_args,
    release_cutoff_from_npm_layers,
)
from ossiq.domain.release_cutoff import ReleaseCutoff

NOW = datetime(2026, 11, 25, tzinfo=UTC)
PROBE = "ossiq.adapters.package_managers.npm.settings.subprocess.run"


def cutoff_of(layers: list[dict]) -> ReleaseCutoff:
    cutoff = release_cutoff_from_npm_layers(layers, now=NOW)
    assert cutoff is not None
    return cutoff


class TestReadNpmrc:
    def test_reads_pairs_and_skips_comments_and_blanks(self, tmp_path):
        npmrc = tmp_path / ".npmrc"
        npmrc.write_text("# comment\n; also a comment\n\nmin-release-age = 3\nregistry=https://r.example/\n")

        assert read_npmrc(npmrc) == {"min-release-age": "3", "registry": "https://r.example/"}

    def test_bracketed_keys_collect_into_a_list(self, tmp_path):
        npmrc = tmp_path / ".npmrc"
        npmrc.write_text("min-release-age-exclude[]=@myorg/*\nmin-release-age-exclude[]=lodash\n")

        assert read_npmrc(npmrc) == {"min-release-age-exclude": ["@myorg/*", "lodash"]}

    def test_a_missing_file_is_empty(self, tmp_path):
        assert read_npmrc(tmp_path / ".npmrc") == {}


class TestRegistryFromNpmLayers:
    def test_the_highest_layer_that_sets_one_wins(self):
        layers = [{}, {"registry": "http://mirror.test/"}, {"registry": "http://user.test/"}]

        assert registry_from_npm_layers(layers) == "http://mirror.test/"

    def test_no_layer_setting_one_is_none(self):
        assert registry_from_npm_layers([{"min-release-age": "7"}, {}]) is None

    @pytest.mark.parametrize("key", ["_authToken", "_auth", "_password"])
    def test_credentials_for_its_host_leave_it_alone(self, key):
        layers = [{"registry": "http://mirror.test:4873/"}, {f"//mirror.test:4873/:{key}": "secret"}]

        assert registry_from_npm_layers(layers) is None

    def test_credentials_for_another_host_do_not(self):
        layers = [{"registry": "http://mirror.test/"}, {"//other.test/:_authToken": "secret"}]

        assert registry_from_npm_layers(layers) == "http://mirror.test/"

    def test_a_project_npmrc_is_read_by_the_package_manager(self, tmp_path, monkeypatch):
        monkeypatch.setenv("npm_config_userconfig", str(tmp_path / "absent"))
        monkeypatch.setenv("npm_config_globalconfig", str(tmp_path / "absent"))
        (tmp_path / ".npmrc").write_text("registry=http://mirror.test/\n")

        assert PackageManagerJsNpm.registry_url(str(tmp_path)) == "http://mirror.test/"


class TestNpmConfigLayers:
    def test_environment_then_project_then_user_then_global(self, tmp_path):
        (tmp_path / ".npmrc").write_text("min-release-age=7\n")
        user = tmp_path / "user.npmrc"
        user.write_text("before=2026-01-01\n")
        global_npmrc = tmp_path / "global.npmrc"
        global_npmrc.write_text("min-release-age-exclude[]=@myorg/*\n")
        environ = {
            "npm_config_userconfig": str(user),
            "npm_config_globalconfig": str(global_npmrc),
            "NPM_CONFIG_MIN_RELEASE_AGE_EXCLUDE": "a,b",
        }

        env, project, user_layer, global_layer = npm_config_layers(tmp_path, environ)

        # Any case, with `_` standing for `-`.
        assert env["min-release-age-exclude"] == "a,b"
        assert project == {"min-release-age": "7"}
        assert user_layer == {"before": "2026-01-01"}
        assert global_layer == {"min-release-age-exclude": ["@myorg/*"]}

    def test_an_empty_variable_sets_nothing(self, tmp_path):
        environ = {
            "npm_config_userconfig": str(tmp_path / "absent"),
            "npm_config_globalconfig": str(tmp_path / "absent"),
            "npm_config_min_release_age": "",
        }

        assert "min-release-age" not in npm_config_layers(tmp_path, environ)[0]

    def test_an_npmrc_can_point_at_the_global_npmrc(self, tmp_path):
        global_npmrc = tmp_path / "global.npmrc"
        global_npmrc.write_text("min-release-age=3\n")
        (tmp_path / ".npmrc").write_text(f"globalconfig={global_npmrc}\n")

        with patch(PROBE) as probe:
            layers = npm_config_layers(tmp_path, {"npm_config_userconfig": str(tmp_path / "absent")})

        assert layers[-1] == {"min-release-age": "3"}
        probe.assert_not_called()

    def test_npm_is_asked_where_the_global_npmrc_lives(self, tmp_path):
        global_npmrc = tmp_path / "etc" / "npmrc"
        global_npmrc.parent.mkdir()
        global_npmrc.write_text("min-release-age=3\n")
        answer = subprocess.CompletedProcess([], 0, stdout=f"{global_npmrc}\n")

        with patch(PROBE, return_value=answer) as probe:
            layers = npm_config_layers(tmp_path, {"npm_config_userconfig": str(tmp_path / "absent")})

        assert probe.call_args[0][0] == ["npm", "config", "get", "globalconfig"]
        assert layers[-1] == {"min-release-age": "3"}

    def test_without_npm_there_is_no_global_layer(self, tmp_path):
        with patch(PROBE, side_effect=FileNotFoundError("npm")):
            layers = npm_config_layers(tmp_path, {"npm_config_userconfig": str(tmp_path / "absent")})

        assert layers[-1] == {}


class TestReleaseCutoffFromNpmLayers:
    def test_counts_days_back_from_now(self):
        cutoff = release_cutoff_from_npm_layers([{"min-release-age": "3"}], now=NOW)

        assert cutoff is not None
        assert cutoff.source == MIN_RELEASE_AGE_SOURCE
        assert cutoff.default == NOW - timedelta(days=3)
        assert cutoff.exception_setting is None

    def test_before_wins_within_a_layer(self):
        cutoff = release_cutoff_from_npm_layers([{"min-release-age": "3", "before": "2026-01-01"}], now=NOW)

        assert cutoff is not None
        assert cutoff.source == BEFORE_SOURCE
        # JavaScript reads a bare date as UTC midnight.
        assert cutoff.default == datetime(2026, 1, 1, tzinfo=UTC)

    def test_the_higher_layer_wins_across_layers(self):
        project, user = {"min-release-age": "3"}, {"before": "2026-01-01T00:00:00Z"}

        assert cutoff_of([project, user]).default == NOW - timedelta(days=3)
        assert cutoff_of([user, project]).source == BEFORE_SOURCE

    def test_an_age_of_zero_clears_a_lower_cutoff(self):
        assert release_cutoff_from_npm_layers([{"min-release-age": "0"}, {"before": "2026-01-01"}], now=NOW) is None

    def test_a_value_npm_drops_leaves_the_lower_layer(self):
        layers = [{"min-release-age": "a week", "before": "someday"}, {"min-release-age": "2"}]

        assert cutoff_of(layers).default == NOW - timedelta(days=2)

    def test_unset_is_no_cutoff(self):
        assert release_cutoff_from_npm_layers([{}, {}, {}], now=NOW) is None

    def test_excluded_names_and_globs_are_lifted(self):
        layers = [{"min-release-age": "3", "min-release-age-exclude": ["@myorg/*", "Lodash"]}]
        cutoff = release_cutoff_from_npm_layers(layers, now=NOW, exception_setting="where")

        assert cutoff is not None
        assert cutoff.cutoff_for("@myorg/ui") is None
        assert cutoff.cutoff_for("lodash") is None
        assert cutoff.cutoff_for("react") == NOW - timedelta(days=3)
        assert cutoff.exception_setting == "where"


class TestNpmDate:
    def test_a_zoned_datetime_keeps_its_instant(self):
        assert npm_date("2026-01-01T10:00:00+02:00") == datetime(2026, 1, 1, 8, tzinfo=UTC)
        assert npm_date("2026-01-01T10:00:00Z") == datetime(2026, 1, 1, 10, tzinfo=UTC)

    def test_a_datetime_without_a_zone_is_local_time(self):
        # JavaScript reads it that way, so the same value means a different instant on each machine.
        assert npm_date("2026-01-01T10:00:00") == datetime(2026, 1, 1, 10).astimezone()

    def test_a_bare_date_is_utc_midnight(self):
        assert npm_date("2026-01-01") == datetime(2026, 1, 1, tzinfo=UTC)

    def test_a_form_that_is_not_iso_8601_is_dropped(self):
        assert npm_date("Jan 1 2025") is None
        assert npm_date("") is None
        assert npm_date(None) is None
        assert npm_date(["2026-01-01"]) is None


class TestEffectiveExclude:
    def test_the_highest_layer_with_a_list_wins_whole(self):
        # npm merges no list across layers: the project's list hides the user's.
        layers = [{}, {"min-release-age-exclude": ["a"]}, {"min-release-age-exclude": ["b"]}]

        assert effective_exclude(layers) == ["a"]

    def test_a_value_may_pack_several_names(self):
        assert effective_exclude([{"min-release-age-exclude": " a, b ,,a"}]) == ["a", "b"]

    def test_unset_is_empty(self):
        assert effective_exclude([{}]) == []


class TestReleaseAgeExcludeArgs:
    def test_repeats_the_list_npm_applies_since_the_flag_replaces_it(self):
        layers = [{"min-release-age-exclude": ["@myorg/*"]}]

        assert release_age_exclude_args(layers, ["certifi", "@myorg/*"]) == [
            "--min-release-age-exclude=@myorg/*",
            "--min-release-age-exclude=certifi",
        ]

    def test_nothing_to_exempt_is_no_flag(self):
        assert release_age_exclude_args([{"min-release-age-exclude": ["a"]}], []) == []


class TestNpmSupportsReleaseAgeExclude:
    def probe(self, tmp_path, **kwargs) -> bool:
        with patch(PROBE, **kwargs):
            return npm_supports_release_age_exclude(tmp_path)

    def test_a_known_key_prints_its_value(self, tmp_path):
        known = subprocess.CompletedProcess([], 0, stdout="\n")

        assert self.probe(tmp_path, return_value=known)

    def test_an_unknown_key_prints_undefined(self, tmp_path):
        unknown = subprocess.CompletedProcess([], 0, stdout="undefined\n")

        assert not self.probe(tmp_path, return_value=unknown)

    def test_no_npm_is_no_support(self, tmp_path):
        assert not self.probe(tmp_path, side_effect=FileNotFoundError("npm"))


class TestNpmAdapterReleaseCutoff:
    def test_offers_an_exception_when_npm_knows_the_exclude_list(self, tmp_path, settings):
        (tmp_path / ".npmrc").write_text("min-release-age=5\n")

        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout="\n")):
            cutoff = PackageManagerJsNpm(str(tmp_path), settings).release_cutoff()

        assert cutoff is not None and cutoff.source == MIN_RELEASE_AGE_SOURCE
        assert cutoff.exception_setting == MIN_RELEASE_AGE_EXCEPTION_SETTING

    def test_offers_none_when_npm_does_not(self, tmp_path, settings):
        (tmp_path / ".npmrc").write_text("min-release-age=5\n")

        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout="undefined\n")):
            cutoff = PackageManagerJsNpm(str(tmp_path), settings).release_cutoff()

        assert cutoff is not None
        assert cutoff.exception_setting is None

    def test_no_cutoff_runs_no_probe(self, tmp_path, settings):
        with patch(PROBE) as probe:
            assert PackageManagerJsNpm(str(tmp_path), settings).release_cutoff() is None

        probe.assert_not_called()

    def test_a_cutoff_set_only_in_the_global_npmrc_counts(self, tmp_path, settings, monkeypatch):
        global_npmrc = tmp_path / "global.npmrc"
        global_npmrc.write_text("min-release-age=5\nmin-release-age-exclude[]=lodash\n")
        monkeypatch.setenv("npm_config_globalconfig", str(global_npmrc))

        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout="lodash\n")):
            cutoff = PackageManagerJsNpm(str(tmp_path), settings).release_cutoff()

        assert cutoff is not None and cutoff.source == MIN_RELEASE_AGE_SOURCE
        assert cutoff.cutoff_for("lodash") is None
