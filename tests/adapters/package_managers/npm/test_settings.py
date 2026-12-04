"""npm's `min-release-age`, `before` and `min-release-age-exclude`, read the way npm flattens its config."""

import base64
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
    expand_npm_env,
    npm_config_layers,
    npm_credentials,
    npm_date,
    npm_scoped_registries,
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
    def test_a_registry_with_credentials_is_followed(self, key):
        layers = [{"registry": "http://mirror.test:4873/"}, {f"//mirror.test:4873/:{key}": "secret"}]

        assert registry_from_npm_layers(layers) == "http://mirror.test:4873/"

    def test_a_project_npmrc_is_read_by_the_package_manager(self, tmp_path, monkeypatch):
        monkeypatch.setenv("npm_config_userconfig", str(tmp_path / "absent"))
        monkeypatch.setenv("npm_config_globalconfig", str(tmp_path / "absent"))
        (tmp_path / ".npmrc").write_text("registry=http://mirror.test/\n")

        assert PackageManagerJsNpm.registry_url(str(tmp_path)) == "http://mirror.test/"


class TestNpmScopedRegistries:
    def test_each_scope_line_routes_its_scope(self):
        layers = [
            {"@acme:registry": "https://npm.pkg.github.com/", "@other:registry": "http://o.test/", "registry": "x"}
        ]

        assert npm_scoped_registries(layers) == {"@acme": "https://npm.pkg.github.com/", "@other": "http://o.test/"}

    def test_the_highest_layer_wins_for_a_scope_and_the_lower_ones_still_add_their_own(self):
        layers = [
            {"@acme:registry": "http://high.test/"},
            {"@acme:registry": "http://low.test/", "@b:registry": "http://b/"},
        ]

        assert npm_scoped_registries(layers) == {"@acme": "http://high.test/", "@b": "http://b/"}

    def test_no_scope_line_is_empty(self):
        assert npm_scoped_registries([{"registry": "http://mirror.test/"}, {}]) == {}

    def test_userinfo_in_a_scope_url_is_a_basic_credential_for_that_url(self):
        credentials = npm_credentials([{"@acme:registry": "https://bob:pw@npm.acme/repo/"}])

        assert credentials["//npm.acme/repo/"].authorization == "Basic " + base64.b64encode(b"bob:pw").decode()
        assert credentials["//npm.acme/repo/"].source == "the userinfo of `@acme:registry`"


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


class TestExpandNpmEnv:
    def test_a_set_variable_is_replaced(self):
        assert expand_npm_env("Bearer ${TOKEN}!", {"TOKEN": "abc"}) == "Bearer abc!"

    def test_an_unset_variable_stays_as_written_so_the_caller_can_tell(self):
        assert expand_npm_env("${TOKEN}", {}) == "${TOKEN}"

    def test_an_optional_variable_is_empty_when_unset(self):
        assert expand_npm_env("a${TOKEN?}b", {}) == "ab"

    def test_an_escaped_dollar_is_literal(self):
        assert expand_npm_env(r"\${TOKEN}", {"TOKEN": "abc"}) == "${TOKEN}"


class TestNpmConfigLayersExpandVariables:
    @pytest.fixture
    def environ(self, tmp_path):
        return {"npm_config_userconfig": str(tmp_path / "absent"), "npm_config_globalconfig": str(tmp_path / "absent")}

    def test_keys_and_values_of_each_file_are_expanded(self, tmp_path, environ):
        (tmp_path / ".npmrc").write_text("registry=${MIRROR}\n//${HOST}/:_authToken=${TOKEN}\n")

        project = npm_config_layers(tmp_path, {**environ, "MIRROR": "https://m.test/", "HOST": "m.test", "TOKEN": "t"})[
            1
        ]

        assert project == {"registry": "https://m.test/", "//m.test/:_authToken": "t"}

    def test_an_unset_variable_stays_in_the_value(self, tmp_path, environ):
        (tmp_path / ".npmrc").write_text("registry=${MIRROR}\n")

        assert npm_config_layers(tmp_path, environ)[1] == {"registry": "${MIRROR}"}

    def test_the_user_npmrc_that_setup_node_writes_is_read_through_npm_config_userconfig(self, tmp_path, environ):
        # actions/setup-node writes this file, points npm_config_userconfig at it and exports the token separately.
        user = tmp_path / "setup-node.npmrc"
        user.write_text("//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}\nregistry=https://npm.pkg.github.com/\n")
        environ = {**environ, "npm_config_userconfig": str(user), "NODE_AUTH_TOKEN": "ghp_x"}

        layers = npm_config_layers(tmp_path, environ)

        assert registry_from_npm_layers(layers) == "https://npm.pkg.github.com/"
        assert npm_credentials(layers)["//npm.pkg.github.com/"].authorization == "Bearer ghp_x"


class TestNpmCredentials:
    def basic(self, text: str) -> str:
        return "Basic " + base64.b64encode(text.encode()).decode()

    def test_an_auth_token_is_a_bearer_credential_for_its_prefix(self):
        credentials = npm_credentials([{"//npm.corp:8443/repo/:_authToken": "tok"}])

        assert credentials["//npm.corp:8443/repo/"].authorization == "Bearer tok"

    def test_auth_is_sent_as_basic_as_it_is_written(self):
        credentials = npm_credentials([{"//npm.corp/:_auth": "dXNlcjpwdw=="}])

        assert credentials["//npm.corp/"].authorization == "Basic dXNlcjpwdw=="

    def test_a_username_and_base64_password_are_a_basic_credential(self):
        password = base64.b64encode(b"s3cret").decode()

        credentials = npm_credentials([{"//npm.corp/:username": "bob", "//npm.corp/:_password": password}])

        assert credentials["//npm.corp/"].authorization == self.basic("bob:s3cret")

    def test_a_token_beats_basic_for_the_same_prefix(self):
        credentials = npm_credentials([{"//npm.corp/:_authToken": "tok", "//npm.corp/:_auth": "QUJD"}])

        assert credentials["//npm.corp/"].authorization == "Bearer tok"

    def test_the_highest_layer_wins_setting_by_setting(self):
        layers = [
            {"//npm.corp/:_authToken": "high"},
            {"//npm.corp/:_authToken": "low", "//other.test/:_authToken": "o"},
        ]

        credentials = npm_credentials(layers)

        assert credentials["//npm.corp/"].authorization == "Bearer high"
        assert credentials["//other.test/"].authorization == "Bearer o"

    def test_the_source_names_the_line_and_its_layer(self):
        credentials = npm_credentials([{}, {"//npm.corp/:_authToken": "tok"}])

        assert credentials["//npm.corp/"].source == "`//npm.corp/:_authToken` in the project .npmrc"

    def test_an_unset_variable_gives_no_header_and_names_the_variable(self):
        credentials = npm_credentials([{"//npm.corp/:_authToken": "${NPM_TOKEN}"}])

        credential = credentials["//npm.corp/"]
        assert credential.authorization is None
        assert credential.missing_variable == "NPM_TOKEN"

    def test_a_password_that_is_not_base64_is_dropped(self):
        assert npm_credentials([{"//npm.corp/:username": "bob", "//npm.corp/:_password": "not base64!"}]) == {}

    def test_a_username_without_a_password_is_no_credential(self):
        assert npm_credentials([{"//npm.corp/:username": "bob"}]) == {}

    def test_userinfo_in_the_registry_url_is_a_basic_credential_for_that_url(self):
        credentials = npm_credentials([{"registry": "https://bob:p%40ss@npm.corp/repo/"}])

        assert credentials["//npm.corp/repo/"].authorization == self.basic("bob:p@ss")

    def test_a_line_that_scopes_the_registry_beats_its_userinfo(self):
        layers = [{"registry": "https://bob:pw@npm.corp/", "//npm.corp/:_authToken": "tok"}]

        assert npm_credentials(layers)["//npm.corp/"].authorization == "Bearer tok"

    def test_no_credentials_is_empty(self):
        assert npm_credentials([{"registry": "https://npm.corp/"}, {}]) == {}

    def test_the_header_is_not_in_the_repr(self):
        credentials = npm_credentials([{"//npm.corp/:_authToken": "very-secret"}])

        assert "very-secret" not in repr(credentials)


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
