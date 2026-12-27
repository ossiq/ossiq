"""Tests for sources/project_config.py: finding and reading a project's .ossiq.yaml."""

from datetime import date
from typing import Any, cast

import pytest

from ossiq.domain.common import CapReach
from ossiq.domain.exceptions import InvalidPolicyFile
from ossiq.domain.gate import GateConfig
from ossiq.domain.policy import Policy, PolicyException, PolicyRule
from ossiq.domain.privacy import EgressService
from ossiq.domain.provenance import SourceLevel, TrustTier
from ossiq.domain.update_plan import ConfigHold
from ossiq.service.package.rules import GATE_SIGNALS
from ossiq.settings import Settings
from ossiq.sources.project_config import (
    CONFIG_FILE_NAME,
    UpgradeConfig,
    append_hold,
    find_project_config,
    load_gate_config,
    load_private_names,
    load_project_policy,
    load_upgrade_config,
    schema_validator,
)

TODAY = date(2027, 1, 1)

FULL = """\
version: 1
policy:
  cooldown:
    days: 14
  build:
    minimum: provenance
    no-downgrade: true
  source:
    minimum: protected-history
  exceptions:
    - package: chokidar
      versions: ["4.0.3"]
      rules: [build]
      reason: Published from a laptop during the CI migration.
      expires: 2027-01-31
    - package: "@myorg/*"
      rules: [cooldown]
      reason: Our own packages.
    - package: legacy-package
      reason: Archived upstream.
"""


def write(tmp_path, text: str):
    path = tmp_path / CONFIG_FILE_NAME
    path.write_text(text, encoding="utf-8")
    return path


class TestLoadProjectPolicy:
    def test_the_full_example_becomes_a_policy(self, tmp_path):
        policy, warnings = load_project_policy(write(tmp_path, FULL), TODAY)

        assert warnings == []
        assert policy == Policy(
            no_downgrade=True,
            min_build=TrustTier.PROVENANCE,
            min_source=SourceLevel.PROTECTED_HISTORY,
            cooldown_days=14,
            exceptions=(
                PolicyException(
                    package="chokidar",
                    reason="Published from a laptop during the CI migration.",
                    versions=("4.0.3",),
                    rules=frozenset({PolicyRule.BUILD}),
                    expires=date(2027, 1, 31),
                ),
                PolicyException(package="@myorg/*", reason="Our own packages.", rules=frozenset({PolicyRule.COOLDOWN})),
                PolicyException(package="legacy-package", reason="Archived upstream."),
            ),
        )

    @pytest.mark.parametrize("text", ["version: 1\n", "version: 1\npolicy: {}\n"])
    def test_a_file_without_rules_asks_for_nothing(self, tmp_path, text):
        loaded = load_project_policy(write(tmp_path, text), TODAY)

        assert loaded == (Policy(), [])

    def test_a_build_block_with_only_no_downgrade_leaves_the_floor_off(self, tmp_path):
        path = write(tmp_path, "version: 1\npolicy:\n  build:\n    no-downgrade: true\n")

        policy, _ = load_project_policy(path, TODAY)

        assert policy.no_downgrade and policy.min_build is TrustTier.NONE

    def test_an_exception_expires_after_its_last_day(self, tmp_path):
        path = write(tmp_path, FULL)

        on_the_day, _ = load_project_policy(path, date(2027, 1, 31))
        after, warnings = load_project_policy(path, date(2027, 2, 1))

        assert [e.package for e in on_the_day.exceptions] == ["chokidar", "@myorg/*", "legacy-package"]
        assert [e.package for e in after.exceptions] == ["@myorg/*", "legacy-package"]
        assert warnings == [
            "Policy exception for chokidar expired on 2027-01-31, so its rules apply again. "
            f"Renew or remove it in {CONFIG_FILE_NAME}."
        ]

    @pytest.mark.parametrize(
        ("text", "where"),
        [
            ("policy: {}\n", "version"),
            ("version: 2\n", "version"),
            ("version: 1\npolcy: {}\n", "polcy"),
            ("version: 1\npolicy:\n", "policy"),
            ("version: 1\npolicy:\n  build:\n    minimun: provenance\n", "minimun"),
            ("version: 1\npolicy:\n  build:\n    minimum: signed\n", "policy.build.minimum"),
            ("version: 1\npolicy:\n  cooldown:\n    days: -1\n", "policy.cooldown.days"),
            ("version: 1\npolicy:\n  cooldown:\n    days: true\n", "policy.cooldown.days"),
            ("version: 1\npolicy:\n  cooldown: {}\n", "days"),
            ("version: 1\npolicy:\n  source: {}\n", "minimum"),
            ("version: 1\nhttp:\n  pool-size: 0\n", "http.pool-size"),
            ("version: 1\nhttp:\n  pool_size: 4\n", "pool_size"),
            ("version: 1\npolicy:\n  exceptions:\n    - package: pkg\n", "policy.exceptions.0"),
            ("version: 1\npolicy:\n  exceptions:\n    - reason: why\n", "policy.exceptions.0"),
            (
                "version: 1\npolicy:\n  exceptions:\n    - {package: pkg, reason: why, rules: [bild]}\n",
                "policy.exceptions.0.rules.0",
            ),
            (
                "version: 1\npolicy:\n  exceptions:\n    - {package: pkg, reason: why, rules: []}\n",
                "policy.exceptions.0.rules",
            ),
            (
                "version: 1\npolicy:\n  exceptions:\n    - {package: pkg, reason: why, versions: [4.0]}\n",
                "policy.exceptions.0.versions.0",
            ),
            (
                "version: 1\npolicy:\n  exceptions:\n    - {package: pkg, reason: why, expires: soon}\n",
                "policy.exceptions.0.expires",
            ),
        ],
    )
    def test_a_file_that_breaks_the_schema_names_where(self, tmp_path, text, where):
        # A typo must stop the run: a mistyped key that was ignored would switch a rule off unseen.
        with pytest.raises(InvalidPolicyFile) as error:
            load_project_policy(write(tmp_path, text), TODAY)

        assert where in str(error.value)
        assert CONFIG_FILE_NAME in str(error.value)

    def test_every_problem_is_reported_at_once(self, tmp_path):
        text = "version: 1\npolicy:\n  build:\n    minimun: provenance\n  cooldown:\n    days: -1\n"

        with pytest.raises(InvalidPolicyFile) as error:
            load_project_policy(write(tmp_path, text), TODAY)

        assert "minimun" in str(error.value) and "policy.cooldown.days" in str(error.value)

    def test_a_newer_version_tells_the_user_to_upgrade(self, tmp_path):
        with pytest.raises(InvalidPolicyFile) as error:
            load_project_policy(write(tmp_path, "version: 2\n"), TODAY)

        assert error.value.hint is not None and "Upgrade OSS IQ" in error.value.hint

    @pytest.mark.parametrize("text", ["- a\n- b\n", "just a string\n", "", "version: [1\n"])
    def test_a_file_that_is_not_a_mapping_is_rejected(self, tmp_path, text):
        with pytest.raises(InvalidPolicyFile):
            load_project_policy(write(tmp_path, text), TODAY)

    def test_an_unreadable_file_is_rejected(self, tmp_path):
        with pytest.raises(InvalidPolicyFile):
            load_project_policy(tmp_path / "missing.yaml", TODAY)


class TestFindProjectConfig:
    def test_the_file_in_the_project_directory(self, tmp_path):
        path = write(tmp_path, "version: 1\n")

        assert find_project_config(tmp_path) == path.resolve()

    def test_a_monorepo_root_file_covers_a_package_below_it(self, tmp_path):
        (tmp_path / ".git").mkdir()
        path = write(tmp_path, "version: 1\n")
        package = tmp_path / "packages" / "web"
        package.mkdir(parents=True)

        assert find_project_config(package) == path.resolve()

    def test_the_nearest_file_wins(self, tmp_path):
        write(tmp_path, "version: 1\n")
        package = tmp_path / "web"
        package.mkdir()
        nearest = write(package, "version: 1\n")

        assert find_project_config(package) == nearest.resolve()

    def test_the_search_stops_at_the_repository_root(self, tmp_path):
        write(tmp_path, "version: 1\n")
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)

        assert find_project_config(repo) is None

    def test_no_file_means_no_policy(self, tmp_path):
        (tmp_path / ".git").mkdir()

        assert find_project_config(tmp_path) is None


class TestLoadUpgradeConfig:
    def test_reads_the_limit_and_the_test_command(self, tmp_path) -> None:
        (tmp_path / ".git").mkdir()
        write(tmp_path, 'version: 1\nupgrade:\n  limit: 3\n  test-command: "npm test"\n')

        config = load_upgrade_config(tmp_path)

        assert (config.limit, config.test_command) == (3, "npm test")

    @pytest.mark.parametrize("value, expected", [("version", "version"), ("line", "line"), ("major", "major")])
    def test_reads_how_far_caps_rise(self, tmp_path, value: str, expected: str) -> None:
        (tmp_path / ".git").mkdir()
        write(tmp_path, f"version: 1\nupgrade:\n  raise-caps-to: {value}\n")

        assert load_upgrade_config(tmp_path).raise_caps_to is CapReach(expected)

    def test_no_file_or_no_block_means_no_defaults(self, tmp_path) -> None:
        (tmp_path / ".git").mkdir()
        assert load_upgrade_config(tmp_path) == UpgradeConfig()

        write(tmp_path, "version: 1\n")
        assert load_upgrade_config(tmp_path) == UpgradeConfig()

    @pytest.mark.parametrize(
        "block",
        [
            "upgrade:\n  limit: 0\n",
            "upgrade:\n  limit: many\n",
            'upgrade:\n  test-command: ""\n',
            "upgrade:\n  retries: 2\n",
            "upgrade:\n  raise-caps-to: minor\n",
        ],
    )
    def test_a_block_that_breaks_the_schema_is_refused(self, tmp_path, block: str) -> None:
        (tmp_path / ".git").mkdir()
        write(tmp_path, f"version: 1\n{block}")

        with pytest.raises(InvalidPolicyFile):
            load_upgrade_config(tmp_path)

    def test_the_policy_block_still_loads_beside_it(self, tmp_path) -> None:
        path = write(tmp_path, "version: 1\nupgrade:\n  limit: 2\npolicy:\n  cooldown:\n    days: 5\n")

        policy, _ = load_project_policy(path, date(2026, 11, 7))

        assert policy.cooldown_days == 5


class TestLoadPrivateNames:
    DEFAULT = "https://registry.npmjs.org"
    PYPI_DEFAULT = "https://pypi.org/simple"

    @staticmethod
    def settings(**fields) -> Settings:
        return Settings(**fields)

    def test_no_file_and_no_routed_package_makes_nothing_private(self):
        names = load_private_names(None, self.settings())

        assert names.patterns == ()
        assert names.shared_with == frozenset()

    def test_the_listed_globs_and_the_services_shared_with_are_read(self, tmp_path):
        path = write(
            tmp_path,
            "version: 1\nregistries:\n  private-packages: ['acme-*', '@acme/*']\n"
            "  share-private-names-with: [osv, changelog-iq]\n",
        )

        names = load_private_names(path, self.settings())

        assert names.patterns == ("acme-*", "@acme/*")
        assert names.shared_with == {EgressService.OSV, EgressService.CHANGELOG_IQ}

    def test_sharing_with_github_still_loads_and_shares_with_nobody(self, tmp_path):
        path = write(tmp_path, "version: 1\nregistries:\n  share-private-names-with: [github]\n")

        assert load_private_names(path, self.settings()).shared_with == frozenset()

    def test_a_scope_routed_to_another_registry_is_private_without_being_listed(self):
        names = load_private_names(None, self.settings(npm_scoped_registries={"@acme": "https://npm.acme.example"}))

        assert names.covers("@acme/lib")
        assert names.inferred("@acme/lib")
        assert names.patterns == ()
        assert not names.covers("lodash")

    def test_a_scope_routed_to_the_default_registry_is_not_private(self):
        settings = self.settings(npm_scoped_registries={"@types": self.DEFAULT})

        assert not load_private_names(None, settings).covers("@types/node")

    def test_a_pypi_package_pinned_to_another_index_is_private_and_only_that_name(self):
        names = load_private_names(None, self.settings(pypi_package_indexes={"acme-lib": "https://pkgs.test/simple"}))

        assert names.covers("acme-lib") and names.inferred("acme-lib")
        assert not names.covers("acme-lib-extras")
        assert not names.covers("requests")

    def test_a_pypi_package_pinned_to_the_default_index_is_not_private(self):
        settings = self.settings(pypi_package_indexes={"requests": self.PYPI_DEFAULT})

        assert not load_private_names(None, settings).covers("requests")

    def test_public_packages_clear_a_routed_name_but_never_a_listed_one(self, tmp_path):
        path = write(
            tmp_path,
            "version: 1\nregistries:\n  private-packages: ['torch-internal']\n  public-packages: ['torch*']\n",
        )
        pins = {"torch": "https://download.pytorch.org/whl/simple", "torch-internal": "https://pkgs.test/simple"}

        names = load_private_names(path, self.settings(pypi_package_indexes=pins))

        assert not names.covers("torch")
        assert not names.inferred("torch")
        assert names.covers("torch-internal")

    def test_a_file_without_a_registries_block_lists_nothing(self, tmp_path):
        path = write(tmp_path, "version: 1\npolicy:\n  cooldown:\n    days: 3\n")

        assert load_private_names(path, self.settings()).patterns == ()

    @pytest.mark.parametrize(
        "block",
        [
            "share-private-names-with: [pypistats]",
            "private-packages: ''",
            "private-packages: [a, a]",
            "public-packages: [a, a]",
            "unknown: 1",
        ],
        ids=["unknown service", "not a list", "duplicate glob", "duplicate public glob", "unknown key"],
    )
    def test_a_registries_block_that_breaks_the_schema_is_refused(self, tmp_path, block):
        path = write(tmp_path, f"version: 1\nregistries:\n  {block}\n")

        with pytest.raises(InvalidPolicyFile):
            load_private_names(path, self.settings())


class TestLoadGateConfig:
    def test_the_block_becomes_a_gate(self, tmp_path):
        path = write(tmp_path, "version: 1\ngate:\n  block: [lookalike]\n  warn: [deprecated]\n  allow: [request]\n")

        assert load_gate_config(path) == GateConfig(
            block=frozenset({"lookalike"}), warn=frozenset({"deprecated"}), allow=("request",)
        )

    def test_no_file_or_no_block_is_the_default_gate(self, tmp_path):
        assert load_gate_config(None) == GateConfig()
        assert load_gate_config(write(tmp_path, "version: 1\n")) == GateConfig()

    @pytest.mark.parametrize(
        "gate",
        ["block: [quarantined]", "block: [lookalike]\n  warn: [lookalike]", "unblock: []"],
    )
    def test_an_unknown_signal_a_repeated_one_and_an_unknown_key_are_refused(self, tmp_path, gate):
        with pytest.raises(InvalidPolicyFile):
            load_gate_config(write(tmp_path, f"version: 1\ngate:\n  {gate}\n"))

    def test_the_schema_and_the_rules_name_the_same_signals(self):
        schema = cast(dict[str, Any], schema_validator().schema)

        assert set(schema["$defs"]["gateSignals"]["items"]["enum"]) == set(GATE_SIGNALS)


class TestAppendHold:
    def test_the_entry_is_added_and_the_comments_survive(self, tmp_path):
        path = write(tmp_path, "# team rules\nversion: 1\nupgrade:\n  test-command: npm test  # fast\n")

        append_hold(tmp_path, ConfigHold("vite", "breaks the build"))

        text = path.read_text(encoding="utf-8")
        assert "# team rules" in text and "# fast" in text
        assert load_upgrade_config(tmp_path).holds == (ConfigHold("vite", "breaks the build"),)

    def test_a_missing_file_is_created_and_a_second_hold_of_a_package_replaces_the_reason(self, tmp_path):
        append_hold(tmp_path, ConfigHold("Zod", "first"))
        append_hold(tmp_path, ConfigHold("zod", "second"))
        append_hold(tmp_path, ConfigHold("vite", "other"))

        config = load_upgrade_config(tmp_path)

        assert config.holds == (ConfigHold("Zod", "second"), ConfigHold("vite", "other"))
        assert (tmp_path / CONFIG_FILE_NAME).read_text(encoding="utf-8").startswith("version: 1")

    def test_a_broken_file_is_not_rewritten(self, tmp_path):
        path = write(tmp_path, "version: 9\n")

        with pytest.raises(InvalidPolicyFile):
            append_hold(tmp_path, ConfigHold("vite", "x"))

        assert path.read_text(encoding="utf-8") == "version: 9\n"
