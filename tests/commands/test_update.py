"""Tests for update command and NPM adapter helper methods."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
import typer

from ossiq.commands.plan import (
    check_override_ignore_conflict,
    check_plan_overrides,
    parse_override_specs,
    warn_uninstallable_override_versions,
)
from ossiq.domain.common import ConstraintType
from ossiq.domain.project import ConstraintSource
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import ConfigHold, UpdateEntry, UpdatePlan
from ossiq.domain.version import PackageVersion, VersionsDifference
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.service.update.models import PlanOptions


class TestCommandUpdatePinWiring:
    def test_pin_all_true_passed_to_options(self) -> None:
        options = PlanOptions(project_path="/some/path", pin_all=True)
        assert options.pin_all is True

    def test_pin_all_false_by_default(self) -> None:
        options = PlanOptions(project_path="/some/path")
        assert options.pin_all is False


class TestParseOverrideSpecs:
    def test_simple_spec_parsed(self) -> None:
        assert parse_override_specs(["lodash==4.17.21"]) == (("lodash", "4.17.21"),)

    def test_scoped_npm_name_parsed(self) -> None:
        assert parse_override_specs(["@scope/pkg==1.2.3"]) == (("@scope/pkg", "1.2.3"),)

    def test_none_returns_empty(self) -> None:
        assert parse_override_specs(None) == ()

    def test_missing_separator_rejected(self) -> None:
        with pytest.raises(typer.BadParameter):
            parse_override_specs(["lodash@4.17.21"])

    def test_empty_version_rejected(self) -> None:
        with pytest.raises(typer.BadParameter):
            parse_override_specs(["lodash=="])

    def test_empty_name_rejected(self) -> None:
        with pytest.raises(typer.BadParameter):
            parse_override_specs(["==1.2.3"])

    def test_duplicate_same_version_deduped(self) -> None:
        assert parse_override_specs(["lodash==4.17.21", "lodash==4.17.21"]) == (("lodash", "4.17.21"),)

    def test_duplicate_conflicting_versions_rejected(self) -> None:
        with pytest.raises(typer.BadParameter):
            parse_override_specs(["lodash==4.17.21", "lodash==4.17.20"])

    def test_name_is_canonicalized(self) -> None:
        """--override now normalizes names, as --strategy-override and --ignore already did.
        Without it, `--override Requests==2.32.0` silently matched no record, because
        build_update_plan looks the override up by the record's canonical package_name."""
        assert parse_override_specs(["My_Package==1.0.0"]) == (("my-package", "1.0.0"),)
        assert parse_override_specs(["Requests==2.32.0"]) == (("requests", "2.32.0"),)

    def test_scoped_npm_name_keeps_its_scope(self) -> None:
        assert parse_override_specs(["@Scope/Pkg==1.2.3"]) == (("@scope/pkg", "1.2.3"),)

    def test_duplicates_that_differ_only_in_spelling_are_deduped(self) -> None:
        assert parse_override_specs(["Lodash==4.17.21", "lodash==4.17.21"]) == (("lodash", "4.17.21"),)

    def test_duplicates_that_differ_only_in_spelling_still_detect_a_conflict(self) -> None:
        with pytest.raises(typer.BadParameter):
            parse_override_specs(["Lodash==4.17.21", "lodash==4.17.20"])


class TestCheckOverrideIgnoreConflict:
    def test_disjoint_sets_pass(self) -> None:
        check_override_ignore_conflict((("lodash", "4.17.21"),), ("express",))

    def test_conflicting_package_rejected(self) -> None:
        with pytest.raises(typer.BadParameter):
            check_override_ignore_conflict((("lodash", "4.17.21"),), ("lodash",))

    def test_conflict_detected_across_spellings(self) -> None:
        """Both sides are canonicalized, so an --ignore spelled differently from the --override
        still conflicts — ProjectSources normalizes --ignore anyway."""
        with pytest.raises(typer.BadParameter):
            check_override_ignore_conflict((("my-package", "1.0.0"),), ("My_Package",))


class TestWarnUninstallableOverrideVersions:
    """A forced version `apply` cannot install is named before `apply` hits it."""

    CUTOFF = ReleaseCutoff("uv exclude-newer", default=datetime(2026, 9, 18, tzinfo=UTC))

    def sources(self, release_cutoff: ReleaseCutoff | None) -> MagicMock:
        sources = MagicMock()
        sources.release_cutoff = release_cutoff
        sources.packages_registry.package_versions.return_value = [
            PackageVersion(
                version=version,
                license=None,
                package_url=f"https://pypi.org/project/idna/{version}/",
                declared_dependencies={},
                published_date_iso=published,
            )
            for version, published in (("3.7", "2026-04-01T00:00:00Z"), ("3.10", "2026-09-25T00:00:00Z"))
        ]
        return sources

    def scan_result(self) -> ScanResult:
        record = ScanRecord(
            package_name="idna",
            dependency_name="idna",
            is_optional_dependency=False,
            installed_version="3.7",
            latest_version=None,
            versions_diff_index=VersionsDifference("3.7", "3.7", 0, diff_name="LATEST"),
            time_lag_days=None,
            releases_lag=None,
            cve=[],
            constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml"),
            version_constraint=None,
        )
        return ScanResult(
            project_name="p",
            packages_registry="PYPI",
            project_path="/tmp/p",
            production_packages=[record],
            optional_packages=[],
            transitive_packages=[],
        )

    PUBLISHED = datetime(2026, 9, 25, tzinfo=UTC)

    def plan(self, version: str, published_past_cutoff: datetime | None = None) -> UpdatePlan:
        """A plan forcing idna to `version`; the plan, not the warning, decides whether the cutoff refuses it."""
        entry = UpdateEntry(
            package_name="idna",
            current_version="3.7",
            recommended_version=version,
            is_direct=True,
            reason=None,
            is_forced=True,
            published_past_cutoff=published_past_cutoff,
        )
        return UpdatePlan(
            project_name="p",
            project_path="/tmp/p",
            registry_type="PYPI",
            package_manager_name="uv",
            direct_entries=[entry],
            transitive_entries=[],
        )

    def warn(self, sources: MagicMock, version: str, published_past_cutoff: datetime | None = None) -> None:
        plan = self.plan(version, published_past_cutoff)
        warn_uninstallable_override_versions(sources, self.scan_result(), plan, (("idna", version),))

    def test_override_past_the_release_cutoff_is_named(self, capsys) -> None:
        self.warn(self.sources(self.CUTOFF), "3.10", self.PUBLISHED)
        err = capsys.readouterr().err
        assert "published after the uv exclude-newer cutoff" in err
        assert "will refuse to install it until the cutoff passes" in err

    def test_a_cutoff_with_an_exception_setting_names_where_the_exception_goes(self, capsys) -> None:
        cutoff = ReleaseCutoff(
            "uv exclude-newer",
            default=datetime(2026, 9, 18, tzinfo=UTC),
            exception_setting="[tool.uv] exclude-newer-package",
        )

        self.warn(self.sources(cutoff), "3.10", self.PUBLISHED)

        err = capsys.readouterr().err
        assert "adding it to [tool.uv] exclude-newer-package so it installs" in err
        assert "will refuse" not in err

    def test_override_inside_the_release_cutoff_is_quiet(self, capsys) -> None:
        self.warn(self.sources(self.CUTOFF), "3.7")
        assert capsys.readouterr().err == ""

    def test_without_a_release_cutoff_a_recent_override_is_quiet(self, capsys) -> None:
        self.warn(self.sources(None), "3.10", self.PUBLISHED)
        assert capsys.readouterr().err == ""

    def test_unknown_version_is_still_named(self, capsys) -> None:
        self.warn(self.sources(self.CUTOFF), "9.9")
        assert "version not found in the registry" in capsys.readouterr().err


def test_an_override_of_a_held_package_is_refused(capsys) -> None:
    plan = MagicMock(unknown_override_packages=(), held_by_config=[ConfigHold("vite", "breaks the build")])
    options = PlanOptions(project_path=".", overrides=(("vite", "2.0.0"),))

    with pytest.raises(typer.Exit):
        check_plan_overrides(MagicMock(), MagicMock(), plan, options)

    assert "breaks the build" in capsys.readouterr().err
