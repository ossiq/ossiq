"""Tests for service/project/coverage.py."""

import pytest

from ossiq.domain.common import ConstraintType
from ossiq.domain.diagnostics import SignalCoverage
from ossiq.domain.project import ConstraintSource
from ossiq.domain.repository import RepositoryStatus
from ossiq.domain.version import VersionsDifference
from ossiq.service.project.coverage import classify_signal_coverage, coverage_gaps
from ossiq.service.project.models import ScanRecord

CONSTRAINT = ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml")
DIFF = VersionsDifference("1.0.0", "2.0.0", 2, diff_name="minor")


def make_record(name: str, coverage: SignalCoverage = SignalCoverage.FULL) -> ScanRecord:
    return ScanRecord(
        package_name=name,
        dependency_name=name,
        is_optional_dependency=False,
        installed_version="1.0.0",
        latest_version="2.0.0",
        versions_diff_index=DIFF,
        time_lag_days=None,
        releases_lag=0,
        cve=[],
        constraint_info=CONSTRAINT,
        signal_coverage=coverage,
    )


class TestClassifySignalCoverage:
    @pytest.mark.parametrize(
        ("status", "expected"),
        [
            (RepositoryStatus.FOUND, SignalCoverage.FULL),
            (RepositoryStatus.NO_REPOSITORY, SignalCoverage.NO_REPOSITORY),
            (RepositoryStatus.UNSUPPORTED_HOST, SignalCoverage.UNSUPPORTED_HOST),
            (RepositoryStatus.UNAVAILABLE, SignalCoverage.REPOSITORY_UNAVAILABLE),
            (None, SignalCoverage.REPOSITORY_UNAVAILABLE),
        ],
    )
    def test_each_answer_from_changelog_iq_names_its_coverage(self, status, expected) -> None:
        assert classify_signal_coverage(status) == expected

    def test_a_package_that_was_never_asked_about_is_withheld_not_unreachable(self) -> None:
        # Nothing was asked, so nothing can have failed: calling it unreachable would send the reader
        # to debug a network that was never used.
        assert classify_signal_coverage(None, withheld=True) == SignalCoverage.WITHHELD

    def test_a_repository_without_commit_statistics(self) -> None:
        state = classify_signal_coverage(RepositoryStatus.FOUND, commits_expected=True, has_commits=False)
        assert state == SignalCoverage.ACTIVITY_UNAVAILABLE

    def test_a_repository_with_commit_statistics(self) -> None:
        state = classify_signal_coverage(RepositoryStatus.FOUND, commits_expected=True, has_commits=True)
        assert state == SignalCoverage.FULL

    def test_a_channel_that_never_ran_is_not_a_gap(self) -> None:
        # Under --no-stability nothing is asked. A flag the user set is not missing data, so
        # the whole project would otherwise light up as degraded.
        state = classify_signal_coverage(RepositoryStatus.FOUND, commits_expected=False, has_commits=False)
        assert state == SignalCoverage.FULL

    def test_an_unread_repository_outranks_missing_commit_statistics(self) -> None:
        # Both are missing; the panel names the one that explains the other.
        state = classify_signal_coverage(RepositoryStatus.UNAVAILABLE, commits_expected=True, has_commits=False)
        assert state == SignalCoverage.REPOSITORY_UNAVAILABLE


class TestCoverageGaps:
    def test_fully_covered_project_reports_no_gaps(self) -> None:
        records = [make_record("a"), make_record("b")]
        assert coverage_gaps(records) == {}

    def test_groups_by_state_and_sorts_names(self) -> None:
        records = [
            make_record("zeta", SignalCoverage.UNSUPPORTED_HOST),
            make_record("alpha", SignalCoverage.UNSUPPORTED_HOST),
            make_record("orphan", SignalCoverage.NO_REPOSITORY),
            make_record("covered"),
        ]

        assert coverage_gaps(records) == {
            SignalCoverage.UNSUPPORTED_HOST: ["alpha", "zeta"],
            SignalCoverage.NO_REPOSITORY: ["orphan"],
        }

    def test_one_package_listed_once(self) -> None:
        # A package can appear in both the production and development lists; the panel names it
        # once, or the counts read higher than the project's dependency count.
        records = [
            make_record("shared", SignalCoverage.NO_REPOSITORY),
            make_record("shared", SignalCoverage.NO_REPOSITORY),
        ]

        assert coverage_gaps(records) == {SignalCoverage.NO_REPOSITORY: ["shared"]}
