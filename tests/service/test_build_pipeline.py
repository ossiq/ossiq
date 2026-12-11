"""
Tests for the pure pipeline helpers in service/project/ and service/common/package_versions.py.

All functions here are data-in / data-out — zero network mocks needed.
"""

from dataclasses import replace
from datetime import UTC, datetime
from unittest.mock import MagicMock

from packaging.version import Version

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry, SignalCoverage
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.package import Package
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.privacy import EgressService, PrivateNames
from ossiq.domain.project import ConstraintSource, IncomingEdge, InstalledCopy
from ossiq.domain.repository import Repository
from ossiq.domain.version import PackageVersion, VersionsDifference
from ossiq.risk.maintenance import NO_DEPRECATION, DeprecationEvidence, DeprecationSignal
from ossiq.service.common.package_versions import filter_versions_between
from ossiq.service.project.models import DependencyDescriptor, PrefetchedData, ScanRecord
from ossiq.service.project.recommendations import (
    apply_conflicts,
    apply_recommendations,
    clamp_recommendations,
    settle_transitive_picks,
)
from ossiq.service.project.records import build_records
from ossiq.service.project.stability import RemoteMaintenance, RepositoryStability
from ossiq.solver.dependencies_solver import (
    EMPTY_OUTPUT,
    ConstraintConflict,
    SolverOutput,
)

_CONSTRAINT = ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml")
_DIFF = VersionsDifference("1.0.0", "2.0.0", 2, diff_name="minor")


def make_dep(name: str, version: str = "1.0.0", alias: str | None = None) -> DependencyDescriptor:
    return DependencyDescriptor(
        name=alias or name,
        canonical_name=name,
        version=version,
        is_optional=False,
        dependency_path=None,
        version_constraint=None,
        constraint_info=_CONSTRAINT,
    )


def make_package(name: str, latest: str = "2.0.0") -> Package:
    return Package(
        registry=ProjectPackagesRegistry.PYPI,
        name=name,
        latest_version=latest,
        next_version=None,
        repo_url=None,
        author=None,
        homepage_url=None,
        description=None,
        package_url=f"https://pypi.org/project/{name}/",
    )


def make_repository() -> Repository:
    return Repository(provider="GITHUB", name="repo", owner="owner", description=None, html_url=None)


def make_pv(version: str) -> PackageVersion:
    return PackageVersion(
        version=version,
        license="MIT",
        package_url="https://pypi.org/...",
        declared_dependencies={},
        published_date_iso="2024-01-01T00:00:00",
    )


def make_version_rules() -> MagicMock:
    rules = MagicMock()
    rules.package_registry = ProjectPackagesRegistry.PYPI
    rules.difference_versions.return_value = _DIFF

    def _compare(v1: str, v2: str) -> int:
        a, b = Version(v1), Version(v2)
        return -1 if a < b else (1 if a > b else 0)

    def _newest(candidates):
        as_list = list(candidates)
        return max(as_list, key=lambda pv: Version(pv.version)) if as_list else None

    rules.compare_versions.side_effect = _compare
    rules.newest_version.side_effect = _newest
    return rules


def make_prefetched(packages: dict[str, Package], pairs: list[tuple[str, str]]) -> PrefetchedData:
    return PrefetchedData(
        packages_info=packages,
        cve_map={},
        versions_since_map={(name, ver): [make_pv(ver)] for name, ver in pairs},
        repositories_info={},
    )


def make_record(name: str, installed: str = "1.0.0") -> ScanRecord:
    return ScanRecord(
        package_name=name,
        dependency_name=name,
        is_optional_dependency=False,
        installed_version=installed,
        latest_version="2.0.0",
        versions_diff_index=_DIFF,
        time_lag_days=None,
        releases_lag=0,
        cve=[],
        constraint_info=_CONSTRAINT,
    )


# ============================================================================
# build_records
# ============================================================================


class TestBuildRecords:
    def test_empty_descriptors_returns_empty_list(self):
        records = build_records([], make_version_rules(), make_prefetched({}, []))
        assert records == []

    def test_returns_one_record_per_descriptor(self):
        pkg = make_package("requests")
        records = build_records(
            [make_dep("requests")],
            make_version_rules(),
            make_prefetched({"requests": pkg}, [("requests", "1.0.0")]),
        )
        assert len(records) == 1

    def test_package_name_is_canonical_dependency_name_is_alias(self):
        pkg = make_package("requests")
        dep = make_dep("requests", alias="requests-alias")
        records = build_records(
            [dep],
            make_version_rules(),
            make_prefetched({"requests": pkg}, [("requests", "1.0.0")]),
        )
        assert records[0].package_name == "requests"
        assert records[0].dependency_name == "requests-alias"

    def test_signal_coverage_is_set_from_the_repo_url_and_what_came_back(self):
        # The pipeline half of the coverage panel: without this, a GitLab package and a GitHub
        # package whose fetch failed both reach the renderer as an indistinguishable `None`.
        gitlab = make_package("gitlab-pkg")
        gitlab.repo_url = "https://gitlab.com/owner/repo"
        orphan = make_package("orphan-pkg")
        missing = make_package("missing-pkg")
        missing.repo_url = "https://github.com/owner/repo"

        records = build_records(
            [make_dep(name) for name in ("gitlab-pkg", "orphan-pkg", "missing-pkg")],
            make_version_rules(),
            make_prefetched(
                {"gitlab-pkg": gitlab, "orphan-pkg": orphan, "missing-pkg": missing},
                [(name, "1.0.0") for name in ("gitlab-pkg", "orphan-pkg", "missing-pkg")],
            ),
        )

        assert [r.signal_coverage for r in records] == [
            SignalCoverage.UNSUPPORTED_HOST,
            SignalCoverage.NO_REPOSITORY,
            SignalCoverage.REPOSITORY_UNAVAILABLE,
        ]

    def test_a_private_package_is_flagged_has_no_registry_page_and_reads_as_withheld(self):
        private, public = make_package("@acme/lib"), make_package("lodash")
        for package in (private, public):
            package.repo_url = f"https://github.com/owner/{package.name.rpartition('/')[2]}"
            package.package_url = f"https://www.npmjs.com/package/{package.name}/"
        prefetched = make_prefetched(
            {"@acme/lib": private, "lodash": public}, [("@acme/lib", "1.0.0"), ("lodash", "1.0.0")]
        )
        prefetched.private_names = PrivateNames(patterns=("@acme/*",))

        acme, lodash = build_records([make_dep("@acme/lib"), make_dep("lodash")], make_version_rules(), prefetched)

        assert (acme.is_private, acme.package_url, acme.signal_coverage) == (True, None, SignalCoverage.WITHHELD)
        assert (lodash.is_private, lodash.package_url) == (False, "https://www.npmjs.com/package/lodash/")
        assert lodash.signal_coverage == SignalCoverage.REPOSITORY_UNAVAILABLE

    def test_a_private_package_the_project_shares_with_github_is_not_withheld(self):
        package = make_package("@acme/lib")
        package.repo_url = "https://github.com/owner/lib"
        prefetched = make_prefetched({"@acme/lib": package}, [("@acme/lib", "1.0.0")])
        prefetched.private_names = PrivateNames(patterns=("@acme/*",), shared_with=frozenset({EgressService.GITHUB}))

        (record,) = build_records([make_dep("@acme/lib")], make_version_rules(), prefetched)

        assert record.is_private
        assert record.signal_coverage == SignalCoverage.REPOSITORY_UNAVAILABLE

    def test_commit_gap_is_reported_for_direct_deps_only(self):
        # Commits are fetched for direct dependencies alone, so a transitive package without them
        # is out of scope, not degraded — otherwise every graph would report as half-measured.
        direct = make_package("direct-pkg")
        direct.repo_url = "https://github.com/owner/direct"
        deep = make_package("deep-pkg")
        deep.repo_url = "https://github.com/owner/deep"

        prefetched = make_prefetched(
            {"direct-pkg": direct, "deep-pkg": deep},
            [("direct-pkg", "1.0.0"), ("deep-pkg", "1.0.0")],
        )
        prefetched.repositories_info = {
            "https://github.com/owner/direct": make_repository(),
            "https://github.com/owner/deep": make_repository(),
        }
        # Some commits came back this scan, so the channel demonstrably ran — but not for these.
        prefetched.commits = {"https://github.com/owner/other": [{"commit": {}}]}

        deep_dep = make_dep("deep-pkg")
        deep_dep = replace(deep_dep, dependency_path=["direct-pkg"])
        records = build_records([make_dep("direct-pkg"), deep_dep], make_version_rules(), prefetched)

        assert [r.signal_coverage for r in records] == [
            SignalCoverage.ACTIVITY_UNAVAILABLE,
            SignalCoverage.FULL,
        ]

    def test_a_remote_verdict_counts_as_measured_and_its_deprecation_replaces_the_local_one(self):
        # Under changelog IQ no commits are fetched here: the verdict is the signal, and it already
        # holds the README and pinned-issue evidence this machine never read.
        measured = make_package("measured-pkg")
        measured.repo_url = "https://github.com/owner/measured"
        unanswered = make_package("unanswered-pkg")
        unanswered.repo_url = "https://github.com/owner/unanswered"
        prefetched = make_prefetched(
            {"measured-pkg": measured, "unanswered-pkg": unanswered},
            [("measured-pkg", "1.0.0"), ("unanswered-pkg", "1.0.0")],
        )
        prefetched.repositories_info = {
            "https://github.com/owner/measured": make_repository(),
            "https://github.com/owner/unanswered": make_repository(),
        }
        evidence = DeprecationEvidence(frozenset({DeprecationSignal.README_MARKED}), "successor-pkg")
        prefetched.remote_maintenance = {
            "measured-pkg": RemoteMaintenance(RepositoryStability(commits_sampled=9), evidence, None)
        }

        records = build_records(
            [make_dep("measured-pkg"), make_dep("unanswered-pkg")], make_version_rules(), prefetched
        )

        assert [r.signal_coverage for r in records] == [SignalCoverage.FULL, SignalCoverage.ACTIVITY_UNAVAILABLE]
        assert records[0].deprecation is evidence
        assert records[1].deprecation is not None and not records[1].deprecation.signals

    def test_a_verdict_the_server_could_not_measure_is_a_gap_not_a_clean_bill(self):
        package = make_package("quiet-pkg")
        package.repo_url = "https://github.com/owner/quiet"
        prefetched = make_prefetched({"quiet-pkg": package}, [("quiet-pkg", "1.0.0")])
        prefetched.repositories_info = {"https://github.com/owner/quiet": make_repository()}
        prefetched.remote_maintenance = {"quiet-pkg": RemoteMaintenance(None, NO_DEPRECATION, None)}

        (record,) = build_records([make_dep("quiet-pkg")], make_version_rules(), prefetched)

        assert record.signal_coverage is SignalCoverage.ACTIVITY_UNAVAILABLE

    def test_a_package_changelogiq_gave_no_answer_for_is_a_gap(self):
        # The channel ran (an empty dict, not None), so a direct dependency missing from it is degraded;
        # only a channel that never ran, as under --disable-ossiq-api or --no-stability, is not.
        package = make_package("direct-pkg")
        package.repo_url = "https://github.com/owner/direct"
        prefetched = make_prefetched({"direct-pkg": package}, [("direct-pkg", "1.0.0")])
        prefetched.repositories_info = {"https://github.com/owner/direct": make_repository()}
        prefetched.remote_maintenance = {}

        (record,) = build_records([make_dep("direct-pkg")], make_version_rules(), prefetched)

        assert record.signal_coverage is SignalCoverage.ACTIVITY_UNAVAILABLE

    def test_installed_version_matches_descriptor(self):
        pkg = make_package("django")
        records = build_records(
            [make_dep("django", version="4.2.0")],
            make_version_rules(),
            make_prefetched({"django": pkg}, [("django", "4.2.0")]),
        )
        assert records[0].installed_version == "4.2.0"

    def test_cves_threaded_from_prefetched_map(self):
        pkg = make_package("vuln-pkg")
        cve = CVE(
            id="CVE-2024-9999",
            cve_ids=("CVE-2024-9999",),
            source=CveDatabase.OSV,
            package_name="vuln-pkg",
            package_registry=ProjectPackagesRegistry.PYPI,
            summary="Test",
            severity=Severity.HIGH,
            affected_versions=("1.0.0",),
            affected_ranges=(),
            published="2024-01-01",
            link="https://osv.dev/CVE-2024-9999",
        )
        prefetched = PrefetchedData(
            packages_info={"vuln-pkg": pkg},
            cve_map={("vuln-pkg", "1.0.0"): {cve}},
            versions_since_map={("vuln-pkg", "1.0.0"): [make_pv("1.0.0")]},
            repositories_info={},
        )
        records = build_records([make_dep("vuln-pkg")], make_version_rules(), prefetched)
        assert len(records[0].cve) == 1
        assert records[0].cve[0].id == "CVE-2024-9999"

    def test_multiple_descriptors_produces_matching_records(self):
        packages = {"a": make_package("a"), "b": make_package("b")}
        pairs = [("a", "1.0.0"), ("b", "1.0.0")]
        records = build_records(
            [make_dep("a"), make_dep("b")],
            make_version_rules(),
            make_prefetched(packages, pairs),
        )
        assert [r.package_name for r in records] == ["a", "b"]


# ============================================================================
# apply_conflicts
# ============================================================================


class TestApplyConflicts:
    def test_no_conflicts_leaves_records_unchanged(self):
        record = make_record("requests")
        apply_conflicts(EMPTY_OUTPUT, [record])
        assert record.constraint_conflict == []

    def test_conflict_written_to_matching_record(self):
        record = make_record("django")
        conflict = ConstraintConflict(package_name="django", conflicting_constraints=[">=3.0", "<2.0"])
        output = SolverOutput(recommendations={}, reasons={}, conflicts=[conflict])

        apply_conflicts(output, [record])

        assert record.constraint_conflict == [">=3.0", "<2.0"]

    def test_unrelated_package_not_affected(self):
        django = make_record("django")
        requests = make_record("requests")
        conflict = ConstraintConflict(package_name="django", conflicting_constraints=[">=3.0", "<2.0"])
        output = SolverOutput(recommendations={}, reasons={}, conflicts=[conflict])

        apply_conflicts(output, [django, requests])

        assert requests.constraint_conflict == []

    def test_empty_records_list_is_safe(self):
        conflict = ConstraintConflict(package_name="x", conflicting_constraints=[">=1"])
        output = SolverOutput(recommendations={}, reasons={}, conflicts=[conflict])
        apply_conflicts(output, [])


# ============================================================================
# apply_recommendations
# ============================================================================


class TestApplyRecommendations:
    def test_recommendation_written_to_matching_record(self):
        record = make_record("requests", installed="1.0.0")
        output = SolverOutput(recommendations={"requests": "2.0.0"}, reasons={})

        apply_recommendations([record], output)

        assert record.recommended_version == "2.0.0"

    def test_no_recommendation_leaves_field_none(self):
        record = make_record("requests")
        apply_recommendations([record], EMPTY_OUTPUT)
        assert record.recommended_version is None

    def test_skip_current_suppresses_same_version(self):
        record = make_record("requests", installed="2.0.0")
        output = SolverOutput(recommendations={"requests": "2.0.0"}, reasons={})

        apply_recommendations([record], output, skip_current=True)

        assert record.recommended_version is None

    def test_skip_current_false_writes_same_version(self):
        record = make_record("requests", installed="2.0.0")
        output = SolverOutput(recommendations={"requests": "2.0.0"}, reasons={})

        apply_recommendations([record], output, skip_current=False)

        assert record.recommended_version == "2.0.0"

    def test_unrelated_package_not_written(self):
        django = make_record("django")
        output = SolverOutput(recommendations={"requests": "2.0.0"}, reasons={})

        apply_recommendations([django], output)

        assert django.recommended_version is None


# ============================================================================
# clamp_recommendations
# ============================================================================

FIXED_NOW = datetime(2024, 6, 1, tzinfo=UTC)
PUBLISHED_OLD = "2024-01-01T00:00:00Z"
PUBLISHED_FRESH = "2024-05-30T00:00:00Z"


def make_npm_registry(versions_by_name: dict[str, list[PackageVersion]]) -> MagicMock:
    registry = MagicMock()
    registry.package_registry = ProjectPackagesRegistry.NPM
    registry.package_versions.side_effect = lambda name: versions_by_name.get(name, [])

    def compare(v1: str, v2: str) -> int:
        p1, p2 = Version(v1), Version(v2)
        return -1 if p1 < p2 else (1 if p1 > p2 else 0)

    registry.compare_versions.side_effect = compare
    return registry


def make_dated_pv(version: str, published: str = PUBLISHED_OLD) -> PackageVersion:
    return PackageVersion(
        version=version,
        license="MIT",
        package_url="https://registry.npmjs.org/...",
        declared_dependencies={},
        published_date_iso=published,
    )


def make_clamp_record(
    name: str,
    installed: str,
    constraint: str | None,
    recommended: str | None,
    constraint_type: ConstraintType = ConstraintType.DECLARED,
) -> ScanRecord:
    record = make_record(name, installed=installed)
    record.version_constraint = constraint
    record.recommended_version = recommended
    record.recommended_version_reason = MagicMock()
    record.constraint_info = ConstraintSource(type=constraint_type, source_file="package.json")
    return record


class TestClampRecommendations:
    def clamp(self, records: list[ScanRecord], registry: MagicMock, **kwargs) -> None:
        clamp_recommendations(records, registry, prereleases=Prereleases(), now=FIXED_NOW, **kwargs)

    def test_alias_range_violation_clamped_to_newest_in_range(self):
        registry = make_npm_registry(
            {"uuid": [make_dated_pv("7.0.0"), make_dated_pv("7.0.3"), make_dated_pv("11.0.0"), make_dated_pv("14.0.1")]}
        )
        record = make_clamp_record("uuid", "7.0.0", "npm:uuid@^7.0.0", "14.0.1")

        self.clamp([record], registry)

        assert record.recommended_version == "7.0.3"
        assert record.recommended_version_reason is None

    def test_a_range_under_more_releases_than_the_candidate_cap_still_clamps(self):
        releases = [make_dated_pv(f"7.0.{patch}") for patch in range(4)] + [
            make_dated_pv(f"8.{m}.0") for m in range(40)
        ]
        registry = make_npm_registry({"uuid": releases})
        record = make_clamp_record("uuid", "7.0.0", "npm:uuid@^7.0.0", "8.39.0")

        self.clamp([record], registry)

        assert record.recommended_version == "7.0.3"

    def test_alias_pin_violation_clamped_to_pin(self):
        registry = make_npm_registry({"chalk": [make_dated_pv("4.1.2"), make_dated_pv("5.3.0")]})
        record = make_clamp_record("chalk", "4.1.2", "npm:chalk@4.1.2", "5.3.0", constraint_type=ConstraintType.PINNED)

        self.clamp([record], registry)

        assert record.recommended_version == "4.1.2"

    def test_in_range_recommendation_untouched_with_reason(self):
        registry = make_npm_registry({"ms": [make_dated_pv("0.7.3"), make_dated_pv("2.1.3")]})
        record = make_clamp_record("ms", "2.1.3", "npm:ms@*", "2.1.3")

        self.clamp([record], registry)

        assert record.recommended_version == "2.1.3"
        assert record.recommended_version_reason is not None

    def test_downgrade_within_wide_range_clamped_up(self):
        registry = make_npm_registry({"ms": [make_dated_pv("0.7.3"), make_dated_pv("2.1.3")]})
        record = make_clamp_record("ms", "2.1.3", "npm:ms@*", "0.7.3")

        self.clamp([record], registry)

        assert record.recommended_version == "2.1.3"

    def test_non_alias_reverse_contamination_clamped_up(self):
        registry = make_npm_registry(
            {"chalk": [make_dated_pv("4.1.2"), make_dated_pv("5.0.0"), make_dated_pv("5.3.0")]}
        )
        record = make_clamp_record("chalk", "5.0.0", ">4.1.2 <=5.3.0", "4.1.2")

        self.clamp([record], registry)

        assert record.recommended_version == "5.3.0"

    def test_rewrite_pinned_exempts_non_alias_pin(self):
        registry = make_npm_registry({"chalk": [make_dated_pv("4.1.2"), make_dated_pv("5.3.0")]})
        record = make_clamp_record("chalk", "4.1.2", "4.1.2", "5.3.0", constraint_type=ConstraintType.PINNED)

        self.clamp([record], registry, rewrite_pinned=True)

        assert record.recommended_version == "5.3.0"

    def test_rewrite_pinned_still_clamps_alias_pin(self):
        registry = make_npm_registry({"chalk": [make_dated_pv("4.1.2"), make_dated_pv("5.3.0")]})
        record = make_clamp_record("chalk", "4.1.2", "npm:chalk@4.1.2", "5.3.0", constraint_type=ConstraintType.PINNED)

        self.clamp([record], registry, rewrite_pinned=True)

        assert record.recommended_version == "4.1.2"

    def test_no_version_in_range_drops_recommendation(self):
        registry = make_npm_registry({"chalk": [make_dated_pv("4.1.2"), make_dated_pv("5.3.0")]})
        record = make_clamp_record("chalk", "4.1.2", "npm:chalk@99.0.0", "5.3.0")

        self.clamp([record], registry)

        assert record.recommended_version is None

    def test_no_recommendation_is_noop(self):
        registry = make_npm_registry({})
        record = make_clamp_record("chalk", "4.1.2", "npm:chalk@4.1.2", None)

        self.clamp([record], registry)

        assert record.recommended_version is None
        registry.package_versions.assert_not_called()

    def test_no_constraint_is_noop(self):
        registry = make_npm_registry({})
        record = make_clamp_record("chalk", "4.1.2", None, "5.3.0")

        self.clamp([record], registry)

        assert record.recommended_version == "5.3.0"
        registry.package_versions.assert_not_called()

    def test_cooldown_prefers_aged_in_range_version(self):
        registry = make_npm_registry(
            {"chalk": [make_dated_pv("5.0.0", PUBLISHED_OLD), make_dated_pv("5.3.0", PUBLISHED_FRESH)]}
        )
        record = make_clamp_record("chalk", "5.0.0", "npm:chalk@^5.0.0", "6.0.0")

        self.clamp([record], registry, cooldown_period=7)

        assert record.recommended_version == "5.0.0"

    def test_cooldown_falls_back_to_fresh_when_only_option(self):
        registry = make_npm_registry(
            {"chalk": [make_dated_pv("5.0.0", PUBLISHED_FRESH), make_dated_pv("5.3.0", PUBLISHED_FRESH)]}
        )
        record = make_clamp_record("chalk", "5.0.0", "npm:chalk@^5.0.0", "6.0.0")

        self.clamp([record], registry, cooldown_period=7)

        assert record.recommended_version == "5.3.0"

    def test_re_fit_holds_to_the_records_other_hard_constraints(self):
        """5.3.0 is in the declared range but outside <5.2.0, which the original pick also had to meet."""
        registry = make_npm_registry({"chalk": [make_dated_pv("5.0.0"), make_dated_pv("5.3.0")]})
        record = make_clamp_record("chalk", "5.0.0", "npm:chalk@^5.0.0", "6.0.0")
        record.all_constraints = ["<5.2.0"]

        self.clamp([record], registry)

        assert record.recommended_version == "5.0.0"

    def test_re_fit_skips_a_release_the_validator_rejects(self):
        """The same check the solver's picks pass: a peer-breaking release is not a fallback either."""
        registry = make_npm_registry(
            {"chalk": [make_dated_pv("5.0.0"), make_dated_pv("5.2.0"), make_dated_pv("5.3.0")]}
        )
        record = make_clamp_record("chalk", "5.0.0", "npm:chalk@^5.0.0", "6.0.0")
        asked: list[tuple[str, str]] = []

        def validator(name: str, version: str) -> bool:
            asked.append((name, version))
            return version == "5.0.0"

        self.clamp([record], registry, validator=validator)

        assert record.recommended_version == "5.0.0"
        assert asked[0] == ("chalk", "5.3.0")

    def test_every_release_in_range_rejected_drops_the_recommendation(self):
        registry = make_npm_registry({"chalk": [make_dated_pv("5.0.0"), make_dated_pv("5.3.0")]})
        record = make_clamp_record("chalk", "5.0.0", "npm:chalk@^5.0.0", "6.0.0")

        self.clamp([record], registry, validator=lambda _name, _version: False)

        assert record.recommended_version is None

    def test_a_pick_that_needs_no_re_fit_is_not_validated_again(self):
        registry = make_npm_registry({"chalk": [make_dated_pv("5.0.0"), make_dated_pv("5.3.0")]})
        record = make_clamp_record("chalk", "5.0.0", "npm:chalk@^5.0.0", "5.3.0")
        validator = MagicMock(return_value=False)

        self.clamp([record], registry, validator=validator)

        assert record.recommended_version == "5.3.0"
        validator.assert_not_called()


# ============================================================================
# settle_transitive_picks
# ============================================================================


def nested_registry(
    versions_by_name: dict[str, list[PackageVersion]],
    requires: dict[tuple[str, str], dict[str, str]],
) -> MagicMock:
    registry = make_npm_registry(versions_by_name)
    registry.one_copy_per_name = False
    registry.package_version_requires.side_effect = lambda name, version: requires.get((name, version), {})
    registry.package_version_peers.side_effect = lambda name, version: {}

    def newest(candidates):
        as_list = list(candidates)
        return max(as_list, key=lambda p: Version(p.version)) if as_list else None

    registry.newest_version.side_effect = newest
    return registry


def copy_record(name: str, version: str, *edges: IncomingEdge, pick: str | None = None) -> ScanRecord:
    record = make_record(name, installed=version)
    record.installed_copies = [InstalledCopy(version, tuple(edges), _CONSTRAINT)]
    record.recommended_version = pick
    return record


class TestSettleTransitivePicks:
    """typescript-eslint pins its @typescript-eslint/* siblings exactly: a pick drags the family or stays."""

    def family(self, *, parser_held_by: str = "^8") -> tuple[MagicMock, ScanRecord, ScanRecord]:
        ts_eslint = copy_record(
            "typescript-eslint",
            "8.68.0",
            IncomingEdge("@vue/eslint-config-typescript", "14.9.0", "^8.68.0"),
            pick="8.71.0",
        )
        parser = copy_record(
            "@typescript-eslint/parser",
            "8.68.0",
            IncomingEdge("typescript-eslint", "8.68.0", "8.68.0"),
            IncomingEdge("eslint-plugin-vue", "10.11.1", parser_held_by, is_peer=True, optional=True),
        )
        registry = nested_registry(
            {"@typescript-eslint/parser": [make_dated_pv("8.68.0"), make_dated_pv("8.71.0")]},
            {("typescript-eslint", "8.71.0"): {"@typescript-eslint/parser": "8.71.0"}},
        )
        return registry, ts_eslint, parser

    def settle(self, registry: MagicMock, *records: ScanRecord) -> None:
        settle_transitive_picks(
            list(records), registry, prereleases=Prereleases(), installed_names=set(), now=FIXED_NOW
        )

    def test_a_pick_carries_the_family_moves_it_needs(self):
        registry, ts_eslint, parser = self.family()

        self.settle(registry, ts_eslint, parser)

        assert ts_eslint.recommended_version == "8.71.0"
        assert [
            (i.package_name, i.current_version, i.projected_version) for i in ts_eslint.update_transitive_impacts
        ] == [("@typescript-eslint/parser", "8.68.0", "8.71.0")]

    def test_a_pick_whose_family_cannot_follow_is_dropped_with_the_reason(self):
        registry, ts_eslint, parser = self.family(parser_held_by="8.68.0")

        self.settle(registry, ts_eslint, parser)

        assert ts_eslint.recommended_version is None
        (refused,) = ts_eslint.rejected_candidates
        assert refused.version == "8.71.0"

    def test_python_picks_are_left_alone(self):
        registry, ts_eslint, parser = self.family(parser_held_by="8.68.0")
        registry.one_copy_per_name = True

        self.settle(registry, ts_eslint, parser)

        assert ts_eslint.recommended_version == "8.71.0"
        registry.package_version_requires.assert_not_called()


# ============================================================================
# filter_versions_between
# ============================================================================


def _cmp(a: str, b: str) -> int:
    """Simple lexicographic comparator for test version strings like '1.0', '2.0'."""
    if a == b:
        return 0
    return -1 if a < b else 1


class TestFilterVersionsBetween:
    def test_returns_versions_in_range_inclusive(self):
        versions = ["1.0", "1.5", "2.0", "2.5", "3.0"]
        result = list(filter_versions_between(versions, "1.5", "2.5", _cmp))
        assert result == ["1.5", "2.0", "2.5"]

    def test_same_installed_and_latest_yields_nothing(self):
        result = list(filter_versions_between(["1.0", "2.0"], "1.0", "1.0", _cmp))
        assert result == []

    def test_versions_outside_range_excluded(self):
        versions = ["0.5", "1.0", "1.5", "2.0", "3.0"]
        result = list(filter_versions_between(versions, "1.0", "2.0", _cmp))
        assert "0.5" not in result
        assert "3.0" not in result

    def test_empty_versions_list_yields_nothing(self):
        result = list(filter_versions_between([], "1.0", "2.0", _cmp))
        assert result == []
