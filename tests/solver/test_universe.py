from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from unittest.mock import MagicMock

from packaging.version import Version as PV

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, AffectedRange, Severity
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.project import ConstraintSource
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.requirement_scope import RequirementScope
from ossiq.domain.version import PackageVersion, PeerDependency
from ossiq.solver.problem import CandidateVersion, PackageConstraint, SolverProblem
from ossiq.solver.universe import SolvablePool, parse_requires, relevant_constraints, requirements_with_peers

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _pv(
    version: str,
    *,
    published: str | None = "2024-01-01T00:00:00Z",
    yanked: bool = False,
    unpublished: bool = False,
    prerelease: bool = False,
    deprecated: bool = False,
    runtime_requirements: dict[str, str] | None = None,
) -> PackageVersion:
    return PackageVersion(
        version=version,
        license=None,
        package_url=f"https://example.com/{version}",
        declared_dependencies={},
        published_date_iso=published,
        is_yanked=yanked,
        is_unpublished=unpublished,
        is_prerelease=prerelease,
        is_deprecated=deprecated,
        runtime_requirements=runtime_requirements,
    )


class _FakeDep:
    """Minimal object satisfying the _DepLike Protocol."""

    def __init__(
        self,
        canonical_name: str,
        version: str,
        *,
        constraint: str | None = None,
        constraint_type: ConstraintType = ConstraintType.DECLARED,
        all_constraints: list[str] | None = None,
    ) -> None:
        self.canonical_name = canonical_name
        self.version = version
        self.version_constraint = constraint
        self.constraint_info = ConstraintSource(type=constraint_type, source_file="pyproject.toml")
        self.all_constraints = all_constraints or []


def _make_registry(versions_by_name: dict[str, list[PackageVersion]]) -> MagicMock:
    from ossiq.domain.common import ProjectPackagesRegistry

    registry = MagicMock(spec=AbstractPackageRegistryApi)
    registry.package_registry = ProjectPackagesRegistry.PYPI
    registry.package_versions.side_effect = lambda name: versions_by_name.get(name, [])

    def _cmp(v1: str, v2: str) -> int:
        p1, p2 = PV(v1), PV(v2)
        return -1 if p1 < p2 else (1 if p1 > p2 else 0)

    registry.compare_versions.side_effect = _cmp
    return registry


def _busy_past_cap() -> list[PackageVersion]:
    """urllib3's shape, busier: a capped 1.26 line under 40 newer 2.x releases."""
    return [*(_pv(f"1.26.{patch}") for patch in range(21)), *(_pv(f"2.{minor}.0") for minor in range(40))]


_FIXED_NOW = datetime(2024, 1, 31, 0, 0, 0, tzinfo=UTC)
_PUBLISH_30_DAYS_AGO = "2024-01-01T00:00:00Z"


# ---------------------------------------------------------------------------
# TestCandidateVersionFiltering
# ---------------------------------------------------------------------------


class TestCandidateVersionFiltering:
    def test_yanked_versions_excluded(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0", yanked=True), _pv("2.0.0")]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {})
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert versions == ["2.0.0"]

    def test_unpublished_versions_excluded(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0", unpublished=True), _pv("2.0.0")]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {})
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert versions == ["2.0.0"]

    def test_prerelease_excluded_by_default(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0a1", prerelease=True)]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, prereleases=Prereleases())
        assert all(not cv.is_prerelease for cv in problem.candidates["pkg"])
        assert len(problem.candidates["pkg"]) == 1

    def test_prerelease_included_when_flag_set(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0a1", prerelease=True)]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, prereleases=Prereleases(everywhere=True))
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert "2.0.0a1" in versions

    def test_prerelease_flag_stays_on_its_package(self) -> None:
        releases = [_pv("1.0.0"), _pv("2.0.0a1", prerelease=True)]
        registry = _make_registry({"a": releases, "b": releases})
        problem = SolvablePool.build(
            [_FakeDep("a", "1.0.0"), _FakeDep("b", "1.0.0")],
            registry,
            {},
            prereleases=Prereleases(packages=frozenset({"a"})),
        )
        assert [cv.version for cv in problem.candidates["a"]] == ["2.0.0a1", "1.0.0"]
        assert [cv.version for cv in problem.candidates["b"]] == ["1.0.0"]

    def test_npm_constraint_that_names_a_prerelease_makes_it_a_candidate(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0-rc.2", prerelease=True)]})
        registry.package_registry = ProjectPackagesRegistry.NPM
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0", constraint="^2.0.0-rc.2")], registry, {})
        assert "2.0.0-rc.2" in [cv.version for cv in problem.candidates["pkg"]]

    def test_deprecated_versions_stay_candidates_by_default(self) -> None:
        # A scan meets deprecated releases deep in a tree; the solver only penalises them there.
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0", deprecated=True)]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {})
        assert [cv.version for cv in problem.candidates["pkg"]] == ["2.0.0", "1.0.0"]

    def test_deprecated_versions_excluded_when_disallowed(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0", deprecated=True), _pv("3.0.0", deprecated=True)]})
        problem = SolvablePool.build([_FakeDep("pkg", "0.0.0")], registry, {}, allow_deprecated=False)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["1.0.0"]

    def test_the_cap_applies_after_deprecated_versions_are_dropped(self) -> None:
        # Filtering must precede CANDIDATE_CAP, or a run of deprecated newest releases would
        # fill the pool and leave nothing clean to choose.
        deprecated_run = [_pv(f"2.{minor}.0", deprecated=True) for minor in range(60)]
        registry = _make_registry({"pkg": [_pv("1.0.0"), *deprecated_run]})
        problem = SolvablePool.build([_FakeDep("pkg", "0.0.0")], registry, {}, allow_deprecated=False)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["1.0.0"]

    def test_the_cap_keeps_the_newest_releases_under_a_declared_cap(self) -> None:
        registry = _make_registry({"urllib3": _busy_past_cap()})
        problem = SolvablePool.build([_FakeDep("urllib3", "1.26.5", constraint="<2")], registry, {})
        versions = [cv.version for cv in problem.candidates["urllib3"]]
        # The newest 30 overall stay (reasons cite them), then the newest 30 under the cap.
        assert versions[:30] == [f"2.{minor}.0" for minor in range(39, 9, -1)]
        assert versions[30:] == [f"1.26.{patch}" for patch in range(20, 4, -1)]

    def test_the_cap_keeps_the_newest_releases_under_a_parents_cap(self) -> None:
        registry = _make_registry({"urllib3": _busy_past_cap()})
        problem = SolvablePool.build([_FakeDep("urllib3", "1.26.5", all_constraints=["<2"])], registry, {})
        assert "1.26.20" in [cv.version for cv in problem.candidates["urllib3"]]

    def test_an_unconstrained_package_keeps_only_the_newest_releases(self) -> None:
        registry = _make_registry({"urllib3": _busy_past_cap()})
        problem = SolvablePool.build([_FakeDep("urllib3", "1.26.5")], registry, {})
        assert [cv.version for cv in problem.candidates["urllib3"]] == [f"2.{minor}.0" for minor in range(39, 9, -1)]

    def test_versions_sorted_descending(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("3.0.0"), _pv("2.0.0")]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {})
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert versions == ["3.0.0", "2.0.0", "1.0.0"]

    def test_versions_below_installed_excluded(self) -> None:
        """No downgrades: candidates older than the installed version are dropped."""
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0"), _pv("3.0.0")]})
        problem = SolvablePool.build([_FakeDep("pkg", "2.0.0")], registry, {})
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert versions == ["3.0.0", "2.0.0"]
        assert "1.0.0" not in versions

    def test_has_cve_comes_from_the_advisory_ranges(self) -> None:
        """D7: an advisory with no enumerated versions still marks the releases inside its range."""
        cve = CVE(
            id="GHSA-range",
            cve_ids=(),
            source=CveDatabase.OSV,
            package_name="pkg",
            package_registry=ProjectPackagesRegistry.PYPI,
            summary="",
            severity=Severity.HIGH,
            affected_versions=(),
            published=None,
            link="https://osv.dev/GHSA-range",
            affected_ranges=(AffectedRange(fixed="2.1.0"),),
        )
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0"), _pv("3.0.0")]})

        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, cves_by_package={"pkg": (cve,)})

        assert {cv.version: cv.has_cve for cv in problem.candidates["pkg"]} == {
            "3.0.0": False,
            "2.0.0": True,
            "1.0.0": True,
        }


# ---------------------------------------------------------------------------
# TestRelevantConstraints — scoping a multiply-installed package to one copy
# ---------------------------------------------------------------------------


class TestRelevantConstraints:
    def test_cross_copy_constraints_scoped_to_installed_version(self) -> None:
        """Specifiers the installed version cannot satisfy belong to a different copy → dropped."""
        registry = _make_registry({"brace-expansion": [_pv("5.0.5"), _pv("5.1.0")]})
        registry.package_registry = ProjectPackagesRegistry.NPM
        dep = _FakeDep("brace-expansion", "5.0.5", all_constraints=["^2.0.2", "^5.0.5"])
        problem = SolvablePool.build([dep], registry, {})
        constraint = next(c for c in problem.constraints if c.package_name == "brace-expansion")
        assert constraint.all_constraints == ("^5.0.5",)

    def test_falls_back_to_all_when_none_satisfied(self) -> None:
        """When the installed version satisfies none (genuine drift), keep every specifier."""
        registry = _make_registry({"pkg": [_pv("1.0.0")]})
        registry.package_registry = ProjectPackagesRegistry.NPM
        dep = _FakeDep("pkg", "1.0.0", all_constraints=["^2.0.0", "^3.0.0"])
        problem = SolvablePool.build([dep], registry, {})
        constraint = next(c for c in problem.constraints if c.package_name == "pkg")
        assert constraint.all_constraints == ("^2.0.0", "^3.0.0")

    def test_helper_dedupes_and_preserves_order(self) -> None:
        registry = _make_registry({})
        registry.package_registry = ProjectPackagesRegistry.NPM
        assert relevant_constraints("5.0.5", ["^5.0.5", "^5.0.5", "^2.0.0"], registry) == ("^5.0.5",)


# ---------------------------------------------------------------------------
# TestCandidateVersionAgeComputation
# ---------------------------------------------------------------------------


class TestCandidateVersionAgeComputation:
    def test_age_days_computed_from_published_date(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0", published=_PUBLISH_30_DAYS_AGO)]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, _now=_FIXED_NOW)
        assert problem.candidates["pkg"][0].age_days == 30


# ---------------------------------------------------------------------------
# TestCutoffDateFiltering
# ---------------------------------------------------------------------------


class TestCutoffDateFiltering:
    def test_versions_after_cutoff_excluded(self) -> None:
        cutoff = datetime(2024, 1, 15, 23, 59, 59, tzinfo=UTC)
        registry = _make_registry(
            {
                "pkg": [
                    _pv("1.0.0", published="2024-01-01T00:00:00Z"),
                    _pv("2.0.0", published="2024-01-20T00:00:00Z"),
                ]
            }
        )
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, _now=cutoff)
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert "1.0.0" in versions
        assert "2.0.0" not in versions

    def test_versions_on_cutoff_date_included(self) -> None:
        cutoff = datetime(2024, 1, 15, 23, 59, 59, tzinfo=UTC)
        registry = _make_registry(
            {
                "pkg": [
                    _pv("1.0.0", published="2024-01-15T12:00:00Z"),
                ]
            }
        )
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, _now=cutoff)
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert "1.0.0" in versions

    def test_versions_without_published_date_retained(self) -> None:
        cutoff = datetime(2024, 1, 15, 23, 59, 59, tzinfo=UTC)
        registry = _make_registry(
            {
                "pkg": [
                    _pv("1.0.0", published=None),
                ]
            }
        )
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, _now=cutoff)
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert "1.0.0" in versions

    def test_no_cutoff_retains_all_versions(self) -> None:
        registry = _make_registry(
            {
                "pkg": [
                    _pv("1.0.0", published="2020-01-01T00:00:00Z"),
                    _pv("2.0.0", published="2099-01-01T00:00:00Z"),
                ]
            }
        )
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {})
        versions = [cv.version for cv in problem.candidates["pkg"]]
        assert "1.0.0" in versions
        assert "2.0.0" in versions

    def test_age_days_none_when_no_publish_date(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0", published=None)]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, _now=_FIXED_NOW)
        assert problem.candidates["pkg"][0].age_days is None


# ---------------------------------------------------------------------------
# TestReleaseCutoffFiltering — the package manager's own limit (uv exclude-newer)
# ---------------------------------------------------------------------------

_UV_CUTOFF = ReleaseCutoff("uv exclude-newer", default=datetime(2024, 1, 15, tzinfo=UTC))


class TestReleaseCutoffFiltering:
    def test_releases_past_the_cutoff_are_not_candidates(self) -> None:
        registry = _make_registry(
            {"pkg": [_pv("1.0.0", published="2024-01-01T00:00:00Z"), _pv("2.0.0", published="2024-01-20T00:00:00Z")]}
        )
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, release_cutoff=_UV_CUTOFF)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["1.0.0"]

    def test_installed_version_past_the_cutoff_stays_a_candidate(self) -> None:
        """uv keeps a locked release past its cutoff; without it the solver had no candidate at all."""
        registry = _make_registry(
            {"pkg": [_pv("2.0.0", published="2024-01-20T00:00:00Z"), _pv("2.1.0", published="2024-01-25T00:00:00Z")]}
        )
        problem = SolvablePool.build([_FakeDep("pkg", "2.0.0")], registry, {}, release_cutoff=_UV_CUTOFF)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["2.0.0"]

    def test_exempt_package_keeps_every_release(self) -> None:
        exempting = ReleaseCutoff("uv exclude-newer", default=_UV_CUTOFF.default, per_package={"pkg": None})
        registry = _make_registry(
            {"pkg": [_pv("1.0.0", published="2024-01-01T00:00:00Z"), _pv("2.0.0", published="2024-01-20T00:00:00Z")]}
        )
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, release_cutoff=exempting)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["2.0.0", "1.0.0"]

    def test_an_exempt_release_is_a_candidate_and_its_neighbours_are_not(self) -> None:
        """pnpm's `minimumReleaseAgeExclude: ["pkg@2.0.0"]` admits that release only."""
        exempting = ReleaseCutoff(
            "pnpm minimumReleaseAge", default=_UV_CUTOFF.default, exempt_versions={"pkg": frozenset({"2.0.0"})}
        )
        registry = _make_registry(
            {
                "pkg": [
                    _pv("1.0.0", published="2024-01-01T00:00:00Z"),
                    _pv("2.0.0", published="2024-01-20T00:00:00Z"),
                    _pv("2.1.0", published="2024-01-25T00:00:00Z"),
                ]
            }
        )
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, release_cutoff=exempting)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["2.0.0", "1.0.0"]

    def test_an_undated_release_is_no_candidate_where_the_installer_refuses_it(self) -> None:
        """uv drops a file with no upload time under `exclude-newer`; the release the project has stays."""
        refusing = ReleaseCutoff("uv exclude-newer", default=_UV_CUTOFF.default, admits_undated=False)
        registry = _make_registry(
            {"pkg": [_pv("1.0.0", published="2024-01-01T00:00:00Z"), _pv("1.1.0", published=None)]}
        )
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, release_cutoff=refusing)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["1.0.0"]

        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, release_cutoff=_UV_CUTOFF)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["1.1.0", "1.0.0"]

    def test_ages_still_count_from_now_not_the_cutoff(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0", published="2024-01-01T00:00:00Z")]})
        problem = SolvablePool.build(
            [_FakeDep("pkg", "1.0.0")], registry, {}, _now=_FIXED_NOW, release_cutoff=_UV_CUTOFF
        )
        assert problem.candidates["pkg"][0].age_days == 30


# ---------------------------------------------------------------------------
# TestSolvablePoolConstraintBuilding
# ---------------------------------------------------------------------------


class TestVersionBlockFiltering:
    """A release the supply-chain policy rules out never reaches the solver, however fresh or fitting."""

    BLOCKS = {"pkg": {"2.0.0": ("trust downgrade: no provenance",)}}

    def test_blocked_releases_are_not_candidates(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0"), _pv("1.5.0")]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {}, version_blocks=self.BLOCKS)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["1.5.0", "1.0.0"]

    def test_the_installed_release_stays_a_candidate_even_when_blocked(self) -> None:
        """A policy cannot un-install what is already there; without it the solver had no candidate at all."""
        registry = _make_registry({"pkg": [_pv("2.0.0"), _pv("2.1.0")]})
        problem = SolvablePool.build([_FakeDep("pkg", "2.0.0")], registry, {}, version_blocks=self.BLOCKS)
        assert [cv.version for cv in problem.candidates["pkg"]] == ["2.1.0", "2.0.0"]

    def test_blocks_for_another_package_change_nothing(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0")]})
        problem = SolvablePool.build(
            [_FakeDep("pkg", "1.0.0")], registry, {}, version_blocks={"other": {"2.0.0": ("x",)}}
        )
        assert [cv.version for cv in problem.candidates["pkg"]] == ["2.0.0", "1.0.0"]

    def test_no_blocks_keep_every_release(self) -> None:
        registry = _make_registry({"pkg": [_pv("1.0.0"), _pv("2.0.0")]})
        problem = SolvablePool.build([_FakeDep("pkg", "1.0.0")], registry, {})
        assert [cv.version for cv in problem.candidates["pkg"]] == ["2.0.0", "1.0.0"]


class TestSolvablePoolConstraintBuilding:
    def test_single_descriptor_becomes_one_constraint(self) -> None:
        dep = _FakeDep("requests", "2.31.0", constraint=">=2.0.0", constraint_type=ConstraintType.DECLARED)
        registry = _make_registry({"requests": [_pv("2.31.0")]})
        problem = SolvablePool.build([dep], registry, {})
        assert len(problem.constraints) == 1
        c = problem.constraints[0]
        assert c.package_name == "requests"
        assert c.version_constraint == ">=2.0.0"
        assert c.constraint_type == ConstraintType.DECLARED
        assert c.installed_version == "2.31.0"

    def test_duplicate_canonical_names_deduplicated(self) -> None:
        deps = [
            _FakeDep("requests", "2.31.0", constraint_type=ConstraintType.DECLARED),
            _FakeDep("requests", "2.31.0", constraint_type=ConstraintType.PINNED),
        ]
        registry = _make_registry({"requests": [_pv("2.31.0")]})
        problem = SolvablePool.build(deps, registry, {})
        assert len(problem.constraints) == 1
        assert problem.constraints[0].constraint_type == ConstraintType.PINNED

    def test_constraint_fields_preserved(self) -> None:
        dep = _FakeDep("flask", "3.0.0", constraint=">=3.0.0,<4.0.0", constraint_type=ConstraintType.NARROWED)
        registry = _make_registry({"flask": [_pv("3.0.0")]})
        problem = SolvablePool.build([dep], registry, {})
        c = problem.constraints[0]
        assert c.version_constraint == ">=3.0.0,<4.0.0"
        assert c.installed_version == "3.0.0"
        assert c.constraint_type == ConstraintType.NARROWED


# ---------------------------------------------------------------------------
# TestRewritePinned
# ---------------------------------------------------------------------------


class TestRewritePinned:
    def test_pinned_constraint_dropped_when_rewrite_pinned(self) -> None:
        dep = _FakeDep("requests", "2.28.0", constraint="==2.28.0", constraint_type=ConstraintType.PINNED)
        registry = _make_registry({"requests": [_pv("2.28.0"), _pv("2.32.0")]})
        problem = SolvablePool.build([dep], registry, {}, rewrite_pinned=True)
        c = problem.constraints[0]
        assert c.version_constraint is None
        assert c.constraint_type == ConstraintType.PINNED

    def test_pinned_constraint_kept_by_default(self) -> None:
        dep = _FakeDep("requests", "2.28.0", constraint="==2.28.0", constraint_type=ConstraintType.PINNED)
        registry = _make_registry({"requests": [_pv("2.28.0"), _pv("2.32.0")]})
        problem = SolvablePool.build([dep], registry, {})
        assert problem.constraints[0].version_constraint == "==2.28.0"

    def test_narrowed_constraint_not_relaxed(self) -> None:
        dep = _FakeDep("flask", "3.0.0", constraint="~=3.0", constraint_type=ConstraintType.NARROWED)
        registry = _make_registry({"flask": [_pv("3.0.0")]})
        problem = SolvablePool.build([dep], registry, {}, rewrite_pinned=True)
        assert problem.constraints[0].version_constraint == "~=3.0"

    def test_override_constraint_not_relaxed(self) -> None:
        dep = _FakeDep("lodash", "4.17.21", constraint="==4.17.21", constraint_type=ConstraintType.OVERRIDE)
        registry = _make_registry({"lodash": [_pv("4.17.21")]})
        problem = SolvablePool.build([dep], registry, {}, rewrite_pinned=True)
        assert problem.constraints[0].version_constraint == "==4.17.21"


# ---------------------------------------------------------------------------
# TestSolverProblemFingerprint
# ---------------------------------------------------------------------------


def _make_problem(
    *,
    constraint_str: str = ">=1.0.0",
    candidate_version: str = "1.0.0",
    engine: dict[str, str] | None = None,
) -> SolverProblem:
    return SolverProblem(
        constraints=(
            PackageConstraint(
                package_name="pkg",
                version_constraint=constraint_str,
                constraint_type=ConstraintType.DECLARED,
                installed_version="1.0.0",
            ),
        ),
        candidates={
            "pkg": (
                CandidateVersion(
                    version=candidate_version,
                    age_days=30,
                    is_deprecated=False,
                    is_prerelease=False,
                    is_yanked=False,
                    runtime_requirements=None,
                ),
            )
        },
        engine_context=engine or {"python": "3.11"},
    )


class TestSolverProblemFingerprint:
    def test_fingerprint_is_deterministic(self) -> None:
        p1 = _make_problem()
        p2 = _make_problem()
        assert p1.fingerprint() == p2.fingerprint()

    def test_fingerprint_changes_on_different_constraint(self) -> None:
        p1 = _make_problem(constraint_str=">=1.0.0")
        p2 = _make_problem(constraint_str=">=2.0.0")
        assert p1.fingerprint() != p2.fingerprint()

    def test_fingerprint_changes_on_different_candidate(self) -> None:
        p1 = _make_problem(candidate_version="1.0.0")
        p2 = _make_problem(candidate_version="1.0.1")
        assert p1.fingerprint() != p2.fingerprint()

    def test_fingerprint_changes_on_different_engine_context(self) -> None:
        p1 = _make_problem(engine={"python": "3.11"})
        p2 = _make_problem(engine={"python": "3.12"})
        assert p1.fingerprint() != p2.fingerprint()


# ---------------------------------------------------------------------------
# TestParseRequires
# ---------------------------------------------------------------------------


class TestParseRequires:
    def test_npm_format_constraint(self) -> None:
        result = parse_requires({"thinc": ">=8.1.8,<8.4.0", "numpy": ">=1.19.0"})
        assert result["thinc"] == ">=8.1.8,<8.4.0"
        assert result["numpy"] == ">=1.19.0"

    def test_npm_format_wildcard_becomes_none(self) -> None:
        result = parse_requires({"lodash": "*", "underscore": "latest"})
        assert result["lodash"] is None
        assert result["underscore"] is None

    def test_npm_format_empty_value_treated_as_pypi(self) -> None:
        # empty value triggers PyPI path — but "lodash" is not PEP 508, gets skipped
        result = parse_requires({"lodash": ""})
        # "lodash" with no specifier parses as Requirement with name=lodash, specifier=""
        assert result.get("lodash") is None  # no specifier → None

    def test_pypi_format_with_specifier(self) -> None:
        from packaging.specifiers import SpecifierSet

        result = parse_requires({"thinc>=8.1.8,<8.4.0": "", "numpy>=1.19.0": ""})
        assert result["thinc"] is not None
        assert result["numpy"] is not None
        assert SpecifierSet(result["thinc"]) == SpecifierSet(">=8.1.8,<8.4.0")
        assert SpecifierSet(result["numpy"]) == SpecifierSet(">=1.19.0")

    def test_pypi_format_no_specifier_becomes_none(self) -> None:
        result = parse_requires({"requests": ""})
        assert result["requests"] is None

    def test_pypi_format_extras_marker_skipped(self) -> None:
        result = parse_requires({"uvicorn[standard]>=0.12.0; extra == 'all'": ""})
        assert "uvicorn" not in result

    def test_pypi_format_python_version_marker_included(self) -> None:
        result = parse_requires({"numpy>=1.19.0; python_version>='3.9'": ""})
        assert result["numpy"] == ">=1.19.0"

    def test_empty_dict_returns_empty(self) -> None:
        assert parse_requires({}) == {}

    def test_canonical_name_normalisation(self) -> None:
        # PyPI canonicalization: underscores/dashes normalized
        result = parse_requires({"Pillow": ">=9.0"})
        assert "pillow" in result

    def test_npm_names_are_kept_as_written(self) -> None:
        result = parse_requires(
            {"fuse.js": "~7.5.0", "@nodelib/fs.stat": "^2", "Lodash_Merge": "^4"},
            registry=ProjectPackagesRegistry.NPM,
        )

        assert result == {"fuse.js": "~7.5.0", "@nodelib/fs.stat": "^2", "Lodash_Merge": "^4"}

    def test_pypi_format_extras_marker_included_when_the_scope_enables_it(self) -> None:
        scope = RequirementScope({"uvicorn": frozenset({"standard"})})

        result = parse_requires({"httptools>=0.6.3; extra == 'standard'": ""}, scope, "uvicorn")

        assert result == {"httptools": ">=0.6.3"}

    def test_pypi_format_extras_of_another_package_do_not_apply(self) -> None:
        scope = RequirementScope({"uvicorn": frozenset({"standard"})})

        assert parse_requires({"httptools>=0.6.3; extra == 'standard'": ""}, scope, "gunicorn") == {}

    def test_pypi_format_python_marker_dropped_below_the_scope_floor(self) -> None:
        scope = RequirementScope(python_floor="3.12")

        assert parse_requires({"tomli>=1.1; python_version < '3.11'": ""}, scope, "pylint") == {}

    def test_pypi_format_unconstrained_requirement_under_a_scope_is_none(self) -> None:
        assert parse_requires({"regex": ""}, RequirementScope(), "tiktoken") == {"regex": None}


class TestCandidateRequirementsUnderScope:
    def test_candidates_carry_the_requirements_that_hold_under_the_registry_scope(self) -> None:
        version = dataclasses.replace(
            _pv("65.19.4"),
            declared_dependencies={"oauthlib<4,>=3.3.0; extra == 'socialaccount'": "", "asgiref>=3.8.1": ""},
        )
        registry = _make_registry({"django-allauth": [version]})
        registry.requirement_scope = RequirementScope({"django-allauth": frozenset({"socialaccount"})})

        problem = SolvablePool.build([_FakeDep("django-allauth", "65.19.4")], registry, {})

        assert problem.candidates["django-allauth"][0].requires == {"oauthlib": "<4,>=3.3.0", "asgiref": ">=3.8.1"}

    def test_a_package_without_the_extra_does_not_inherit_its_requirements(self) -> None:
        version = dataclasses.replace(
            _pv("65.19.4"), declared_dependencies={"oauthlib<4; extra == 'socialaccount'": ""}
        )
        registry = _make_registry({"django-allauth": [version]})
        registry.requirement_scope = RequirementScope()

        problem = SolvablePool.build([_FakeDep("django-allauth", "65.19.4")], registry, {})

        assert problem.candidates["django-allauth"][0].requires is None


class TestCandidateRequirementsIncludePeers:
    def candidate_requires(self, version: PackageVersion) -> dict[str, str | None] | None:
        problem = SolvablePool.build([_FakeDep("plugin", "1.0.0")], _make_registry({"plugin": [version]}), {})
        return problem.candidates["plugin"][0].requires

    def test_peers_become_requirements_so_a_family_can_move_jointly(self) -> None:
        version = dataclasses.replace(
            _pv("2.0.0"),
            declared_dependencies={"dep": "^1"},
            declared_peer_dependencies={"host": PeerDependency("^2")},
        )

        assert self.candidate_requires(version) == {"dep": "^1", "host": "^2"}

    def test_an_optional_peer_is_kept_for_the_encoder_to_skip_when_absent(self) -> None:
        version = dataclasses.replace(
            _pv("2.0.0"), declared_peer_dependencies={"host": PeerDependency("^2", optional=True)}
        )

        assert self.candidate_requires(version) == {"host": "^2"}

    def test_a_peer_with_no_range_is_unconstrained(self) -> None:
        version = dataclasses.replace(_pv("2.0.0"), declared_peer_dependencies={"host": PeerDependency("")})

        assert self.candidate_requires(version) == {"host": None}

    def test_a_dependency_wins_over_a_peer_of_the_same_name(self) -> None:
        version = dataclasses.replace(
            _pv("2.0.0"),
            declared_dependencies={"host": "^1"},
            declared_peer_dependencies={"host": PeerDependency("^2")},
        )

        assert self.candidate_requires(version) == {"host": "^1"}

    def test_a_release_without_peers_is_read_exactly_as_before(self) -> None:
        version = dataclasses.replace(_pv("2.0.0"), declared_dependencies={"dep": "^1"})

        assert requirements_with_peers(version) is version.declared_dependencies
        assert self.candidate_requires(version) == {"dep": "^1"}

    def test_an_npm_pool_keys_requirements_by_their_npm_names(self) -> None:
        version = dataclasses.replace(
            _pv("2.0.0"),
            declared_dependencies={"fuse.js": "^7"},
            declared_peer_dependencies={"@nodelib/fs.stat": PeerDependency("^2")},
        )
        registry = _make_registry({"plugin": [version]})
        registry.package_registry = ProjectPackagesRegistry.NPM

        problem = SolvablePool.build([_FakeDep("plugin", "1.0.0")], registry, {})

        assert problem.candidates["plugin"][0].requires == {"fuse.js": "^7", "@nodelib/fs.stat": "^2"}
