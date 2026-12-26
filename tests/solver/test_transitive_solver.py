"""Unit tests for dependencies_solver.solve_transitive."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from unittest.mock import MagicMock

from packaging.version import Version as PV

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.common import ConstraintType, ProjectPackagesRegistry
from ossiq.domain.cve import AffectedRange
from ossiq.domain.project import ConstraintSource
from ossiq.domain.version import PackageVersion
from ossiq.solver.dependencies_solver import solve_transitive

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_CONSTRAINT_SOURCE = ConstraintSource(type=ConstraintType.DECLARED, source_file="lock")


@dataclass
class _FakeCVE:
    """Minimal CVE stand-in: the fields cve_affects_version reads."""

    affected_versions: tuple[str, ...]
    affected_ranges: tuple[AffectedRange, ...] = ()
    package_registry: ProjectPackagesRegistry = ProjectPackagesRegistry.PYPI
    epss: float | None = None
    is_malware: bool = False


@dataclass
class _FakeRecord:
    """Minimal object satisfying the _TransitiveDepLike Protocol."""

    package_name: str
    installed_version: str
    version_constraint: str | None
    constraint_info: ConstraintSource
    cve: list[Any]
    version_age_days: int | None
    all_constraints: list[str] = field(default_factory=list)
    package_advisories: list[Any] = field(default_factory=list)


def _rec(
    name: str,
    installed: str = "1.0.0",
    *,
    constraint: str | None = None,
    cve_affected: list[str] | None = None,
    age_days: int | None = 30,
) -> _FakeRecord:
    """Build a _FakeRecord. cve_affected lists versions the CVE covers."""
    cve_list = [_FakeCVE(affected_versions=tuple(cve_affected))] if cve_affected else []
    return _FakeRecord(
        package_name=name,
        installed_version=installed,
        version_constraint=constraint,
        constraint_info=_CONSTRAINT_SOURCE,
        cve=cve_list,
        version_age_days=age_days,
    )


def _pv(
    version: str,
    *,
    published: str | None = "2024-01-01T00:00:00Z",
    yanked: bool = False,
    unpublished: bool = False,
    prerelease: bool = False,
    deprecated: bool = False,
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
        runtime_requirements=None,
    )


def _make_registry(
    versions_by_name: dict[str, list[PackageVersion]],
    requires: dict[tuple[str, str], dict[str, str]] | None = None,
) -> MagicMock:
    registry = MagicMock(spec=AbstractPackageRegistryApi)
    registry.package_registry = ProjectPackagesRegistry.PYPI
    registry.package_versions.side_effect = lambda name: versions_by_name.get(name, [])
    registry.package_version_requires.side_effect = lambda name, version: (requires or {}).get((name, version), {})
    registry.package_version_peers.side_effect = lambda name, version: next(
        (pv.declared_peer_dependencies for pv in versions_by_name.get(name, []) if pv.version == version), {}
    )

    def _cmp(v1: str, v2: str) -> int:
        p1, p2 = PV(v1), PV(v2)
        return -1 if p1 < p2 else (1 if p1 > p2 else 0)

    registry.compare_versions.side_effect = _cmp
    return registry


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestSolveTransitiveEmpty:
    def test_empty_records_returns_empty_dict(self) -> None:
        registry = _make_registry({})
        result = solve_transitive([], registry, {})
        assert result.recommendations == {}
        registry.package_versions.assert_not_called()


class TestSolveTransitiveUnflagged:
    def test_no_cve_package_is_solved_when_passed_directly(self) -> None:
        """solve_transitive no longer filters — caller decides what to pass.
        A non-CVE package passed directly should receive a recommendation."""
        records = [_rec("requests", "2.28.0", age_days=30)]
        registry = _make_registry({"requests": [_pv("2.32.0")]})
        result = solve_transitive(records, registry, {})
        assert result.recommendations.get("requests") == "2.32.0"

    def test_a_cap_under_more_releases_than_the_candidate_cap_still_solves(self) -> None:
        # 40 releases past `<2` outnumber CANDIDATE_CAP; the newest 1.26 must still be reachable.
        releases = [*(_pv(f"1.26.{patch}") for patch in range(21)), *(_pv(f"2.{minor}.0") for minor in range(40))]
        records = [_rec("urllib3", "1.26.5", constraint="<2")]
        result = solve_transitive(records, _make_registry({"urllib3": releases}), {})
        assert result.recommendations.get("urllib3") == "1.26.20"


class TestSolveTransitiveCVE:
    def test_cve_flags_package_and_solver_picks_safe_version(self) -> None:
        """Installed version has a CVE → solver must recommend a non-affected version."""
        records = [_rec("vuln-pkg", "1.0.0", cve_affected=["1.0.0"], age_days=100)]
        registry = _make_registry(
            {
                "vuln-pkg": [
                    _pv("1.0.0", published="2023-06-01T00:00:00Z"),
                    _pv("2.0.0", published="2024-01-01T00:00:00Z"),
                ]
            }
        )
        result = solve_transitive(records, registry, {})
        assert result.recommendations.get("vuln-pkg") == "2.0.0"

    def test_all_candidates_cve_returns_empty(self) -> None:
        """When every candidate version is CVE-affected, solver returns ConflictSet → {}."""
        records = [_rec("bad-pkg", "1.0.0", cve_affected=["1.0.0", "2.0.0"], age_days=100)]
        registry = _make_registry(
            {
                "bad-pkg": [
                    _pv("1.0.0", published="2023-06-01T00:00:00Z"),
                    _pv("2.0.0", published="2024-01-01T00:00:00Z"),
                ]
            }
        )
        result = solve_transitive(records, registry, {})
        assert result.recommendations == {}

    def test_a_constraint_that_keeps_every_fix_out_is_named_as_the_reason(self) -> None:
        """A `<2` cap admits only affected releases; the blank says so and names the fix past it."""
        record = _rec("capped", "1.0.0", cve_affected=["1.0.0", "1.1.0"], age_days=100)
        record.all_constraints = ["<2", ">=1.0"]
        registry = _make_registry({"capped": [_pv("1.0.0"), _pv("1.1.0"), _pv("2.0.0")]})

        result = solve_transitive([record], registry, {})

        assert result.recommendations == {}
        held = result.rejected["capped"]
        assert held.version == "1.1.0"
        assert held.full_reason == (
            "every release under its constraints still carries a CVE; 2.0.0 clears it, outside <2 "
            "(constraints: <2, >=1.0)"
        )

    def test_no_fix_anywhere_is_still_explained(self) -> None:
        record = _rec("bad-pkg", "1.0.0", cve_affected=["1.0.0", "2.0.0"], age_days=100)
        registry = _make_registry({"bad-pkg": [_pv("1.0.0"), _pv("2.0.0")]})

        held = solve_transitive([record], registry, {}).rejected["bad-pkg"]

        assert (held.version, held.reason) == ("2.0.0", "every release under its constraints still carries a CVE")

    def test_a_package_with_a_clean_release_in_reach_is_not_held(self) -> None:
        record = _rec("vuln-pkg", "1.0.0", cve_affected=["1.0.0"], age_days=100)
        registry = _make_registry({"vuln-pkg": [_pv("1.0.0"), _pv("2.0.0")]})

        assert solve_transitive([record], registry, {}).rejected == {}

    def test_a_range_only_advisory_forbids_every_version_inside_it(self) -> None:
        """D7: npm advisories enumerate nothing; the range alone must forbid the affected releases."""
        record = _rec("bad-pkg", "1.0.0", age_days=100)
        record.cve = [_FakeCVE(affected_versions=(), affected_ranges=(AffectedRange(fixed="3.0.0"),))]
        registry = _make_registry(
            {
                "bad-pkg": [
                    _pv("1.0.0", published="2023-06-01T00:00:00Z"),
                    _pv("2.0.0", published="2024-01-01T00:00:00Z"),
                ]
            }
        )
        result = solve_transitive([record], registry, {})
        assert result.recommendations == {}


class TestSolveTransitiveAgainstPackageAdvisories:
    def test_a_release_with_a_new_exploitable_cve_is_not_picked(self) -> None:
        registry = _make_registry({"vuln-pkg": [_pv("1.0.0"), _pv("1.1.0"), _pv("1.2.0")]})
        record = _rec("vuln-pkg", "1.0.0", cve_affected=["1.0.0"], age_days=100)
        record.package_advisories = [_FakeCVE(affected_versions=("1.2.0",))]

        assert solve_transitive([record], registry, {}).recommendations == {"vuln-pkg": "1.1.0"}


class TestSolveTransitiveVeryFresh:
    def test_very_fresh_installed_flags_package(self) -> None:
        """A package installed very recently (age < 7 days) is flagged even without CVEs."""
        records = [_rec("new-pkg", "2.0.0", age_days=2)]
        registry = _make_registry(
            {
                "new-pkg": [
                    _pv("1.0.0", published="2023-01-01T00:00:00Z"),  # old, safe
                    _pv("2.0.0", published="2026-04-28T00:00:00Z"),  # very fresh
                ]
            }
        )
        # Solver should recommend 1.0.0 because 2.0.0 has L6 penalty and 1.0.0 has none
        result = solve_transitive(records, registry, {})
        # Package was flagged (age < 7) so solver runs — result should contain a recommendation
        assert "new-pkg" in result.recommendations

    def test_very_fresh_solver_prefers_older_stable_version(self) -> None:
        """Solver avoids a very-fresh candidate in favour of a stable one that is still an upgrade.

        Installed 0.9.0; both 1.0.0 (stable) and 2.0.0 (very fresh) are upgrades, so the floor keeps
        both and the L6 penalty steers the pick to the older-but-stable 1.0.0.
        """
        _now = datetime(2026, 5, 7, tzinfo=UTC)
        records = [_rec("new-pkg", "0.9.0", age_days=3)]
        registry = _make_registry(
            {
                "new-pkg": [
                    # age=206 days → [90, 365) tier → L3 weight=40_000; no L6 penalty
                    _pv("1.0.0", published="2025-10-13T00:00:00Z"),
                    # age=3 days → [0, 30) tier → L3 weight=80_000; L6 penalty=100_000
                    # Cost selecting 2.0.0: miss 40_000 + miss penalty avoidance 100_000 = 140_000
                    # Cost selecting 1.0.0: miss 80_000 → 1.0.0 wins
                    _pv("2.0.0", published="2026-05-04T00:00:00Z"),
                ]
            }
        )
        result = solve_transitive(records, registry, {}, now=_now)
        assert result.recommendations.get("new-pkg") == "1.0.0"

    def test_never_downgrades_below_installed_when_installed_is_fresh(self) -> None:
        """A fresh installed version is never downgraded to an older release (no-downgrade floor).

        The cooldown only steers away from fresh *upgrades*; it must not pull an already-installed
        version backwards. Installed 2.0.0 (fresh) → solver keeps 2.0.0, never 1.0.0.
        """
        _now = datetime(2026, 5, 7, tzinfo=UTC)
        records = [_rec("new-pkg", "2.0.0", age_days=3)]
        registry = _make_registry(
            {
                "new-pkg": [
                    _pv("1.0.0", published="2025-10-13T00:00:00Z"),
                    _pv("2.0.0", published="2026-05-04T00:00:00Z"),
                ]
            }
        )
        result = solve_transitive(records, registry, {}, now=_now)
        assert result.recommendations.get("new-pkg") == "2.0.0"


class TestSolveTransitiveDeduplication:
    def test_duplicate_package_names_solved_once(self) -> None:
        """Two records for the same package (from different dep paths) are deduplicated."""
        rec1 = _rec("shared", "1.0.0", cve_affected=["1.0.0"], age_days=100)
        rec2 = _rec("shared", "1.0.0", cve_affected=["1.0.0"], age_days=100)
        registry = _make_registry(
            {
                "shared": [
                    _pv("1.0.0", published="2023-06-01T00:00:00Z"),
                    _pv("2.0.0", published="2024-01-01T00:00:00Z"),
                ]
            }
        )
        result = solve_transitive([rec1, rec2], registry, {})
        # Only one call per unique package name
        assert registry.package_versions.call_count == 1
        assert result.recommendations.get("shared") == "2.0.0"


class TestSolveTransitiveExternalTargets:
    def test_external_conflict_demotes_transitive_pick(self) -> None:
        """Regression: scipy-style pick requiring numpy>=2.0.0 while direct numpy is held at 1.26.4."""
        records = [_rec("scipy", "1.17.1", constraint=">=1.10.0")]
        registry = _make_registry(
            {
                "scipy": [
                    _pv("1.17.1", published="2023-01-01T00:00:00Z"),
                    _pv("1.18.0", published="2024-06-01T00:00:00Z"),
                ]
            },
            requires={
                ("scipy", "1.18.0"): {"numpy": ">=2.0.0"},
                ("scipy", "1.17.1"): {"numpy": ">=1.26.4,<2.7"},
            },
        )
        result = solve_transitive(records, registry, {}, external_targets={"numpy": "1.26.4"})
        assert result.recommendations.get("scipy") == "1.17.1"

    def test_without_external_targets_newest_pick_kept(self) -> None:
        records = [_rec("scipy", "1.17.1", constraint=">=1.10.0")]
        registry = _make_registry(
            {
                "scipy": [
                    _pv("1.17.1", published="2023-01-01T00:00:00Z"),
                    _pv("1.18.0", published="2024-06-01T00:00:00Z"),
                ]
            },
            requires={("scipy", "1.18.0"): {"numpy": ">=2.0.0"}},
        )
        result = solve_transitive(records, registry, {})
        assert result.recommendations.get("scipy") == "1.18.0"

    def test_a_direct_dep_that_caps_the_package_demotes_the_pick(self) -> None:
        """Regression: django-allauth 65.19.4 needs oauthlib<4, yet oauthlib 4.0.0 was recommended with it."""
        records = [_rec("oauthlib", "3.3.1", constraint=">=3.3.0")]
        registry = _make_registry(
            {
                "oauthlib": [
                    _pv("3.3.1", published="2025-06-01T00:00:00Z"),
                    _pv("4.0.0", published="2026-01-01T00:00:00Z"),
                ]
            },
            requires={("django-allauth", "65.19.4"): {"oauthlib": "<4,>=3.3.0"}},
        )

        result = solve_transitive(records, registry, {}, external_targets={"django-allauth": "65.19.4"})

        assert result.recommendations.get("oauthlib") == "3.3.1"

    def test_a_direct_dep_that_raises_the_floor_lifts_the_pick_past_the_cooldown(self) -> None:
        """The cooldown steers the pick to 3.2.2; django-allauth 65.19.4 needs >=3.3.0, so 3.3.1 is taken."""
        records = [_rec("oauthlib", "3.2.0")]
        registry = _make_registry(
            {
                "oauthlib": [
                    _pv("3.2.0", published="2025-01-01T00:00:00Z"),
                    _pv("3.2.2", published="2025-01-01T00:00:00Z"),
                    _pv("3.3.1", published="2026-12-08T00:00:00Z"),
                ]
            },
            requires={("django-allauth", "65.19.4"): {"oauthlib": "<4,>=3.3.0"}},
        )

        result = solve_transitive(
            records,
            registry,
            {},
            now=datetime(2026, 12, 10, tzinfo=UTC),
            external_targets={"django-allauth": "65.19.4"},
        )

        assert result.recommendations.get("oauthlib") == "3.3.1"

    def test_a_cap_with_no_acceptable_version_left_drops_the_pick_and_says_why(self) -> None:
        """The CVE's only fix is past the cap: nothing is recommended, and the reason names the capping parent."""
        records = [_rec("oauthlib", "3.3.1", constraint=">=3.3.0", cve_affected=["3.3.1"])]
        registry = _make_registry(
            {
                "oauthlib": [
                    _pv("3.3.1", published="2025-06-01T00:00:00Z"),
                    _pv("4.0.0", published="2026-01-01T00:00:00Z"),
                ]
            },
            requires={("django-allauth", "65.19.4"): {"oauthlib": "<4,>=3.3.0"}},
        )

        result = solve_transitive(records, registry, {}, external_targets={"django-allauth": "65.19.4"})

        assert "oauthlib" not in result.recommendations
        assert result.rejected["oauthlib"].reason == "django-allauth 65.19.4 needs oauthlib<4,>=3.3.0"

    def test_a_parent_held_at_its_installed_version_still_binds_the_pick(self) -> None:
        records = [_rec("oauthlib", "3.3.1", constraint=">=3.3.0")]
        registry = _make_registry(
            {
                "oauthlib": [
                    _pv("3.3.1", published="2025-06-01T00:00:00Z"),
                    _pv("4.0.0", published="2026-01-01T00:00:00Z"),
                ]
            },
            requires={("django-allauth", "65.18.0"): {"oauthlib": "<4,>=3.3.0"}},
        )

        result = solve_transitive(records, registry, {}, external_targets={"django-allauth": "65.18.0"})

        assert result.recommendations.get("oauthlib") == "3.3.1"


def _make_nesting_registry(
    versions_by_name: dict[str, list[PackageVersion]],
    requires: dict[tuple[str, str], dict[str, str]] | None = None,
) -> MagicMock:
    """A registry for a package manager that nests copies, with npm's version semantics."""
    registry = _make_registry(versions_by_name, requires)
    registry.package_registry = ProjectPackagesRegistry.NPM
    registry.one_copy_per_name = False
    return registry


class TestSolveTransitiveWhereCopiesNest:
    """A fix for a vulnerable copy must not be dropped because some other copy sits at another version."""

    def test_a_cve_fix_survives_a_dependent_that_can_take_its_own_copy(self) -> None:
        """cross-spawn 7.0.6 fixes the advisory but needs which ^2; the hoisted which is 5, so npm nests one."""
        records = [_rec("cross-spawn", "7.0.5", cve_affected=["7.0.5"], age_days=100)]
        versions = {
            "cross-spawn": [
                _pv("7.0.5", published="2023-06-01T00:00:00Z"),
                _pv("7.0.6", published="2024-01-01T00:00:00Z"),
            ]
        }
        requires = {("cross-spawn", "7.0.6"): {"which": "^2.0.1"}}

        result = solve_transitive(
            records, _make_nesting_registry(versions, requires), {}, external_targets={"which": "5.0.0"}
        )

        assert result.recommendations.get("cross-spawn") == "7.0.6"
        assert result.rejected == {}

    def test_the_same_fix_is_dropped_where_one_copy_is_installed(self) -> None:
        """The contrast: with a single copy per name the unmet requirement really does block the fix."""
        records = [_rec("cross-spawn", "7.0.5", cve_affected=["7.0.5"], age_days=100)]
        registry = _make_registry(
            {
                "cross-spawn": [
                    _pv("7.0.5", published="2023-06-01T00:00:00Z"),
                    _pv("7.0.6", published="2024-01-01T00:00:00Z"),
                ]
            },
            requires={("cross-spawn", "7.0.6"): {"which": ">=2.0.1,<3"}},
        )

        result = solve_transitive(records, registry, {}, external_targets={"which": "5.0.0"})

        assert "cross-spawn" not in result.recommendations

    def test_another_copys_requirements_do_not_make_the_fix_unsatisfiable(self) -> None:
        """semver 7.8.4 is vulnerable; the ^6.3.1 edges belong to the 6.x copy and must not forbid 7.8.5."""
        record = _rec("semver", "7.8.4", cve_affected=["7.8.4"], age_days=100)
        record.all_constraints = ["^7.5.3", "^7.6.3", "^6.3.1"]
        versions = {
            "semver": [
                _pv("6.3.1", published="2022-01-01T00:00:00Z"),
                _pv("7.8.4", published="2023-06-01T00:00:00Z"),
                _pv("7.8.5", published="2024-01-01T00:00:00Z"),
            ]
        }

        result = solve_transitive([record], _make_nesting_registry(versions), {})

        assert result.recommendations.get("semver") == "7.8.5"
