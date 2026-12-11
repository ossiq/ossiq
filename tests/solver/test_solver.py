"""Unit tests for dependencies_solver.solve_direct."""

from __future__ import annotations

from unittest.mock import MagicMock

from packaging.version import Version as PV

from ossiq.adapters.api_interfaces import AbstractPackageRegistryApi
from ossiq.domain.common import ConstraintType, ProjectPackagesRegistry
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.project import ConstraintSource
from ossiq.domain.version import PackageVersion, PeerDependency
from ossiq.solver.dependencies_solver import build_requires_reason, build_requires_validator, solve_direct
from ossiq.solver.problem import PackageConstraint, SolverProblem

# ---------------------------------------------------------------------------
# Helpers (mirror test_universe.py style)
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
    peers: dict[str, PeerDependency] | None = None,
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
        declared_peer_dependencies=peers or {},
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


def _make_registry(
    versions_by_name: dict[str, list[PackageVersion]],
    requires: dict[tuple[str, str], dict[str, str]] | None = None,
) -> MagicMock:
    from ossiq.domain.common import ProjectPackagesRegistry

    registry = MagicMock(spec=AbstractPackageRegistryApi)
    registry.package_registry = ProjectPackagesRegistry.PYPI
    registry.package_versions.side_effect = lambda name: versions_by_name.get(name, [])
    registry.package_version_requires.side_effect = lambda name, version: (requires or {}).get((name, version), {})
    # Same source as the real adapter: a release's peers are whatever its PackageVersion declares.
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


class TestSolveDirectEmptyDeps:
    def test_empty_deps_returns_empty_dict(self) -> None:
        registry = _make_registry({})
        result = solve_direct([], registry, {})
        assert result.recommendations == {}
        registry.package_versions.assert_not_called()


class TestSolveDirectHappyPath:
    def test_returns_recommended_version_for_each_package(self) -> None:
        """Solver selects the freshest eligible version per package."""
        deps = [
            _FakeDep("requests", "2.28.0", constraint=">=2.0.0"),
            _FakeDep("flask", "2.0.0", constraint=">=2.0.0"),
        ]
        registry = _make_registry(
            {
                "requests": [
                    _pv("2.28.0", published="2023-01-01T00:00:00Z"),
                    _pv("2.32.0", published="2024-06-01T00:00:00Z"),
                ],
                "flask": [
                    _pv("2.0.0", published="2023-01-01T00:00:00Z"),
                    _pv("3.1.0", published="2024-06-01T00:00:00Z"),
                ],
            }
        )
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("requests") == "2.32.0"
        assert result.recommendations.get("flask") == "3.1.0"

    def test_result_is_dict_of_str_to_str(self) -> None:
        deps = [_FakeDep("requests", "2.28.0")]
        registry = _make_registry(
            {
                "requests": [
                    _pv("2.28.0", published="2023-01-01T00:00:00Z"),
                    _pv("2.32.0", published="2024-06-01T00:00:00Z"),
                ]
            }
        )
        result = solve_direct(deps, registry, {})
        assert isinstance(result.recommendations, dict)
        assert all(isinstance(k, str) and isinstance(v, str) for k, v in result.recommendations.items())


class TestSolveDirectNoEligibleCandidates:
    def test_all_candidates_excluded_returns_empty_dict(self) -> None:
        """When the constraint eliminates all candidates, return {} without raising."""
        deps = [_FakeDep("requests", "1.0.0", constraint=">=5.0.0")]
        registry = _make_registry({"requests": [_pv("1.0.0"), _pv("2.0.0")]})
        result = solve_direct(deps, registry, {})
        assert result.recommendations == {}


class TestSolveDirectPrereleaseFiltering:
    def test_prerelease_excluded_when_flag_false(self) -> None:
        """Pre-release candidates must not be selected when pre-releases are not allowed."""
        deps = [_FakeDep("requests", "2.28.0")]
        registry = _make_registry(
            {
                "requests": [
                    _pv("2.28.0", published="2023-01-01T00:00:00Z"),
                    _pv("3.0.0a1", published="2024-06-01T00:00:00Z", prerelease=True),
                ]
            }
        )
        result = solve_direct(deps, registry, {}, prereleases=Prereleases())
        assert result.recommendations.get("requests") == "2.28.0"

    def test_prerelease_included_when_flag_true(self) -> None:
        """Pre-release candidates are eligible when pre-releases are allowed."""
        deps = [_FakeDep("requests", "2.28.0")]
        registry = _make_registry(
            {
                "requests": [
                    _pv("2.28.0", published="2023-01-01T00:00:00Z"),
                    _pv("3.0.0a1", published="2024-06-01T00:00:00Z", prerelease=True),
                ]
            }
        )
        result = solve_direct(deps, registry, {}, prereleases=Prereleases(everywhere=True))
        assert "requests" in result.recommendations
        assert result.recommendations["requests"] == "3.0.0a1"


class TestSolveDirectPostSolveValidator:
    """Phase 4c: post_solve_validator triggers fallback when the top pick fails."""

    def test_validator_accepted_leaves_output_unchanged(self) -> None:
        deps = [_FakeDep("requests", "2.28.0")]
        registry = _make_registry(
            {
                "requests": [
                    _pv("2.28.0", published="2023-01-01T00:00:00Z"),
                    _pv("2.32.0", published="2024-06-01T00:00:00Z"),
                ]
            }
        )
        result = solve_direct(deps, registry, {}, post_solve_validator=lambda _pkg, _ver: True)
        assert result.recommendations.get("requests") == "2.32.0"

    def test_validator_fallback_to_second_candidate(self) -> None:
        """When validator rejects the top pick, the next eligible candidate is used."""
        deps = [_FakeDep("requests", "2.28.0")]
        registry = _make_registry(
            {
                "requests": [
                    _pv("2.28.0", published="2022-01-01T00:00:00Z"),
                    _pv("2.31.0", published="2023-06-01T00:00:00Z"),
                    _pv("2.32.0", published="2024-06-01T00:00:00Z"),
                ]
            }
        )
        # Reject 2.32.0 (top pick), accept 2.31.0.
        result = solve_direct(
            deps,
            registry,
            {},
            post_solve_validator=lambda _pkg, ver: ver != "2.32.0",
        )
        assert result.recommendations.get("requests") == "2.31.0"
        assert result.reasons.get("requests") is not None

    def test_validator_drops_package_when_no_fallback(self) -> None:
        """When all candidates are rejected, the package is dropped from recommendations."""
        deps = [_FakeDep("requests", "2.28.0")]
        registry = _make_registry(
            {
                "requests": [
                    _pv("2.28.0", published="2022-01-01T00:00:00Z"),
                    _pv("2.32.0", published="2024-06-01T00:00:00Z"),
                ]
            }
        )
        result = solve_direct(deps, registry, {}, post_solve_validator=lambda _pkg, _ver: False)
        assert "requests" not in result.recommendations
        assert "requests" in result.rejected
        assert result.rejected["requests"].version == "2.32.0"
        assert result.rejected["requests"].reason

    def test_validator_independent_per_package(self) -> None:
        """Validator rejection of one package does not affect another."""
        deps = [
            _FakeDep("requests", "2.28.0"),
            _FakeDep("flask", "2.0.0"),
        ]
        registry = _make_registry(
            {
                "requests": [
                    _pv("2.28.0", published="2022-01-01T00:00:00Z"),
                    _pv("2.32.0", published="2024-06-01T00:00:00Z"),
                ],
                "flask": [
                    _pv("2.0.0", published="2022-01-01T00:00:00Z"),
                    _pv("3.1.0", published="2024-06-01T00:00:00Z"),
                ],
            }
        )
        # Reject all requests versions; accept all flask versions.
        result = solve_direct(
            deps,
            registry,
            {},
            post_solve_validator=lambda pkg, _ver: pkg != "requests",
        )
        assert "requests" not in result.recommendations
        assert result.recommendations.get("flask") == "3.1.0"


class TestSolveDirectRequiresConsistency:
    """Joint requires-consistency: a pick conflicting with another pinned version is demoted."""

    def test_conflicting_requirement_demotes_to_compatible_candidate(self) -> None:
        """Regression: scikit-learn-style pick requiring numpy>=2.0.0 while numpy is held <2.0.0."""
        deps = [
            _FakeDep("scikit-learn", "1.8.0", constraint="<2.0.0"),
            _FakeDep("numpy", "1.26.4", constraint=">=1.20.0,!=1.24.2,<2.0.0"),
        ]
        registry = _make_registry(
            {
                "scikit-learn": [
                    _pv("1.8.0", published="2023-01-01T00:00:00Z"),
                    _pv("1.9.0", published="2024-06-01T00:00:00Z"),
                ],
                "numpy": [_pv("1.26.4", published="2023-01-01T00:00:00Z")],
            },
            requires={
                ("scikit-learn", "1.9.0"): {"numpy": ">=2.0.0"},
                ("scikit-learn", "1.8.0"): {"numpy": ">=1.19.0"},
            },
        )
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("scikit-learn") == "1.8.0"
        assert result.recommendations.get("numpy") == "1.26.4"

    def test_the_installed_releases_requirements_bind_the_solve(self) -> None:
        """wagtail stays at 8.1 and caps django-taggit, though the version list carries no requirements for it."""
        deps = [
            _FakeDep("wagtail", "8.1", constraint=">=8.1,<8.2"),
            _FakeDep("django-taggit", "6.1.0", constraint=">=6.1.0"),
        ]
        registry = _make_registry(
            {"wagtail": [_pv("8.1")], "django-taggit": [_pv("6.1.0"), _pv("7.0.0")]},
            requires={("wagtail", "8.1"): {"django-taggit": "<7,>=5.0"}},
        )
        result = solve_direct(deps, registry, {})
        assert result.recommendations == {"wagtail": "8.1", "django-taggit": "6.1.0"}
        assert result.rejected == {}

    def test_requirement_satisfied_by_co_recommendation_keeps_pick(self) -> None:
        deps = [_FakeDep("a", "1.0.0"), _FakeDep("b", "2.0.0")]
        registry = _make_registry(
            {
                "a": [_pv("1.0.0"), _pv("2.0.0")],
                "b": [_pv("2.0.0"), _pv("2.5.0")],
            },
            requires={("a", "2.0.0"): {"b": ">=2.0"}},
        )
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("a") == "2.0.0"
        assert result.recommendations.get("b") == "2.5.0"

    def test_requirement_on_package_outside_solution_is_ignored(self) -> None:
        deps = [_FakeDep("a", "1.0.0")]
        registry = _make_registry(
            {"a": [_pv("1.0.0"), _pv("2.0.0")]},
            requires={("a", "2.0.0"): {"unrelated": ">=99.0"}},
        )
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("a") == "2.0.0"

    def test_empty_requires_and_empty_spec_keep_pick(self) -> None:
        deps = [_FakeDep("a", "1.0.0"), _FakeDep("b", "1.0.0")]
        registry = _make_registry(
            {
                "a": [_pv("1.0.0"), _pv("2.0.0")],
                "b": [_pv("1.0.0")],
            },
            requires={("a", "2.0.0"): {"b": ""}},
        )
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("a") == "2.0.0"

    def test_demote_walk_picks_newest_requires_compatible_candidate(self) -> None:
        deps = [_FakeDep("a", "1.0.0"), _FakeDep("b", "1.0.0")]
        registry = _make_registry(
            {
                "a": [_pv("1.0.0"), _pv("2.5.0"), _pv("3.0.0")],
                "b": [_pv("1.0.0")],
            },
            requires={
                ("a", "3.0.0"): {"b": ">=9.0"},
                ("a", "2.5.0"): {"b": ">=1.0"},
            },
        )
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("a") == "2.5.0"

    def test_combined_with_post_solve_validator(self) -> None:
        """Both the requires check and the caller's validator must accept a candidate."""
        deps = [_FakeDep("a", "1.0.0"), _FakeDep("b", "1.0.0")]
        registry = _make_registry(
            {
                "a": [_pv("1.0.0"), _pv("2.0.0"), _pv("3.0.0")],
                "b": [_pv("1.0.0")],
            },
            requires={("a", "2.0.0"): {"b": ">=9.0"}},
        )
        # Validator rejects the top pick 3.0.0; requires check rejects 2.0.0 -> 1.0.0 remains.
        result = solve_direct(
            deps,
            registry,
            {},
            post_solve_validator=lambda _pkg, ver: ver != "3.0.0",
        )
        assert result.recommendations.get("a") == "1.0.0"

    def test_stale_recommendation_invalidated_by_fixpoint(self) -> None:
        """A pick validated against a co-recommendation that later gets demoted must be re-checked."""
        deps = [
            _FakeDep("a", "1.0.0"),
            _FakeDep("b", "1.0.0"),
            _FakeDep("c", "1.0.0", constraint="<2.0.0"),
        ]
        registry = _make_registry(
            {
                "a": [_pv("1.0.0"), _pv("2.0.0")],
                "b": [_pv("1.0.0"), _pv("2.0.0")],
                "c": [_pv("1.0.0")],
            },
            requires={
                # b@2.0.0 conflicts with c (held at 1.0.0) and gets demoted to 1.0.0;
                # a@2.0.0 was valid against b's original 2.0.0 pick and must follow it down.
                ("b", "2.0.0"): {"c": ">=2.0"},
                ("a", "2.0.0"): {"b": ">=2.0"},
            },
        )
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("b") == "1.0.0"
        assert result.recommendations.get("a") == "1.0.0"
        assert result.recommendations.get("c") == "1.0.0"


class TestPeerConstraintBlocksUpgrade:
    """Regression: peer requirements reach the solver as hard L1 constraints for direct deps.

    Mirrors the frontend/ ERESOLVE — typescript was bumped to 7.x while the whole
    @typescript-eslint stack peer-requires ">=4.8.4 <6.1.0", so npm install failed.
    """

    @staticmethod
    def npm_registry(versions_by_name: dict[str, list[PackageVersion]]) -> MagicMock:
        from ossiq.domain.common import ProjectPackagesRegistry

        registry = _make_registry(versions_by_name)
        registry.package_registry = ProjectPackagesRegistry.NPM
        return registry

    def test_peer_bound_blocks_major_upgrade(self) -> None:
        deps = [_FakeDep("typescript", "6.0.3", constraint=">=5.0.0", all_constraints=[">=4.8.4 <6.1.0"])]
        registry = self.npm_registry({"typescript": [_pv("6.0.3"), _pv("6.0.9"), _pv("7.0.2")]})
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("typescript") == "6.0.9"

    def test_without_peer_bound_the_major_upgrade_is_recommended(self) -> None:
        """Negative control: proves the block above comes from the constraint, not the fixture."""
        deps = [_FakeDep("typescript", "6.0.3", constraint=">=5.0.0")]
        registry = self.npm_registry({"typescript": [_pv("6.0.3"), _pv("6.0.9"), _pv("7.0.2")]})
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("typescript") == "7.0.2"

    def test_wide_peer_specs_do_not_block(self) -> None:
        deps = [_FakeDep("typescript", "6.0.3", constraint=">=5.0.0", all_constraints=[">=4.5.0", "*"])]
        registry = self.npm_registry({"typescript": [_pv("6.0.3"), _pv("7.0.2")]})
        result = solve_direct(deps, registry, {})
        assert result.recommendations.get("typescript") == "7.0.2"

    def test_every_candidate_blocked_yields_no_recommendation(self) -> None:
        """An unsatisfiable peer set must drop the package, not crash the whole solve."""
        deps = [
            _FakeDep("typescript", "6.0.3", constraint=">=5.0.0", all_constraints=["<1.0.0"]),
            _FakeDep("other", "1.0.0"),
        ]
        registry = self.npm_registry(
            {"typescript": [_pv("6.0.3"), _pv("7.0.2")], "other": [_pv("1.0.0"), _pv("2.0.0")]}
        )
        result = solve_direct(deps, registry, {})
        assert "typescript" not in result.recommendations
        assert result.recommendations.get("other") == "2.0.0"


class TestCandidatePeersAreSolved:
    """Peers are read per candidate version, so a family can move together and nothing moves alone.

    Replaces the static lockfile snapshot as the thing a direct dep is held to: the peers a
    *candidate* declares are what npm will check, not the ones the installed release did.
    """

    @staticmethod
    def npm_registry(versions_by_name: dict[str, list[PackageVersion]]) -> MagicMock:
        registry = _make_registry(versions_by_name)
        registry.package_registry = ProjectPackagesRegistry.NPM
        registry.one_copy_per_name = False
        return registry

    @staticmethod
    def npm_problem(installed: dict[str, str]) -> SolverProblem:
        constraints = tuple(PackageConstraint(name, None, ConstraintType.DECLARED, v) for name, v in installed.items())
        return SolverProblem(
            constraints=constraints, candidates={}, engine_context={}, registry=ProjectPackagesRegistry.NPM
        )

    def lockstep_deps(self) -> list[_FakeDep]:
        return [_FakeDep("vue", "3.5.43", constraint="^3.5.43"), _FakeDep("@vue/server-renderer", "3.5.43")]

    def test_a_lockstep_family_moves_together(self) -> None:
        """@vue/server-renderer peer-pins vue exactly: bumping one half drags the other."""
        registry = self.npm_registry(
            {
                "vue": [_pv("3.5.43"), _pv("3.5.44")],
                "@vue/server-renderer": [
                    _pv("3.5.43", peers={"vue": PeerDependency("3.5.43")}),
                    _pv("3.5.44", peers={"vue": PeerDependency("3.5.44")}),
                ],
            }
        )

        result = solve_direct(self.lockstep_deps(), registry, {})

        assert result.recommendations.get("vue") == "3.5.44"
        assert result.recommendations.get("@vue/server-renderer") == "3.5.44"

    def test_a_lockstep_family_stays_put_when_one_half_has_no_matching_release(self) -> None:
        """No mismatched pair, ever: with no server-renderer for 3.5.44, vue is not bumped alone."""
        registry = self.npm_registry(
            {
                "vue": [_pv("3.5.43"), _pv("3.5.44")],
                "@vue/server-renderer": [_pv("3.5.43", peers={"vue": PeerDependency("3.5.43")})],
            }
        )

        result = solve_direct(self.lockstep_deps(), registry, {})

        assert result.recommendations.get("vue") in (None, "3.5.43")
        assert result.recommendations.get("@vue/server-renderer") in (None, "3.5.43")

    def test_a_candidates_new_peer_that_conflicts_with_a_co_recommendation_is_demoted(self) -> None:
        """a@2.0.0 newly peer-requires b>=2, but b has nowhere to go: a is held back, not emitted."""
        deps = [_FakeDep("a", "1.0.0"), _FakeDep("b", "1.0.0")]
        registry = self.npm_registry(
            {
                "a": [_pv("1.0.0"), _pv("2.0.0", peers={"b": PeerDependency(">=2")})],
                "b": [_pv("1.0.0")],
            }
        )

        result = solve_direct(deps, registry, {})

        assert result.recommendations.get("a") in (None, "1.0.0")

    def test_optional_peer_absent_from_the_tree_does_not_constrain(self) -> None:
        deps = [_FakeDep("plugin", "1.0.0")]
        registry = self.npm_registry(
            {"plugin": [_pv("1.0.0"), _pv("2.0.0", peers={"host": PeerDependency("^9", optional=True)})]}
        )

        result = solve_direct(deps, registry, {})

        assert result.recommendations.get("plugin") == "2.0.0"

    def test_optional_peer_present_in_the_tree_does_constrain(self) -> None:
        deps = [_FakeDep("plugin", "1.0.0"), _FakeDep("host", "1.0.0")]
        registry = self.npm_registry(
            {
                "plugin": [_pv("1.0.0"), _pv("2.0.0", peers={"host": PeerDependency("^9", optional=True)})],
                "host": [_pv("1.0.0")],
            }
        )

        result = solve_direct(deps, registry, {})

        assert result.recommendations.get("plugin") in (None, "1.0.0")

    def test_a_required_peer_with_no_range_is_unconstrained(self) -> None:
        deps = [_FakeDep("plugin", "1.0.0"), _FakeDep("host", "1.0.0")]
        registry = self.npm_registry(
            {
                "plugin": [_pv("1.0.0"), _pv("2.0.0", peers={"host": PeerDependency("")})],
                "host": [_pv("1.0.0")],
            }
        )

        result = solve_direct(deps, registry, {})

        assert result.recommendations.get("plugin") == "2.0.0"

    def test_a_bare_peer_spec_is_an_exact_version(self) -> None:
        """npm reads `3.5.38` as exactly that, not as ^3.5.38."""
        registry = self.npm_registry({"@vue/server-renderer": [_pv("3.5.38", peers={"vue": PeerDependency("3.5.38")})]})
        problem = self.npm_problem({"vue": "3.5.38", "@vue/server-renderer": "3.5.38"})

        reason_for = build_requires_reason(problem, registry, {}, {})

        assert reason_for("vue", "3.5.38") is None
        assert reason_for("vue", "3.5.40") == "@vue/server-renderer 3.5.38 peer-requires vue 3.5.38"

    def test_a_held_package_that_peer_requires_the_candidate_names_it(self) -> None:
        registry = self.npm_registry({"a": [_pv("1.0.0", peers={"b": PeerDependency("^1")})]})
        problem = self.npm_problem({"a": "1.0.0", "b": "1.0.0"})

        reason_for = build_requires_reason(problem, registry, {}, {})

        assert reason_for("b", "2.0.0") == "a 1.0.0 peer-requires b ^1"
        assert reason_for("b", "1.2.0") is None

    def test_the_candidates_own_peer_names_what_it_is_held_against(self) -> None:
        registry = self.npm_registry({"a": [_pv("2.0.0", peers={"b": PeerDependency(">=2")})]})
        problem = self.npm_problem({"a": "1.0.0", "b": "1.0.0"})

        reason_for = build_requires_reason(problem, registry, {}, {})

        assert reason_for("a", "2.0.0") == "a 2.0.0 peer-requires b >=2, held at 1.0.0"

    def test_a_package_left_where_it_is_is_not_judged_by_its_peers(self) -> None:
        registry = self.npm_registry({"a": [_pv("1.0.0", peers={"b": PeerDependency(">=2")})]})
        problem = self.npm_problem({"a": "1.0.0", "b": "1.0.0"})

        reason_for = build_requires_reason(problem, registry, {}, {})

        assert reason_for("a", "1.0.0") is None

    def test_a_range_the_installed_release_already_missed_is_not_new_breakage(self) -> None:
        """a 1.0.0 wants b ^1 but b 2.0.0 is installed: b 2.1.0 is not what broke it."""
        registry = self.npm_registry({"a": [_pv("1.0.0", peers={"b": PeerDependency("^1")})]})
        problem = self.npm_problem({"a": "1.0.0", "b": "2.0.0"})

        reason_for = build_requires_reason(problem, registry, {}, {})

        assert reason_for("b", "2.1.0") is None

    def test_peers_are_not_nestable_where_dependencies_are(self) -> None:
        """The same range as a dependency would get its own copy under npm; as a peer it cannot."""
        nested = self.npm_registry({})
        nested.package_version_requires.side_effect = lambda name, version: {"b": "^1"} if name == "a" else {}
        peered = self.npm_registry({"a": [_pv("1.0.0", peers={"b": PeerDependency("^1")})]})
        problem = self.npm_problem({"a": "0.9.0", "b": "1.0.0"})

        as_dependency = build_requires_reason(problem, nested, {}, {"b": "2.0.0"})
        as_peer = build_requires_reason(problem, peered, {}, {"b": "2.0.0"})

        assert as_dependency("a", "1.0.0") is None
        assert as_peer("a", "1.0.0") == "a 1.0.0 peer-requires b ^1, held at 2.0.0"


class TestBuildRequiresReason:
    """build_requires_reason names the specific dep/spec/target that broke consistency, and
    build_requires_validator is the same check reduced to a bool — so the reason a candidate is
    reported with can never disagree with the verdict that dropped it."""

    def test_names_conflicting_dep_spec_and_target(self) -> None:
        registry = _make_registry({}, requires={("flask", "3.1.0"): {"werkzeug": ">=3.0.0"}})
        problem = SolverProblem(constraints=(), candidates={}, engine_context={})

        reason_for = build_requires_reason(problem, registry, {}, {"werkzeug": "2.0.0"})

        assert reason_for("flask", "3.1.0") == "werkzeug needs >=3.0.0, held at 2.0.0"

    def test_returns_none_when_no_requires_conflict(self) -> None:
        """No declared requirement conflicts with a recommendation/target - nothing to name."""
        registry = _make_registry({}, requires={("requests", "2.32.0"): {}})
        problem = SolverProblem(constraints=(), candidates={}, engine_context={})

        reason_for = build_requires_reason(problem, registry, {}, {})

        assert reason_for("requests", "2.32.0") is None

    def test_validator_is_the_reason_function_reduced_to_a_bool(self) -> None:
        registry = _make_registry({}, requires={("flask", "3.1.0"): {"werkzeug": ">=3.0.0"}})
        problem = SolverProblem(constraints=(), candidates={}, engine_context={})
        targets = {"werkzeug": "2.0.0"}

        reason_for = build_requires_reason(problem, registry, {}, targets)
        validate = build_requires_validator(problem, registry, {}, targets)

        assert validate("flask", "3.1.0") is (reason_for("flask", "3.1.0") is None) is False

    def test_names_an_external_target_that_caps_the_candidate(self) -> None:
        """A direct dep held at a release that caps this package rejects a pick past the cap."""
        registry = _make_registry({}, requires={("django-allauth", "65.19.4"): {"oauthlib": "<4,>=3.3.0"}})
        problem = SolverProblem(constraints=(), candidates={}, engine_context={})

        reason_for = build_requires_reason(problem, registry, {}, {"django-allauth": "65.19.4"})

        assert reason_for("oauthlib", "4.0.0") == "django-allauth 65.19.4 needs oauthlib<4,>=3.3.0"
        assert reason_for("oauthlib", "3.3.1") is None

    def test_names_a_package_left_at_its_installed_version_that_caps_the_candidate(self) -> None:
        registry = _make_registry({}, requires={("wagtail", "8.1"): {"django-taggit": "<7"}})

        def reason_for(installed_taggit: str, candidate: str) -> str | None:
            problem = SolverProblem(
                constraints=tuple(
                    PackageConstraint(name, None, ConstraintType.DECLARED, version)
                    for name, version in (("wagtail", "8.1"), ("django-taggit", installed_taggit))
                ),
                candidates={},
                engine_context={},
            )
            return build_requires_reason(problem, registry, {}, {})("django-taggit", candidate)

        assert reason_for("6.1.0", "7.0.0") == "wagtail 8.1 needs django-taggit<7"
        # The installed release already misses the range: the project stands like that today.
        assert reason_for("8.0.0", "9.0.0") is None

    def test_an_external_targets_raised_floor_binds_though_the_installed_release_misses_it(self) -> None:
        registry = _make_registry({}, requires={("django-allauth", "65.19.4"): {"oauthlib": "<4,>=3.3.0"}})
        problem = SolverProblem(
            constraints=(PackageConstraint("oauthlib", None, ConstraintType.DECLARED, "3.2.0"),),
            candidates={},
            engine_context={},
        )

        reason_for = build_requires_reason(problem, registry, {}, {"django-allauth": "65.19.4"})

        assert reason_for("oauthlib", "3.2.2") == "django-allauth 65.19.4 needs oauthlib<4,>=3.3.0"
        assert reason_for("oauthlib", "3.3.1") is None

    def test_an_external_target_that_does_not_mention_the_candidate_is_no_obstacle(self) -> None:
        registry = _make_registry({}, requires={("django", "6.1.1"): {"asgiref": ">=3.9.1"}})
        problem = SolverProblem(constraints=(), candidates={}, engine_context={})

        reason_for = build_requires_reason(problem, registry, {}, {"django": "6.1.1"})

        assert reason_for("oauthlib", "4.0.0") is None

    def test_an_external_target_that_leaves_the_candidate_unconstrained_is_no_obstacle(self) -> None:
        registry = _make_registry({}, requires={("tiktoken", "0.14.0"): {"requests": ""}})
        problem = SolverProblem(constraints=(), candidates={}, engine_context={})

        reason_for = build_requires_reason(problem, registry, {}, {"tiktoken": "0.14.0"})

        assert reason_for("requests", "2.34.2") is None

    @staticmethod
    def nesting_registry(requires: dict[tuple[str, str], dict[str, str]]) -> MagicMock:
        registry = _make_registry({}, requires=requires)
        registry.package_registry = ProjectPackagesRegistry.NPM
        registry.one_copy_per_name = False
        return registry

    @staticmethod
    def npm_problem(installed: dict[str, str]) -> SolverProblem:
        constraints = tuple(PackageConstraint(name, None, ConstraintType.DECLARED, v) for name, v in installed.items())
        return SolverProblem(
            constraints=constraints, candidates={}, engine_context={}, registry=ProjectPackagesRegistry.NPM
        )

    def test_a_dependent_the_target_cannot_satisfy_gets_its_own_copy_where_copies_nest(self) -> None:
        """cross-spawn needs which ^2 while the hoisted which is 5: npm installs a second which."""
        registry = self.nesting_registry({("cross-spawn", "7.0.6"): {"which": "^2.0.1"}})
        problem = self.npm_problem({"cross-spawn": "7.0.5", "which": "2.0.2"})

        reason_for = build_requires_reason(problem, registry, {}, {"which": "5.0.0"})

        assert reason_for("cross-spawn", "7.0.6") is None

    def test_the_same_requirement_still_blocks_where_one_copy_is_installed(self) -> None:
        registry = _make_registry({}, requires={("cross-spawn", "7.0.6"): {"which": ">=2.0.1,<3"}})
        problem = SolverProblem(constraints=(), candidates={}, engine_context={})

        reason_for = build_requires_reason(problem, registry, {}, {"which": "5.0.0"})

        assert reason_for("cross-spawn", "7.0.6") == "which needs >=2.0.1,<3, held at 5.0.0"

    def test_a_keyed_override_binds_the_edges_the_installed_copy_satisfies(self) -> None:
        """`b@2.0.0: 3.0.0` rewrites a's ^2.0.0 edge, so b 3.0.0 would break a 1.1.0's declared range."""
        registry = self.nesting_registry({("a", "1.1.0"): {"b": "^2.0.0"}})
        problem = self.npm_problem({"a": "1.0.0", "b": "2.0.0"})

        reason_for = build_requires_reason(problem, registry, {"b": "3.0.0"}, {}, keyed_overrides=True)

        assert reason_for("a", "1.1.0") == "b needs ^2.0.0, held at 3.0.0"

    def test_a_requirement_only_another_copy_satisfies_does_not_bind(self) -> None:
        """b is installed at 1.5.0, so a's ^2.0.0 is met by a different copy the override never touches."""
        registry = self.nesting_registry({("a", "1.1.0"): {"b": "^2.0.0"}})
        problem = self.npm_problem({"a": "1.0.0", "b": "1.5.0"})

        reason_for = build_requires_reason(problem, registry, {"b": "3.0.0"}, {}, keyed_overrides=True)

        assert reason_for("a", "1.1.0") is None

    def test_an_external_target_capping_the_candidate_only_binds_through_a_keyed_override(self) -> None:
        registry = self.nesting_registry({("parent", "1.0.0"): {"child": "<4"}})
        problem = self.npm_problem({"child": "3.3.1"})

        direct = build_requires_reason(problem, registry, {}, {"parent": "1.0.0"})
        transitive = build_requires_reason(problem, registry, {}, {"parent": "1.0.0"}, keyed_overrides=True)

        assert direct("child", "4.0.0") is None
        assert transitive("child", "4.0.0") == "parent 1.0.0 needs child<4"

    def test_a_package_is_not_held_to_its_own_target_entry(self) -> None:
        registry = _make_registry({}, requires={("oauthlib", "3.3.1"): {"oauthlib": "<3"}})
        problem = SolverProblem(constraints=(), candidates={}, engine_context={})

        reason_for = build_requires_reason(problem, registry, {}, {"oauthlib": "3.3.1"})

        assert reason_for("oauthlib", "4.0.0") is None
