"""Builders shared by the update strategy tests."""

from datetime import UTC, datetime
from unittest.mock import MagicMock

from packaging.version import Version

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.project import ConstraintSource
from ossiq.domain.runtime import EngineContext, EngineContextSource, ModuleSystem
from ossiq.domain.version import PackageVersion, PeerDependency, VersionsDifference
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.strategy.apply import apply_update_strategy
from ossiq.strategy.overrides import StrategyPlan
from ossiq.strategy.pyramid import UpdateStrategy

CONSTRAINT_SOURCE = ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml")
NO_DIFF = VersionsDifference("1.0.0", "1.0.0", 0, diff_name="LATEST")
NOW = datetime(2024, 6, 1, tzinfo=UTC)
STANDARD_PLAN = StrategyPlan(default=UpdateStrategy.STANDARD)


def pv(
    version: str,
    published: str | None = "2024-01-01T00:00:00Z",
    module_system: ModuleSystem | None = None,
    runtime_requirements: dict[str, str] | None = None,
    peers: dict[str, PeerDependency] | None = None,
) -> PackageVersion:
    return PackageVersion(
        version=version,
        license=None,
        package_url=f"https://example.com/{version}",
        declared_dependencies={},
        published_date_iso=published,
        module_system=module_system,
        runtime_requirements=runtime_requirements,
        declared_peer_dependencies=peers or {},
    )


def make_registry(versions_by_name: dict[str, list[PackageVersion]]) -> MagicMock:
    registry = MagicMock()
    registry.package_registry = ProjectPackagesRegistry.PYPI
    registry.one_copy_per_name = True
    registry.refuses_engine_mismatch = True
    registry.package_versions.side_effect = lambda name: versions_by_name.get(name, [])
    # Same source as the real adapter: a release's peers are whatever its PackageVersion declares.
    registry.package_version_peers.side_effect = lambda name, version: next(
        (p.declared_peer_dependencies for p in versions_by_name.get(name, []) if p.version == version), {}
    )
    registry.difference_versions.return_value = NO_DIFF

    def compare(v1: str, v2: str) -> int:
        p1, p2 = Version(v1), Version(v2)
        return -1 if p1 < p2 else (1 if p1 > p2 else 0)

    def newest(candidates):
        as_list = list(candidates)
        return max(as_list, key=lambda p: Version(p.version)) if as_list else None

    registry.compare_versions.side_effect = compare
    registry.newest_version.side_effect = newest
    return registry


def make_npm_registry(versions_by_name: dict[str, list[PackageVersion]]) -> MagicMock:
    registry = make_registry(versions_by_name)
    registry.package_registry = ProjectPackagesRegistry.NPM
    registry.one_copy_per_name = False
    registry.refuses_engine_mismatch = False
    return registry


def make_record(
    name: str,
    installed: str,
    version_constraint: str | None = None,
    version_constraint_declared: str | None = None,
) -> ScanRecord:
    return ScanRecord(
        package_name=name,
        dependency_name=name,
        is_optional_dependency=False,
        installed_version=installed,
        latest_version=None,
        versions_diff_index=NO_DIFF,
        time_lag_days=None,
        releases_lag=0,
        cve=[],
        constraint_info=CONSTRAINT_SOURCE,
        version_constraint=version_constraint,
        version_constraint_declared=version_constraint_declared,
    )


UUID_RELEASES = [
    pv("8.3.2", module_system=ModuleSystem.DUAL),
    pv("9.0.1", module_system=ModuleSystem.DUAL),
    pv("10.0.0", module_system=ModuleSystem.DUAL),
    pv("11.0.5", module_system=ModuleSystem.DUAL),
    pv("11.1.1", module_system=ModuleSystem.DUAL),
    pv("12.0.0", module_system=ModuleSystem.ESM_ONLY),
    pv("13.0.2", module_system=ModuleSystem.ESM_ONLY),
    pv("14.0.2", module_system=ModuleSystem.ESM_ONLY),
]
UUID_ADVISORY = CVE(
    id="GHSA-w5hq-g745-h8pq",
    cve_ids=("GHSA-w5hq-g745-h8pq",),
    source=CveDatabase.OSV,
    package_name="uuid",
    package_registry=ProjectPackagesRegistry.NPM,
    summary="uuid < 11.1.1",
    severity=Severity.HIGH,
    affected_versions=("8.3.2", "9.0.1", "10.0.0", "11.0.5"),
    affected_ranges=(),
    published=None,
    link="https://osv.dev/vulnerability/GHSA-w5hq-g745-h8pq",
)


def recommend_for_cjs_project(
    name: str,
    releases: list[PackageVersion],
    installed: str,
    *,
    node_version: str | None,
    strategy: UpdateStrategy = UpdateStrategy.STANDARD,
    cves: list[CVE] | None = None,
) -> ScanRecord:
    """Run apply_update_strategy for one exact-pinned dependency of a CommonJS npm project."""
    registry = make_npm_registry({name: releases})
    record = make_record(name, installed, version_constraint=installed, version_constraint_declared=installed)
    record.cve = list(cves or [])
    engine_context = (
        EngineContext({"node": node_version}, EngineContextSource.DETECTED) if node_version else EngineContext()
    )
    apply_update_strategy(
        [record],
        registry,
        StrategyPlan(default=strategy),
        versions_since={(name, installed): [r for r in releases if Version(r.version) >= Version(installed)]},
        transitive_by_name={},
        installed_names=set(),
        prereleases=Prereleases(),
        now=NOW,
        project_declares_esm=False,
        engine_context=engine_context,
    )
    return record
