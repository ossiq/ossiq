"""Builders shared by the package deep-dive tests."""

from unittest.mock import MagicMock

from packaging.version import Version

from ossiq.domain.common import ConstraintType, ProjectPackagesRegistry, RegistryStatus
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.domain.diagnostics import SourceFetch
from ossiq.domain.gate import GateConfig
from ossiq.domain.package import Package
from ossiq.domain.policy import Policy
from ossiq.domain.prereleases import Prereleases
from ossiq.domain.privacy import PrivateNames
from ossiq.domain.project import ConstraintSource
from ossiq.domain.runtime import EngineContext
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.version import PackageVersion, VersionsDifference
from ossiq.service.project.models import ScanRecord, ScanResult

CONSTRAINT = ConstraintSource(type=ConstraintType.DECLARED, source_file="package.json")


def pv(
    version: str,
    *,
    is_prerelease: bool = False,
    is_deprecated: bool = False,
    deprecation_message: str | None = None,
) -> PackageVersion:
    return PackageVersion(
        version=version,
        license=None,
        package_url=f"https://example.com/{version}",
        declared_dependencies={},
        published_date_iso="2024-01-01T00:00:00Z",
        is_prerelease=is_prerelease,
        is_deprecated=is_deprecated,
        deprecation_message=deprecation_message,
    )


def make_record(
    name: str = "pkg",
    *,
    installed: str = "1.0.0",
    recommended: str | None = None,
    rung: RecommendationRung | None = None,
    dependency_path: list[str] | None = None,
    version_constraint: str | None = None,
) -> ScanRecord:
    return ScanRecord(
        package_name=name,
        dependency_name=name,
        is_optional_dependency=False,
        installed_version=installed,
        latest_version="2.0.0",
        versions_diff_index=VersionsDifference(installed, "2.0.0", 5, "DIFF_MAJOR"),
        time_lag_days=None,
        releases_lag=None,
        cve=[],
        constraint_info=CONSTRAINT,
        recommended_version=recommended,
        recommended_from_rung=rung,
        dependency_path=dependency_path,
        version_constraint=version_constraint,
        compatibility=CompatibilityFacts(),
    )


def serve(registry: MagicMock, package: Package) -> None:
    """Have the mocked registry return *package* for any name it is asked about."""
    registry.packages_info_batch.side_effect = lambda names: SourceFetch({name: package for name in names})


def make_sources(releases: list[PackageVersion]) -> MagicMock:
    sources = MagicMock()
    sources.private_names = PrivateNames()
    sources.prereleases = Prereleases()
    sources.release_cutoff = None
    sources.policy = Policy()
    sources.gate = GateConfig()
    sources.packages_manager.installer_caps.return_value = {}
    registry = sources.packages_registry
    registry.package_registry = ProjectPackagesRegistry.NPM
    registry.package_versions.return_value = releases
    # Served from the default registry, so no routing makes a package private.
    registry.registry_url = registry.registry_url_for.return_value = "https://registry.test"

    # Real ordering: the solver and clamp both compare versions, and a MagicMock comparator
    # silently orders by object identity.
    def compare(v1: str, v2: str) -> int:
        p1, p2 = Version(v1), Version(v2)
        return -1 if p1 < p2 else (1 if p1 > p2 else 0)

    registry.compare_versions.side_effect = compare
    registry.newest_version.side_effect = lambda candidates: (
        max(list(candidates), key=lambda p: Version(p.version)) if list(candidates) else None
    )
    serve(
        registry,
        Package(
            registry=ProjectPackagesRegistry.NPM,
            name="pkg",
            latest_version="2.0.0",
            next_version=None,
            repo_url=None,
        ),
    )
    registry.fetch_downloads_recent.return_value = None
    return sources


def make_scan(records: list[ScanRecord], transitive: list[ScanRecord] | None = None) -> ScanResult:
    return ScanResult(
        project_name="proj",
        packages_registry="NPM",
        project_path=".",
        production_packages=records,
        optional_packages=[],
        transitive_packages=transitive or [],
        engine_context=EngineContext(),
    )


# ---------------------------------------------------------------------------
# The registry's verdict: deprecated / archived / quarantined packages and releases
# ---------------------------------------------------------------------------

LEFT_PAD_NOTE = "use String.prototype.padStart()"


def make_package(
    status: RegistryStatus | None,
    *,
    registry: ProjectPackagesRegistry = ProjectPackagesRegistry.NPM,
    message: str | None = None,
    latest: str = "2.0.0",
    repo_url: str | None = None,
) -> Package:
    return Package(
        registry=registry,
        name="pkg",
        latest_version=latest,
        next_version=None,
        repo_url=repo_url,
        registry_status=status,
        deprecation_message=message,
    )


def prospective_sources(package: Package, releases: list[PackageVersion]) -> MagicMock:
    sources = make_sources(releases)
    serve(sources.packages_registry, package)
    sources.cve_database.get_package_advisories.return_value = SourceFetch({})
    sources.epss_score_database.get_epss_batch.return_value = SourceFetch({})
    return sources
