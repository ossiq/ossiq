"""Fixtures shared by the JSON export tests."""

import pytest

from ossiq.domain.common import (
    ConstraintType,
    ProjectPackagesRegistry,
)
from ossiq.domain.cve import CVE, CveDatabase, Severity
from ossiq.domain.project import ConstraintSource
from ossiq.domain.runtime import EngineContext, EngineContextSource, RuntimeMismatch
from ossiq.domain.version import VersionsDifference
from ossiq.service.library_scan import UpgradePath
from ossiq.service.project.models import IgnoredDependency, ScanRecord, ScanResult
from ossiq.settings import Settings
from tests.ui.renderers.export.helpers import enumerated_advisory, profile_record


@pytest.fixture
def settings():
    """Create Settings instance for tests."""
    return Settings()


@pytest.fixture
def sample_cve():
    """Create a sample CVE for testing."""
    return CVE(
        id="GHSA-test-1234",
        cve_ids=("CVE-2023-12345",),
        source=CveDatabase.GHSA,
        package_name="react",
        package_registry=ProjectPackagesRegistry.NPM,
        summary="Test vulnerability",
        severity=Severity.HIGH,
        affected_versions=("<18.0.0",),
        affected_ranges=(),
        published="2023-03-15T00:00:00Z",
        link="https://example.com/advisory",
    )


@pytest.fixture
def sample_project_metrics_record(sample_cve):
    """Create a sample ScanRecord for testing."""
    return ScanRecord(
        package_name="react",
        dependency_name="react",
        is_optional_dependency=False,
        installed_version="17.0.2",
        latest_version="18.2.0",
        versions_diff_index=VersionsDifference(
            version1="17.0.2", version2="18.2.0", diff_index=5, diff_name="DIFF_MAJOR"
        ),
        time_lag_days=245,
        releases_lag=12,
        cve=[sample_cve],
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file="package.json"),
    )


@pytest.fixture
def output_file(tmp_path):
    """Create output file path fixture with automatic cleanup."""
    output_path = tmp_path / "export.json"
    yield output_path


@pytest.fixture
def profile_scan() -> ScanResult:
    """Two direct dependencies (one vulnerable, one with nothing to do) and five transitives, only
    one of which needs attention - the other four merely drift."""
    vulnerable = profile_record("vulnerable", cve=[enumerated_advisory("vulnerable")], recommended_version="1.0.1")
    quiet = profile_record(
        "quiet",
        latest_version="1.0.0",
        versions_diff_index=VersionsDifference("1.0.0", "1.0.0", 0, "LATEST"),
        time_lag_days=0,
        releases_lag=0,
    )
    transitives = [
        profile_record(
            "risky-dep",
            dependency_path=["vulnerable"],
            cve=[enumerated_advisory("risky-dep")],
            recommended_version="1.0.1",
        ),
        *(profile_record(f"drift-{i}", dependency_path=["quiet"], recommended_version="2.0.0") for i in range(4)),
    ]
    return ScanResult(
        project_name="profiles",
        project_path="/path/to/profiles",
        packages_registry=ProjectPackagesRegistry.NPM.value,
        production_packages=[vulnerable, quiet],
        optional_packages=[],
        transitive_packages=transitives,
        ignored_packages=[
            IgnoredDependency(name="private-lib", spec="git+https://example.com/private-lib.git", reason="git source")
        ],
        upgrade_paths=[
            UpgradePath(
                package_name="quiet",
                current_constraint="^1.0.0",
                latest_in_range="1.0.0",
                latest_available="2.0.0",
                suggested_constraint="^2.0.0",
            )
        ],
        manifest_lock_divergent=["quiet"],
        engine_context=EngineContext({"node": "20.11.0"}, EngineContextSource.PROVIDED),
        runtime_mismatch=RuntimeMismatch(
            engine="node",
            pinned="22.12.0",
            pin_file=".nvmrc",
            runtime="20.11.0",
            runtime_source=EngineContextSource.PROVIDED,
        ),
    )
