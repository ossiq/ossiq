"""Builders shared by the agent decision tests."""

import dataclasses

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.domain.cve import CVE, AffectedRange, Severity
from ossiq.domain.diagnostics import (
    DataCompleteness,
)
from ossiq.domain.project import ConstraintSource
from ossiq.domain.runtime import EngineContext
from ossiq.domain.update_plan import ConfigHold
from ossiq.domain.version import (
    VERSION_LATEST,
    VersionsDifference,
)
from ossiq.service.project.models import ScanRecord, ScanResult


def make_cve(version: str = "1.0.0", severity: Severity = Severity.HIGH) -> CVE:
    return CVE(
        id="CVE-2023-0001",
        cve_ids=("CVE-2023-0001",),
        source=CveDatabase.OSV,
        package_name="victim",
        package_registry=ProjectPackagesRegistry.PYPI,
        summary="bad things",
        severity=severity,
        affected_versions=(version,),
        affected_ranges=(),
        published=None,
        link="https://example.test/advisory",
    )


# The ladder/module-system/engine cluster now lives in a nested value object; keeping the call
# sites' flat kwargs means this split happens once here rather than in every test.
COMPATIBILITY_FIELDS = {f.name for f in dataclasses.fields(CompatibilityFacts)}


def make_record(
    name: str = "pkg",
    installed: str = "1.0.0",
    latest: str = "1.0.0",
    diff_index: int = VERSION_LATEST,
    cves: list[CVE] | None = None,
    recommended: str | None = None,
    **flags,
) -> ScanRecord:
    return ScanRecord(
        package_name=name,
        dependency_name=None,
        is_optional_dependency=False,
        installed_version=installed,
        latest_version=latest,
        versions_diff_index=VersionsDifference(installed, latest, diff_index, "diff"),
        time_lag_days=None,
        releases_lag=None,
        cve=cves or [],
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml"),
        recommended_version=recommended,
        compatibility=CompatibilityFacts(**{k: flags.pop(k) for k in list(flags) if k in COMPATIBILITY_FIELDS}),
        **flags,
    )


# --- update decision ----------------------------------------------------------


def make_scan(
    records: list[ScanRecord],
    data_completeness: DataCompleteness | None = None,
    engine_context: EngineContext | None = None,
    holds: list[ConfigHold] | None = None,
) -> ScanResult:
    return ScanResult(
        project_name="proj",
        packages_registry="PYPI",
        project_path=".",
        production_packages=records,
        optional_packages=[],
        data_completeness=data_completeness or DataCompleteness(),
        engine_context=engine_context or EngineContext(),
        holds=holds or [],
    )


def uuid_range_advisory() -> CVE:
    """GHSA-w5hq-g745-h8pq as OSV publishes it for npm: ranges and fixes, no enumerated versions."""
    return dataclasses.replace(
        make_cve(),
        package_name="uuid",
        package_registry=ProjectPackagesRegistry.NPM,
        affected_versions=(),
        fix_versions=("11.1.1", "12.0.1", "13.0.1"),
        affected_ranges=(
            AffectedRange(fixed="11.1.1"),
            AffectedRange(introduced="12.0.0", fixed="12.0.1"),
            AffectedRange(introduced="13.0.0", fixed="13.0.1"),
        ),
    )
