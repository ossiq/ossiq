"""Builders shared by the update plan tests."""

from __future__ import annotations

from datetime import UTC, datetime

from ossiq.domain.common import ConstraintType, CveDatabase, ProjectPackagesRegistry
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.project import ConstraintSource
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.update_plan import (
    ImpactKind,
    RecommendationReason,
    TransitiveImpact,
)
from ossiq.domain.version import VersionsDifference
from ossiq.service.project.models import ScanRecord, ScanResult

NO_DIFF = VersionsDifference("1.0.0", "1.0.0", 0, diff_name="LATEST")
CONSTRAINT_SOURCE = ConstraintSource(type=ConstraintType.DECLARED, source_file="pyproject.toml")


def reason_with_age(selected_version: str, age_days: int) -> RecommendationReason:
    return RecommendationReason(
        selected_version=selected_version,
        constraint=None,
        hard_rejections=[],
        soft_rejections=[],
        lower_semver_alternatives=[],
        age_days=age_days,
        is_latest=False,
    )


def make_record(name: str, installed: str, recommended: str | None = None) -> ScanRecord:
    return ScanRecord(
        package_name=name,
        dependency_name=name,
        is_optional_dependency=False,
        installed_version=installed,
        latest_version=None,
        versions_diff_index=NO_DIFF,
        time_lag_days=None,
        releases_lag=None,
        cve=[],
        constraint_info=CONSTRAINT_SOURCE,
        version_constraint=None,
        recommended_version=recommended,
    )


def make_scan_result(
    production: list[ScanRecord] | None = None,
    optional: list[ScanRecord] | None = None,
    transitive: list[ScanRecord] | None = None,
) -> ScanResult:
    return ScanResult(
        project_name="test-project",
        packages_registry="PYPI",
        project_path="/tmp/test",
        production_packages=production or [],
        optional_packages=optional or [],
        transitive_packages=transitive or [],
    )


def make_pinned_record(name: str, installed: str, recommended: str | None = None) -> ScanRecord:
    record = make_record(name, installed, recommended)
    record.constraint_info = ConstraintSource(type=ConstraintType.PINNED, source_file="pyproject.toml")
    return record


def make_cve(package_name: str) -> CVE:
    return CVE(
        id="CVE-0000-0000",
        cve_ids=("CVE-0000-0000",),
        source=CveDatabase.OSV,
        package_name=package_name,
        package_registry=ProjectPackagesRegistry.PYPI,
        summary="test",
        severity=Severity.HIGH,
        affected_versions=("1.0.0",),
        affected_ranges=(),
        published=None,
        link="https://example.com",
    )


def impact_of(kind: ImpactKind, name: str, current: str, projected: str) -> TransitiveImpact:
    return TransitiveImpact(
        package_name=name,
        current_version=current,
        projected_version=projected,
        new_constraint=projected,
        driven_by="vue",
        has_conflict=False,
        kind=kind,
    )


PUBLISHED = datetime(2026, 10, 18, 16, 21, tzinfo=UTC)
RELEASE_CUTOFF = ReleaseCutoff(
    "uv exclude-newer",
    default=datetime(2026, 9, 18, tzinfo=UTC),
    exception_setting="[tool.uv] exclude-newer-package",
)
