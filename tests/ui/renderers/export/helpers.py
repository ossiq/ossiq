"""Builders shared by the JSON export tests."""

import dataclasses
import json
from typing import Any

from ossiq.domain.common import (
    ConstraintType,
    ExportProfile,
    ProjectPackagesRegistry,
)
from ossiq.domain.cve import CVE, AffectedRange, CveDatabase, Severity
from ossiq.domain.project import ConstraintSource
from ossiq.domain.version import VersionsDifference
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.settings import Settings
from ossiq.ui.renderers.export.json import JsonExportRenderer

# ── Export profiles ────────────────────────────────────────────────────────────


def profile_record(name: str, installed: str = "1.0.0", **fields: Any) -> ScanRecord:
    """A ScanRecord with the full-only fields populated, so a profile test can watch them go."""
    record = ScanRecord(
        package_name=name,
        dependency_name=name,
        is_optional_dependency=False,
        installed_version=installed,
        latest_version="2.0.0",
        versions_diff_index=VersionsDifference(installed, "2.0.0", 5, "DIFF_MAJOR"),
        time_lag_days=100,
        releases_lag=3,
        cve=[],
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file="package.json"),
        version_constraint=f"^{installed}",
        version_constraint_declared=f"^{installed}",
        version_age_days=400,
        license=["MIT"],
        repo_url=f"https://github.com/example/{name}",
        homepage_url=f"https://example.com/{name}",
        package_url=f"https://www.npmjs.com/package/{name}",
        purl=f"pkg:npm/{name}@{installed}",
        days_since_push=30,
    )
    return dataclasses.replace(record, **fields)


def enumerated_advisory(name: str) -> CVE:
    """An advisory that enumerates sixty affected versions - D3's single largest field."""
    return CVE(
        id=f"GHSA-{name}",
        cve_ids=(f"CVE-2024-{name}",),
        source=CveDatabase.OSV,
        package_name=name,
        package_registry=ProjectPackagesRegistry.NPM,
        summary=f"{name} is vulnerable",
        severity=Severity.HIGH,
        affected_versions=tuple(f"0.{minor}.0" for minor in range(60)),
        published="2024-01-01T00:00:00Z",
        link=f"https://osv.dev/GHSA-{name}",
        epss=0.2,
        fix_versions=("1.0.1",),
        affected_ranges=(AffectedRange(fixed="1.0.1"),),
    )


def render_profile(
    settings: Settings,
    scan: ScanResult,
    output_file,
    profile: ExportProfile | None = None,
    schema_version: str | None = None,
) -> dict:
    """Render *scan* the way `ossiq export` does - the renderer's own defaults when an argument is None."""
    renderer = JsonExportRenderer(settings)
    options: dict[str, Any] = {}
    if profile is not None:
        options["profile"] = profile
    if schema_version is not None:
        options["schema_version"] = schema_version
    renderer.render(scan, destination=str(output_file), **options)
    return json.loads(output_file.read_text(encoding="utf-8"))
