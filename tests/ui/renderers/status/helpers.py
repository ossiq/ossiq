"""Builders shared by the status console tests."""

from __future__ import annotations

from rich.console import Console

from ossiq.domain.common import ConstraintType, ProjectPackagesRegistry
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.domain.cve import CVE
from ossiq.domain.project import (
    ConstraintSource,
    IncomingEdge,
    InstalledCopy,
)
from ossiq.domain.provenance import ProvenanceFacts
from ossiq.domain.runtime import EngineContext
from ossiq.domain.version import VersionsDifference
from ossiq.risk.maintenance import MaintenanceAssessment
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.settings import Settings
from ossiq.ui.renderers.status.console import ConsoleStatusRenderer

LATEST = VersionsDifference("1.0.0", "1.0.0", 0, "LATEST")
MINOR = VersionsDifference("1.0.0", "1.1.0", 4, "DIFF_MINOR")


def make_record(
    name: str = "left-pad",
    *,
    versions_diff_index: VersionsDifference = LATEST,
    latest_version: str | None = "1.0.0",
    cve: list[CVE] | None = None,
    epss: float | None = None,
    maintenance: MaintenanceAssessment | None = None,
    recommended_version: str | None = None,
    version_constraint: str | None = None,
    version_constraint_declared: str | None = None,
    latest_in_major: str | None = None,
    breaking_change: str | None = None,
    engine_requirement: dict[str, str] | None = None,
    engine_compatible: bool | None = None,
) -> ScanRecord:
    return ScanRecord(
        package_name=name,
        dependency_name=name,
        is_optional_dependency=False,
        installed_version="1.0.0",
        latest_version=latest_version,
        versions_diff_index=versions_diff_index,
        time_lag_days=0,
        releases_lag=0,
        cve=cve or [],
        constraint_info=ConstraintSource(type=ConstraintType.DECLARED, source_file=None),
        epss=epss,
        maintenance=maintenance,
        recommended_version=recommended_version,
        version_constraint=version_constraint,
        version_constraint_declared=version_constraint_declared,
        compatibility=CompatibilityFacts(
            latest_in_major=latest_in_major,
            breaking_change=breaking_change,
            engine_requirement=engine_requirement,
            engine_compatible=engine_compatible,
        ),
    )


FULL_TABLE_WIDTH = 240
"""Roomy enough that no line of a `--full` table wraps."""


def render_table(
    prod: list[ScanRecord],
    dev: list[ScanRecord] | None = None,
    *,
    full: bool = False,
    width: int = 200,
    engine_context: EngineContext | None = None,
) -> str:
    renderer = ConsoleStatusRenderer(Settings())
    renderer.console = Console(record=True, width=width)
    if full:
        renderer.print_full_table([*prod, *(dev or [])], 180, engine_context or EngineContext())
    else:
        table = renderer.build_main_table(prod, dev or [], width=width)
        assert table is not None
        renderer.console.print(table)
    return renderer.console.export_text()


# --- narrow terminals ---------------------------------------------------------------------------


def constrained_record(name: str = "left-pad") -> ScanRecord:
    """A record whose What's Next is the widest label in the set."""
    return make_record(
        name,
        versions_diff_index=MINOR,
        latest_version="1.5.0",
        recommended_version="1.0.0",
        version_constraint="~1.0.0",
        version_constraint_declared="~1.0.0",
    )


def nested_record(*copies: InstalledCopy) -> ScanRecord:
    record = make_record("minimatch", versions_diff_index=MINOR, recommended_version="1.0.1")
    record.installed_version = copies[0].version
    record.installed_copies = list(copies)
    return record


def plain_copy(version: str, *edges: IncomingEdge) -> InstalledCopy:
    return InstalledCopy(version, tuple(edges), ConstraintSource(type=ConstraintType.DECLARED, source_file=None))


# --- upstream signal coverage panel -----------------------------------------------------------


def render_report(
    prod: list[ScanRecord],
    dev: list[ScanRecord] | None = None,
    *,
    transitive: list[ScanRecord] | None = None,
    full: bool = False,
    width: int = 200,
) -> str:
    """Drive the whole renderer, not just the main table — the panel is a `render()` section."""
    renderer = ConsoleStatusRenderer(Settings())
    renderer.console = Console(record=True, width=width)
    renderer.render(
        ScanResult(
            project_name="demo",
            packages_registry=ProjectPackagesRegistry.NPM,
            project_path="/tmp/demo",
            production_packages=prod,
            optional_packages=dev or [],
            transitive_packages=transitive or [],
        ),
        full=full,
    )
    return renderer.console.export_text()


# --- supply-chain provenance ------------------------------------------------------------------


def with_provenance(record: ScanRecord, **facts) -> ScanRecord:
    record.provenance = ProvenanceFacts(**facts)
    return record
