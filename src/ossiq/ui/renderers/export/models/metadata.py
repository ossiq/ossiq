"""The document's metadata, project summary and data completeness."""

from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime

from pydantic import (
    BaseModel,
    Field,
    field_serializer,
)

from ossiq.domain.common import ExportJsonSchemaVersion, ExportProfile, ExportUnknownSchemaVersion
from ossiq.domain.diagnostics import DataCompleteness, DegradeReason
from ossiq.ui.renderers.export.models.profile import FULL_ONLY, ProfiledExportModel


class FetchFailureExport(BaseModel):
    """Why fetches inside one step failed, counted by cause - `partial` alone can't tell a
    renamed repository apart from an exhausted quota, and the two call for different responses."""

    reason: str = Field(
        description="not_found | rate_limited | unavailable | rejected | empty_response | aborted | unknown"
    )
    count: int = Field(description="How many fetches in this step failed for this reason")


def failures_for_export(failures: Iterable[tuple[DegradeReason, int]]) -> list[FetchFailureExport]:
    """Count failures by cause, spelling a refused login as `rejected`: the 4xx cause every released schema lists."""
    counts: Counter[str] = Counter()
    for reason, count in failures:
        counts[(DegradeReason.REJECTED if reason is DegradeReason.UNAUTHORIZED else reason).value] += count
    return [FetchFailureExport(reason=reason, count=count) for reason, count in sorted(counts.items())]


class RateLimitBudgetExport(BaseModel):
    """What an API's quota looked like for this scan, so a thin report can be attributed to it."""

    resource: str = Field(description="The metered resource, as the API names it, e.g. 'core', 'graphql'")
    limit: int | None = Field(default=None, description="Requests allowed per window")
    remaining: int | None = Field(default=None, description="Requests left in the current window")
    reset_at: float | None = Field(default=None, description="Epoch seconds at which the window rolls over")
    needed: int | None = Field(
        default=None, description="Requests this scan was forecast to need against this resource"
    )


class DataSourceStatusExport(BaseModel):
    """B4: whether one external data source actually delivered data for this scan step."""

    step: str = Field(description="Scan step this covers, e.g. 'repositories', 'vulnerabilities'")
    status: str = Field(description="ok | partial | unreachable | rate_limited")
    failures: list[FetchFailureExport] = Field(
        default_factory=list, description="Causes behind a degraded status, counted; empty when the step was ok"
    )


class DataCompletenessExport(ProfiledExportModel):
    """B4: per-source completeness for this scan, so a report built on missing or degraded data
    (a firewalled host, an exhausted API quota) is never indistinguishable from a genuinely clean
    result — every consumer of the export, not just the CLI's own progress display, can see it.
    """

    overall: str = Field(
        default="ok", description="Worst status across every tracked source: ok | partial | unreachable | rate_limited"
    )
    sources: list[DataSourceStatusExport] = Field(
        default_factory=list, description="Per-source status, one entry per scan step that reports completeness"
    )
    api_budgets: list[RateLimitBudgetExport] = Field(
        default_factory=list,
        description="Quota observed or forecast for each metered API this scan touched",
        json_schema_extra=FULL_ONLY,
    )

    @classmethod
    def from_domain(cls, completeness: DataCompleteness) -> "DataCompletenessExport":
        return cls(
            overall=completeness.overall.value,
            sources=[
                DataSourceStatusExport(
                    step=step,
                    status=status.value,
                    failures=failures_for_export(completeness.diagnostics_for(step).failures),
                )
                for step, status in sorted(completeness.by_step.items())
            ],
            api_budgets=[
                RateLimitBudgetExport(
                    resource=budget.resource,
                    limit=budget.limit,
                    remaining=budget.remaining,
                    reset_at=budget.reset_at,
                    needed=budget.needed,
                )
                for budget in completeness.budgets
            ],
        )


class ExportMetadata(BaseModel):
    """Metadata about the export itself."""

    schema_version: ExportUnknownSchemaVersion | ExportJsonSchemaVersion = Field(
        default=ExportUnknownSchemaVersion.UNKNOWN,
        description="Version of the export schema format",
    )
    profile: ExportProfile = Field(
        default=ExportProfile.FULL,
        description=(
            "How much of the scan this document carries: 'standard' (every direct dependency, the "
            "transitives that need attention, decision fields only; optional fields that are null "
            "or empty are omitted) or 'full' (everything, including the dependency tree and raw "
            "upstream signals). Each profile has its own schema; absent means full."
        ),
    )
    export_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when the export was generated",
    )
    update_strategy: str | None = Field(
        default=None,
        description=(
            "The update-strategy tier this run targeted: security, deprecation, standard, "
            "latest, or cutting-edge. See PackageMetrics.strategy_* for the per-package verdict."
        ),
    )
    data_completeness: DataCompletenessExport = Field(
        default_factory=DataCompletenessExport,
        description="B4: per-source data-source status for this scan",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description=(
            "Non-fatal problems found while assembling the project's sources, e.g. a tree "
            "containing more than one package registry"
        ),
    )

    @field_serializer("export_timestamp")
    def serialize_timestamp(self, dt: datetime) -> str:
        """Serialize datetime to ISO format string."""
        return dt.isoformat()


class ProjectInfo(BaseModel):
    """Basic project information."""

    name: str = Field(description="Project name")
    path: str = Field(description="Absolute path to the project")
    registry: str = Field(description="Package registry type (npm, pypi, etc.)")

    @field_serializer("registry")
    def serialize_registry(self, registry: str) -> str:
        """Serialize registry to lowercase to match schema enum."""
        return registry.lower()


class ProjectSummary(BaseModel):
    """Summary statistics for the scanned project."""

    total_packages: int = Field(description="Total number of packages (production + development)")
    production_packages: int = Field(description="Number of production dependencies")
    development_packages: int = Field(description="Number of development dependencies")
    transitive_packages: int = Field(
        default=0,
        description=(
            "Number of distinct transitive packages the scan covered - in the standard profile, more "
            "than the transitive_packages array lists"
        ),
    )
    packages_with_cves: int = Field(description="Number of packages with known CVEs")
    total_cves: int = Field(description="Total number of CVEs across all packages")
    packages_outdated: int = Field(description="Number of packages behind the latest version")
    project_epss: float | None = Field(
        default=None,
        description="EPSSg over every distinct scored package in the project, direct and transitive",
    )
    packages_with_epss: int = Field(default=0, description="Number of distinct packages contributing to project_epss")
    packages_with_unscored_cves: int = Field(
        default=0, description="Number of packages with a CVE where no CVE carries an EPSS score"
    )
    packages_with_stability: int = Field(
        default=0, description="Number of distinct packages with a maintenance-state assessment"
    )
    packages_unmaintained: int = Field(
        default=0, description="Assessed packages whose most probable state is abandoned or deprecated"
    )
    packages_deprecated: int = Field(default=0, description="Assessed packages whose most probable state is deprecated")
    packages_stability_unknown: int = Field(
        default=0,
        description="Packages with no assessment: no repository, no deprecation evidence, nothing to go on",
    )

    @field_serializer("project_epss")
    def serialize_project_epss(self, value: float | None) -> float | None:
        """Round so exported output stays diffable."""
        return None if value is None else round(value, 4)
