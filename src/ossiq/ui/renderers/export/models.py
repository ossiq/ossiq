"""
Pydantic models for JSON export schema.

These models define the structure of exported project metrics data.
"""

import functools
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, ClassVar

from pydantic import (
    BaseModel,
    Field,
    SerializationInfo,
    SerializerFunctionWrapHandler,
    field_serializer,
    model_serializer,
)

from ossiq.domain.common import (
    WIDENING_RUNGS,
    ConstraintType,
    CutoffHeldFix,
    DataCompleteness,
    DegradeReason,
    ExportJsonSchemaVersion,
    ExportProfile,
    ExportUnknownSchemaVersion,
    RuntimeMismatch,
)
from ossiq.domain.cve import CVE, Severity
from ossiq.domain.packages_manager import PackageManagerCli
from ossiq.domain.project import UnresolvedPeer
from ossiq.domain.update_plan import PeerRepair
from ossiq.risk.maintenance import OBSERVATION_COUNT
from ossiq.service.library_scan import UpgradePath
from ossiq.service.project.cutoff_fixes import exemption_command
from ossiq.service.project.models import IgnoredDependency, ScanRecord, ScanResult
from ossiq.service.project.next_action import needs_attention, next_action_label
from ossiq.service.project.stability import RepositoryStability

FULL_ONLY: dict[str, Any] = {"profile": ExportProfile.FULL.value}
"""`json_schema_extra` marker for a field only the full profile carries. It sits on the field
itself, so deciding a new field's profile happens where the field is declared."""


SINCE_V1_6: dict[str, Any] = {"since": ExportJsonSchemaVersion.V1_6.value}
"""`json_schema_extra` marker for a field schema 1.6 added. A document that declares an older version
is dumped without it, so `--schema-version 1.5` keeps producing exactly the 1.5 shape - which matters
most for the standard schema, since it rejects any property it doesn't list."""

SINCE_V1_7: dict[str, Any] = {"since": ExportJsonSchemaVersion.V1_7.value}
"""`json_schema_extra` marker for a field schema 1.7 added; see SINCE_V1_6."""

SINCE_V1_8: dict[str, Any] = {"since": ExportJsonSchemaVersion.V1_8.value}
"""`json_schema_extra` marker for a field schema 1.8 added; see SINCE_V1_6."""

LATEST_SCHEMA_VERSION = max(ExportJsonSchemaVersion, key=lambda version: version.numbers)


@functools.cache
def fields_newer_than(model: type[BaseModel], version: ExportJsonSchemaVersion) -> frozenset[str]:
    """Names of *model*'s fields added after *version*, inherited ones included."""
    return frozenset(
        name
        for name, field in model.model_fields.items()
        if isinstance(field.json_schema_extra, dict)
        and field.json_schema_extra.get("since") is not None
        and ExportJsonSchemaVersion(field.json_schema_extra["since"]).numbers > version.numbers
    )


@functools.cache
def full_only_fields(model: type[BaseModel]) -> frozenset[str]:
    """Names of *model*'s fields tagged FULL_ONLY, inherited ones included."""
    return frozenset(
        name
        for name, field in model.model_fields.items()
        if isinstance(field.json_schema_extra, dict) and field.json_schema_extra.get("profile") == ExportProfile.FULL
    )


def serialization_profile(info: SerializationInfo) -> ExportProfile:
    """The profile a dump was asked for; a dump without one is full, the pre-profile output."""
    context = info.context if isinstance(info.context, dict) else {}
    return ExportProfile(context.get("profile", ExportProfile.FULL))


def serialization_schema_version(info: SerializationInfo) -> ExportJsonSchemaVersion:
    """The schema version a dump was asked for; a dump without one is the newest, every field in."""
    context = info.context if isinstance(info.context, dict) else {}
    return ExportJsonSchemaVersion(context.get("schema_version", LATEST_SCHEMA_VERSION))


class ProfiledExportModel(BaseModel):
    """An export model whose standard dump leaves out its FULL_ONLY fields.

    Fields newer than the schema version the dump declares (`SINCE_*`) are left out in every
    profile, so an older version keeps its own shape.

    `omit_empty_in_standard` also drops optional fields that are null or empty there - on the
    per-package records they are most of the noise. Required fields always stay, so the standard
    schema can require exactly what the full one does, and so do booleans: `false` and absent mean
    different things for engine_compatible and runs_code_at_install. `omit_empty_always` is the
    older, blunter rule some models were always emitted with: every null or empty field goes, in
    both profiles, required or not.
    """

    omit_empty_in_standard: ClassVar[bool] = False
    omit_empty_always: ClassVar[bool] = False

    @model_serializer(mode="wrap")
    def serialize_for_profile(self, handler: SerializerFunctionWrapHandler, info: SerializationInfo) -> Any:
        data = handler(self)
        cls = type(self)
        standard = serialization_profile(info) == ExportProfile.STANDARD
        left_out = (full_only_fields(cls) if standard else frozenset()) | fields_newer_than(
            cls, serialization_schema_version(info)
        )
        omit_empty_in_profile = standard and cls.omit_empty_in_standard

        def omitted(key: str, value: Any) -> bool:
            if value is not None and value != []:
                return False
            return cls.omit_empty_always or (omit_empty_in_profile and not cls.model_fields[key].is_required())

        return {key: value for key, value in data.items() if key not in left_out and not omitted(key, value)}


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


class CVEInfo(ProfiledExportModel):
    """CVE information for a package."""

    omit_empty_in_standard: ClassVar[bool] = True

    id: str = Field(description="Primary CVE identifier")
    cve_ids: list[str] = Field(description="All aliases (CVE, GHSA, OSV)")
    source: str = Field(description="CVE database source", json_schema_extra=FULL_ONLY)
    package_name: str = Field(description="Affected package name", json_schema_extra=FULL_ONLY)
    package_registry: str = Field(description="Package registry (npm, pypi, etc.)", json_schema_extra=FULL_ONLY)
    summary: str = Field(description="Vulnerability description")
    severity: Severity = Field(description="Severity level")
    affected_versions: list[str] = Field(
        description=(
            "Versions the advisory enumerates. Always empty for npm, whose advisories publish only "
            "ranges - read affected_ranges for the exposure"
        ),
        json_schema_extra=FULL_ONLY,
    )
    affected_ranges: list[str] = Field(
        default_factory=list,
        description=(
            "Affected intervals in the registry's own constraint syntax, e.g. '>=12.0.0 <12.0.1' on npm "
            "or '>=2.3.0,<2.31.0' on PyPI; a release inside any of them is affected"
        ),
    )
    fixed_in: list[str] = Field(
        default_factory=list,
        description="Releases that close an affected interval, one per fixed line; empty when no fix is published",
    )
    published: str | None = Field(description="Publication date", json_schema_extra=FULL_ONLY)
    link: str = Field(description="URL to upstream advisory")
    epss: float | None = Field(default=None, description="EPSS exploitation probability score, 0-1")
    fix_age_days: int | None = Field(
        default=None, description="Days a fix has been available; None when no fix is known"
    )

    @field_serializer("epss")
    def serialize_epss(self, value: float | None) -> float | None:
        """Round so exported output stays diffable."""
        return None if value is None else round(value, 4)

    @classmethod
    def from_domain(cls, cve: CVE) -> "CVEInfo":
        """Convert domain CVE to export model."""
        return cls(
            id=cve.id,
            cve_ids=list(cve.cve_ids),
            source=cve.source.value,
            package_name=cve.package_name,
            package_registry=cve.package_registry.value,
            summary=cve.summary,
            severity=cve.severity,
            affected_versions=list(cve.affected_versions),
            affected_ranges=[affected_range.constraint(cve.package_registry) for affected_range in cve.affected_ranges],
            fixed_in=list(cve.fix_versions),
            published=cve.published,
            link=cve.link,
            epss=cve.epss,
            fix_age_days=cve.fix_age_days,
        )


class TransitiveImpactExport(BaseModel):
    """Transitive dependency impact caused by a direct package update."""

    package_name: str
    current_version: str | None = None
    projected_version: str | None = None
    new_constraint: str
    driven_by: str
    has_conflict: bool
    conflict_detail: str | None = None

    @model_serializer(mode="wrap")
    def drop_nulls(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return {k: v for k, v in handler(self).items() if v is not None}


class RejectedCandidateExport(BaseModel):
    """A release that would otherwise have been the recommendation, held back by a conflict."""

    version: str
    reason: str


def stability_export_fields(record) -> dict:
    """Flatten a record's repository-stability, deprecation and maintenance signals for export.

    Every value stays None when the repository could not be measured - unknown is never rendered
    as a zero score or a negative flag. `flow_trend` is None unless the GraphQL activity sample
    ran (`--stability-responsiveness`, needs a token).
    """
    stability = record.stability
    maintenance = record.maintenance
    deprecation = record.deprecation
    return {
        "maintenance_coverage": len(maintenance.observations) / OBSERVATION_COUNT if maintenance else None,
        "maintenance_risk": maintenance.p_not_maintained if maintenance else None,
        "maintenance_state": maintenance.state if maintenance else None,
        "gap_cv": stability.gap_cv if stability else None,
        "median_gap_days": stability.median_gap_days if stability else None,
        "silence_days": stability.silence_days if stability else None,
        "silence_p": stability.silence_p if stability else None,
        "commits_sampled": stability.commits_sampled if stability else None,
        "span_days": stability.span_days if stability else None,
        "flow_trend": stability.flow_trend if stability else None,
        "engagement_buckets": engagement_buckets(stability),
        "deprecation_signals": sorted(deprecation.signals) if deprecation else [],
        "deprecation_successor": deprecation.successor if deprecation else None,
        "registry_status": record.registry_status.value if record.registry_status else None,
        "deprecation_message": record.deprecation_message,
        "days_since_push": record.days_since_push,
        "archived": record.repository.archived if record.repository else None,
        "dependency_health_action": record.triage.action if record.triage else None,
    }


def engagement_buckets(stability: RepositoryStability | None) -> list[list[int]] | None:
    """The raw ~30-day flow buckets as fixed-order int rows, oldest first, for offline recalibration.

    Rows rather than named keys: the same payload is embedded in the single-file HTML report, where
    six named objects per package cost several times the bytes. None without a GraphQL sample.
    """
    if stability is None or stability.engagement is None:
        return None
    return [
        [bucket.issues_opened, bucket.issues_closed, bucket.prs_opened, bucket.prs_closed]
        for bucket in stability.engagement.buckets
    ]


class LadderFields(BaseModel):
    """The version-ladder rungs, shared verbatim by direct and transitive package metrics.

    Declared once so the two can't drift — they already had: one copy said "Absent when
    undeterminable" where the other said "Null only when undeterminable", for the same field with
    the same semantics.
    """

    latest_in_range: str | None = Field(
        default=None,
        description=(
            "Newest installable version satisfying version_constraint; equals installed_version "
            "when the declared range admits nothing newer. Null only when undeterminable — e.g. "
            "the range is satisfiable only below installed_version (manifest/lockfile divergence)."
        ),
    )
    latest_in_major: str | None = Field(
        default=None,
        description=(
            "Newest installable version sharing installed_version's major line (PEP 440 epoch + "
            "first release segment on PyPI; semver major on npm); equals installed_version when "
            "the major line is exhausted. Null only when undeterminable."
        ),
    )
    latest_compatible_major: str | None = Field(
        default=None,
        description=(
            "Newest installable version among majors >= installed_version's major that carries no "
            "known module-system/API break; diverges from latest_in_major when a clean major sits "
            "between installed_version and a known break. Null only when undeterminable."
        ),
    )
    latest_preserving_module_system: str | None = Field(
        default=None,
        description=(
            "Newest installable version that code on installed_version's module system can still load "
            "(cjs/dual -> cjs/dual; esm-only -> anything; every release on PyPI). Unlike "
            "latest_compatible_major it ignores the runtime: it is where every update-strategy tier "
            "below latest stops. Equals installed_version when nothing newer qualifies. Null only "
            "when undeterminable."
        ),
    )


class CutoffHeldFixExport(BaseModel):
    """A release that clears the package's CVEs, refused only by the package manager's release cutoff."""

    version: str = Field(description="The nearest release that clears every qualifying CVE of the installed version")
    published_at: str = Field(description="When that release was published, ISO 8601")
    refused_by: str = Field(
        description="The setting that refuses it, e.g. 'uv exclude-newer' or 'pnpm minimumReleaseAge'"
    )
    cutoff: str | None = Field(description="The newest publish instant that setting admits for this package, ISO 8601")
    exception_setting: str = Field(
        description="Where an exception for this one release is written, e.g. '[tool.uv] exclude-newer-package'"
    )
    fixes: list[str] = Field(description="IDs of the qualifying CVEs the release clears, one per advisory")
    command: str = Field(
        description=(
            "The `ossiq upgrade start --override <package>==<version>` line that writes the exception and installs "
            "the release, carrying the project path and a non-default update-strategy tier"
        )
    )

    @classmethod
    def from_domain(
        cls, fix: CutoffHeldFix | None, *, project_path: str, update_strategy: str | None
    ) -> "CutoffHeldFixExport | None":
        """Build from the scan's held fix, or None when nothing is held.

        Args:
            fix: The scan's held fix.
            project_path: The scanned project, named in `command`.
            update_strategy: The tier the run targeted, carried into `command`.
        """
        if fix is None:
            return None
        return cls(
            version=fix.version,
            published_at=fix.published_at.isoformat(),
            refused_by=fix.enforced_by,
            cutoff=fix.cutoff.isoformat() if fix.cutoff is not None else None,
            exception_setting=fix.exception_setting,
            fixes=list(fix.fixes),
            command=exemption_command(project_path, [fix], update_strategy),
        )


class NextActionFields(BaseModel):
    """The one next action for a package, shared verbatim by direct and transitive metrics."""

    next_action: str | None = Field(
        default=None,
        description=(
            "The single next action for this package, exactly as the CLI's What's Next column and "
            "the HTML report show it; null when nothing is due. The agent payload's next_action "
            "applies two further escalations on top of this label and can therefore differ."
        ),
    )
    cutoff_held_fix: CutoffHeldFixExport | None = Field(
        default=None,
        description=(
            "The nearest release that clears this package's CVEs when the package manager's release cutoff "
            "is the only thing refusing it; null otherwise. Such a package reads 'Check for the Fix'"
        ),
        json_schema_extra=SINCE_V1_8,
    )


class RegistryStatusFields(BaseModel):
    """The registry's own verdict on the package, shared verbatim by direct and transitive metrics."""

    registry_status: str | None = Field(
        default=None,
        description=(
            "The registry's verdict on the whole package: active, deprecated, archived or quarantined (PEP 792's "
            "vocabulary; npm reports deprecated when its latest release is). Null when the registry gave none, "
            "which is not the same as active. A deprecated release of an otherwise active package shows only in "
            "is_deprecated"
        ),
        json_schema_extra=SINCE_V1_6,
    )
    deprecation_message: str | None = Field(
        default=None,
        description=(
            "The maintainer's note on the deprecation (npm) or the index's stated reason (PEP 792), verbatim; "
            "often names the replacement"
        ),
        json_schema_extra=SINCE_V1_6,
    )


class PrivacyFields(BaseModel):
    """Whether the project keeps the package off public services, shared verbatim by direct and transitive metrics."""

    is_private: bool = Field(
        default=False,
        description=(
            "Whether the project keeps this package's name off public services (OSV, GitHub, changelog IQ and "
            "download counts) unless it shares the name with them. A private package has no CVE data unless the "
            "project shares its name with OSV"
        ),
        json_schema_extra=SINCE_V1_8,
    )


class ProvenanceFields(BaseModel):
    """Build evidence behind the installed release, shared verbatim by direct and transitive metrics."""

    build_provenance: str | None = Field(
        default=None,
        description=(
            "How strong the registry's build evidence for the installed release is: none (no attestation), "
            "provenance (a signed build attestation) or trusted-publisher (attested and published through "
            "the registry's OIDC trusted-publisher flow). Null when the registry could not be read, which is "
            "not the same as none"
        ),
        json_schema_extra={**FULL_ONLY, **SINCE_V1_7},
    )
    source_level: str | None = Field(
        default=None,
        description=(
            "How well the package's source repository protects its default branch, read from GitHub as it is "
            "now rather than as it was when the release was cut: version-controlled, protected-history (force-pushes "
            "and deletion blocked) or reviewed (protected history, and a pull request with an approval is required). "
            "Null for transitive packages and for repositories that are not on GitHub or could not be read"
        ),
        json_schema_extra={**FULL_ONLY, **SINCE_V1_7},
    )
    policy_violations: list[str] = Field(
        default_factory=list,
        description=(
            "Why the installed release breaks the supply-chain policy set in the config file, one reason per "
            "rule. A reason about the source repository begins 'source repository is'; any other is about how "
            "the release was built. Empty when it passes, or when no policy is set"
        ),
        json_schema_extra=SINCE_V1_7,
    )


def provenance_export_fields(record) -> dict:
    """Flatten a record's provenance facts for export; the build tier stays None when it was not read."""
    facts = record.provenance
    return {
        "build_provenance": facts.build_tier.value if facts and facts.build_tier else None,
        "source_level": facts.source_level.value if facts and facts.source_level else None,
        "policy_violations": list(facts.violations) if facts else [],
    }


class UnresolvedPeerExport(BaseModel):
    """A peer a package declares that nothing installed within its reach satisfies (npm only)."""

    package_name: str = Field(description="The peer package the declaring package looks for")
    spec: str = Field(description="The range the declaring package asks of it, as declared")
    optional: bool = Field(
        description=(
            "Whether the declaring package marks the peer optional (peerDependenciesMeta). npm leaves an optional "
            "peer out, but a package that imports it unguarded fails to load when the only copy sits out of reach"
        )
    )
    installed_elsewhere: list[str] = Field(
        default_factory=list,
        description=(
            "Versions of the peer installed out of the declaring package's reach (nested under some other "
            "package); empty when it is installed nowhere"
        ),
    )

    @classmethod
    def from_domain(cls, peer: UnresolvedPeer) -> "UnresolvedPeerExport":
        return cls(
            package_name=peer.package,
            spec=peer.spec,
            optional=peer.optional,
            installed_elsewhere=list(peer.installed_elsewhere),
        )


class PeerFields(BaseModel):
    """Peers a package cannot resolve, shared verbatim by direct and transitive metrics."""

    unresolved_peers: list[UnresolvedPeerExport] = Field(
        default_factory=list,
        description=(
            "Peers this package declares that nothing installed where it looks can satisfy: a required peer npm "
            "left missing, or an optional one installed only nested under another package. Empty for PyPI "
            "projects and when every peer resolves"
        ),
        json_schema_extra=SINCE_V1_6,
    )


class CompatibilityFields(BaseModel):
    """Module-system and engine facts about the installed and recommended versions.

    Mirrors the cluster `service.project.target_facts` writes onto a ScanRecord, minus
    `breaking_change`, which only direct metrics carry.
    """

    module_system: str | None = Field(
        default=None,
        description=(
            "installed_version's own module format: 'esm-only', 'cjs' or 'dual' (npm only; always null on PyPI)"
        ),
    )
    recommended_module_system: str | None = Field(
        default=None,
        description="recommended_version's own module format; null whenever recommended_version is null or PyPI",
    )
    module_system_note: str | None = Field(
        default=None,
        description=(
            "What the scan's runtime means for loading this package's ESM-only releases from CommonJS "
            "code (e.g. require() works only if the package has named exports); null when no newer "
            "release is ESM-only for this project. Qualifies whichever ESM-only version is shown: "
            "recommended_version or latest_compatible_major."
        ),
    )
    engine_requirement: dict[str, str] | None = Field(
        default=None,
        description=(
            "recommended_version's own runtime requirement, e.g. {'node': '>=20.19.0'}; null when "
            "recommended_version is null or declares no engine requirement"
        ),
    )
    engine_compatible: bool | None = Field(
        default=None,
        description=(
            "False when engine_requirement conflicts with the scan's engine_context; null = no "
            "evidence either way (no requirement, or no engine_context to compare against)"
        ),
    )


class StrategySelectionExport(ProfiledExportModel):
    """The update-strategy selector's verdict for one package.

    Nested rather than four flattened `strategy_*` fields, each of which needed its own
    `if record.strategy_selection else <default>` guard at the call site — same shape
    DataCompletenessExport already uses.
    """

    omit_empty_in_standard: ClassVar[bool] = True

    motives: list[str] = Field(
        default_factory=list,
        description=(
            "Motives admitted at the run's update-strategy tier for this package: "
            "exploitable_cve, suppressed_cve, end_of_life, drift. Empty when nothing was admitted"
        ),
    )
    withheld_reason: str | None = Field(
        default=None,
        description=(
            "Set only when no motive was admitted at the run's tier — names the lowest tier that "
            "would move this package"
        ),
    )
    requires_widening: bool = Field(
        default=False,
        description="Whether recommended_version sits outside version_constraint under the run's strategy",
    )
    escalation: str | None = Field(
        default=None,
        description=(
            "Set when the strategy reached past its tier's base ceiling, or every reachable "
            "version still carries a qualifying CVE"
        ),
    )
    widening_authorized: bool = Field(
        default=False,
        description=(
            "Whether an escalating motive (exploitable_cve, end_of_life) carried recommended_version past the "
            "tier's base ceiling, so `ossiq apply` writes it after a widening confirmation instead of holding it"
        ),
        json_schema_extra=SINCE_V1_6,
    )

    @classmethod
    def from_domain(cls, selection) -> "StrategySelectionExport | None":
        """Build from a StrategySelection, or None when the selector never ran for this record."""
        if selection is None:
            return None
        return cls(
            motives=sorted(m.value for m in selection.motives),
            withheld_reason=selection.withheld_reason,
            requires_widening=selection.requires_widening,
            escalation=selection.escalation,
            widening_authorized=selection.widening_authorized,
        )


class PackageMetrics(
    ProfiledExportModel,
    LadderFields,
    CompatibilityFields,
    NextActionFields,
    PeerFields,
    RegistryStatusFields,
    PrivacyFields,
    ProvenanceFields,
):
    """Metrics for one direct dependency."""

    omit_empty_in_standard: ClassVar[bool] = True

    package_name: str = Field(description="Package name (canonical registry name)")
    dependency_name: str | None = Field(
        default=None,
        description="Alias name as declared in the project manifest (None when no alias is used)",
    )
    is_optional_dependency: bool = Field(description="Whether this is a development/optional dependency")
    installed_version: str = Field(description="Currently installed version")
    latest_version: str | None = Field(description="Latest available version")
    time_lag_days: int | None = Field(description="Days between installed and latest version")
    version_age_days: int | None = Field(
        default=None,
        description="Days since the installed version was published to the registry",
        json_schema_extra=FULL_ONLY,
    )
    releases_lag: int | None = Field(description="Number of releases between installed and latest")
    cve: list[CVEInfo] = Field(description="Known CVEs for this package")
    dependency_path: list[str] | None = Field(
        default=None,
        description="Ancestor chain leading to this package (None for direct dependencies)",
        json_schema_extra=FULL_ONLY,
    )
    version_constraint: str | None = Field(
        default=None,
        description=(
            "Effective version specifier used internally for solver/ladder computation "
            "(e.g. '^1.2.3', '>=1.0,<2.0'). Last-writer-wins across every parent that declares a "
            "spec for this package - not guaranteed to equal the manifest's own declaration. "
            "Use version_constraint_declared for the manifest's declared value."
        ),
        json_schema_extra=FULL_ONLY,
    )
    version_constraint_declared: str | None = Field(
        default=None,
        description=(
            "Version constraint declared by the project manifest itself (e.g. '^1.2.3', "
            "'>=1.0,<2.0'). None when this dependency has no direct manifest entry or is "
            'unconstrained. This is the value to show as "the declared constraint".'
        ),
    )
    repo_url: str | None = Field(default=None, description="Source code repository URL", json_schema_extra=FULL_ONLY)
    homepage_url: str | None = Field(default=None, description="Package homepage URL", json_schema_extra=FULL_ONLY)
    package_url: str | None = Field(default=None, description="Package registry page URL", json_schema_extra=FULL_ONLY)
    license: list[str] | None = Field(
        default=None,
        description="SPDX license identifiers parsed from the package license expression",
        json_schema_extra=FULL_ONLY,
    )
    purl: str | None = Field(
        default=None,
        description="Package URL (PURL) per ECMA-386, e.g. pkg:pypi/requests@2.25.1",
        json_schema_extra=FULL_ONLY,
    )
    constraint_type: str = Field(
        default=ConstraintType.DECLARED,
        description=(
            "How the version constraint was applied: DECLARED (loose/default spec), "
            "NARROWED (explicit range with bounds), PINNED (exact version), "
            "ADDITIVE (narrows via constraints file), or OVERRIDE (forces a version "
            "regardless of other requirements)"
        ),
    )
    constraint_ossiq_authored: bool = Field(
        default=False,
        description=(
            "Whether the OVERRIDE governing this package is one OSS IQ wrote itself (recorded in its own "
            "metadata block, still holding the value it wrote) rather than the user's. OSS IQ moves its own "
            "overrides with the next `ossiq apply`, so one is not a hold. False for any other constraint type"
        ),
        json_schema_extra=SINCE_V1_6,
    )
    constraint_source_file: str | None = Field(
        default=None,
        description="File that introduced a non-DECLARED constraint (e.g. 'package.json', 'pyproject.toml')",
        json_schema_extra=FULL_ONLY,
    )
    extras: list[str] | None = Field(
        default=None,
        description=(
            "PyPI extras requested for this dependency "
            "(e.g. ['security', 'tests'] from requests[security,tests]); "
            "None for non-PyPI or when no extras are used"
        ),
    )
    recommended_version: str | None = Field(
        default=None,
        description="Solver-recommended version; None when the package is already at the optimal version",
    )
    breaking_change: str | None = Field(
        default=None,
        description=(
            "Reason recommended_version is flagged as a known module-system/API break, e.g. "
            "'ESM-only from 5.0.0'; null when no known break applies"
        ),
    )
    recommended_from_rung: str | None = Field(
        default=None,
        description=(
            "Which version-ladder rung recommended_version came from: 'solver' or 'in_range' sit "
            "inside version_constraint and are safe to write as-is; 'in_major' or 'latest' require "
            "widening version_constraint first. Null only when recommended_version is null."
        ),
    )
    requires_constraint_widening: bool = Field(
        default=False,
        description=(
            "True when recommended_version is only reachable by widening version_constraint first "
            "- i.e. recommended_from_rung is 'in_major' or 'latest'. `ossiq plan` reports these under constraint "
            "widening and `ossiq apply` does not write them, unless the package's tier is latest or cutting-edge "
            "or strategy.widening_authorized is true."
        ),
    )
    update_transitive_impacts: list[TransitiveImpactExport] = Field(
        default_factory=list,
        description="Transitive dependency impacts projected from the recommended update",
    )
    rejected_candidates: list[RejectedCandidateExport] = Field(
        default_factory=list,
        description=(
            "Releases that would have been the recommendation but were held back by a "
            "transitive-dependency conflict; capped at one per ladder rung (newest rejected at "
            "in_range/in_major/latest)"
        ),
    )
    is_prerelease: bool = Field(default=False, description="Whether the installed version is a pre-release")
    is_yanked: bool = Field(default=False, description="Whether the installed version is yanked or unpublished")
    is_deprecated: bool = Field(
        default=False, description="Whether the installed version, or the whole package, is deprecated or archived"
    )  # noqa: E501
    is_package_unpublished: bool = Field(
        default=False, description="Whether the entire package has been removed from the registry (npm-only)"
    )  # noqa: E501
    epss: float | None = Field(default=None, description="Highest EPSS score among this package's CVEs")
    runs_code_at_install: bool | None = Field(
        default=None,
        description="Whether the installed version executes arbitrary code during install",
    )
    install_execution_reason: str | None = Field(
        default=None,
        description="Human-readable reason for runs_code_at_install; None when unknown or not detected",
    )
    maintenance_coverage: float | None = Field(
        default=None,
        description="Fraction of the maintenance observations that were available (0.0-1.0)",
        json_schema_extra=FULL_ONLY,
    )
    maintenance_risk: float | None = Field(
        default=None,
        description="P(abandoned) + P(deprecated) from the maintenance-state model; the value that "
        "feeds triage. Null when no observation was available",
    )
    maintenance_state: str | None = Field(
        default=None,
        description="Most probable maintenance state: maintained, winding_down, abandoned or deprecated",
    )
    gap_cv: float | None = Field(
        default=None,
        description="Coefficient of variation of inter-commit gaps from the last 100 commits; volume-free, "
        "unlike a weekly-bucket CV. Null below 20 sampled gaps",
        json_schema_extra=FULL_ONLY,
    )
    median_gap_days: float | None = Field(
        default=None,
        description="Median inter-commit gap, in days, from the sampled commits",
        json_schema_extra=FULL_ONLY,
    )
    silence_days: float | None = Field(
        default=None, description="Days since the most recent sampled commit", json_schema_extra=FULL_ONLY
    )
    silence_p: float | None = Field(
        default=None,
        description="Empirical probability, from this repository's own gap history, of a silence this long",
        json_schema_extra=FULL_ONLY,
    )
    commits_sampled: int | None = Field(
        default=None, description="Non-bot commits that entered the gap measurement", json_schema_extra=FULL_ONLY
    )
    span_days: float | None = Field(
        default=None, description="Time span, in days, covered by the sampled commits", json_schema_extra=FULL_ONLY
    )
    flow_trend: str | None = Field(
        default=None,
        description="Direction of the issue/PR flow ratio over the engagement window: improving, stable "
        "or declining. Null without the GraphQL activity sample",
        json_schema_extra=FULL_ONLY,
    )
    engagement_buckets: list[list[int]] | None = Field(
        default=None,
        description="Raw flow buckets behind flow_trend, oldest ~30-day bucket first: one "
        "[issues_opened, issues_closed, prs_opened, prs_closed] row per bucket, kept for offline "
        "recalibration. Null without the GraphQL activity sample",
        json_schema_extra=FULL_ONLY,
    )
    deprecation_signals: list[str] = Field(
        default_factory=list,
        description="Explicit end-of-life markers found: archived, registry_deprecated, "
        "inactive_classifier, topic_tagged, description_marked, readme_marked, pinned_notice, successor_named",
    )
    deprecation_successor: str | None = Field(
        default=None, description="Replacement package named in the metadata / deprecation message / README"
    )
    days_since_push: int | None = Field(
        default=None, description="Days since the last push to the repository", json_schema_extra=FULL_ONLY
    )
    archived: bool | None = Field(default=None, description="Whether the upstream repository is archived")
    dependency_health_action: str | None = Field(
        default=None,
        description=(
            "Advisory dependency-health verdict from the EPSS x maintenance triage matrix: evict, patch, "
            "refactor or retain. Answers 'is this dependency healthy long-term?' - next_action says what "
            "to do now."
        ),
    )
    strategy: StrategySelectionExport | None = Field(
        default=None,
        description="The update-strategy selector's verdict for this package; null when it never ran",
    )

    @field_serializer(
        "epss",
        "maintenance_coverage",
        "maintenance_risk",
        "gap_cv",
        "median_gap_days",
        "silence_days",
        "silence_p",
        "span_days",
    )
    def serialize_risk_float(self, value: float | None) -> float | None:
        """Round so exported output stays diffable."""
        return None if value is None else round(value, 4)

    @classmethod
    def from_domain(
        cls,
        record,
        schema_version: ExportJsonSchemaVersion = LATEST_SCHEMA_VERSION,
        *,
        project_path: str,
        update_strategy: str | None,
    ) -> "PackageMetrics":
        """Convert domain ScanRecord to export model; the project path and tier go into its held fix's command."""
        facts = record.compatibility
        return cls(
            package_name=record.package_name,
            # The field promises None when no alias is used; echoing package_name said otherwise.
            dependency_name=record.dependency_name if record.dependency_name != record.package_name else None,
            is_optional_dependency=record.is_optional_dependency,
            installed_version=record.installed_version,
            latest_version=record.latest_version,
            time_lag_days=record.time_lag_days,
            version_age_days=record.version_age_days,
            releases_lag=record.releases_lag,
            cve=[CVEInfo.from_domain(cve) for cve in record.cve],
            dependency_path=record.dependency_path,
            version_constraint=record.version_constraint,
            version_constraint_declared=record.version_constraint_declared,
            repo_url=record.repo_url,
            homepage_url=record.homepage_url,
            package_url=record.package_url,
            license=record.license,
            purl=record.purl,
            constraint_type=record.constraint_info.type.value,
            constraint_ossiq_authored=record.constraint_info.is_ossiq_authored,
            constraint_source_file=(
                record.constraint_info.source_file
                if record.constraint_info and record.constraint_info.type != ConstraintType.DECLARED
                else None
            ),
            extras=record.extras,
            recommended_version=record.recommended_version,
            latest_in_range=facts.latest_in_range,
            latest_in_major=facts.latest_in_major,
            latest_compatible_major=facts.latest_compatible_major,
            latest_preserving_module_system=facts.latest_preserving_module_system,
            module_system=facts.module_system.value if facts.module_system else None,
            module_system_note=facts.module_system_note,
            recommended_module_system=(
                facts.recommended_module_system.value if facts.recommended_module_system else None
            ),
            breaking_change=facts.breaking_change,
            engine_requirement=facts.engine_requirement,
            engine_compatible=facts.engine_compatible,
            recommended_from_rung=record.recommended_from_rung.value if record.recommended_from_rung else None,
            requires_constraint_widening=record.recommended_from_rung in WIDENING_RUNGS,
            next_action=next_action_label(
                record,
                provenance=schema_version.at_least(ExportJsonSchemaVersion.V1_7),
                cutoff_fixes=schema_version.at_least(ExportJsonSchemaVersion.V1_8),
            ),
            cutoff_held_fix=CutoffHeldFixExport.from_domain(
                record.cutoff_held_fix, project_path=project_path, update_strategy=update_strategy
            ),
            update_transitive_impacts=[
                TransitiveImpactExport(
                    package_name=i.package_name,
                    current_version=i.current_version,
                    projected_version=i.projected_version,
                    new_constraint=i.new_constraint,
                    driven_by=i.driven_by,
                    has_conflict=i.has_conflict,
                    conflict_detail=i.conflict_detail,
                )
                for i in record.update_transitive_impacts
            ],
            rejected_candidates=[
                RejectedCandidateExport(version=rc.version, reason=rc.full_reason) for rc in record.rejected_candidates
            ],
            is_prerelease=record.is_installed_prerelease,
            is_yanked=record.is_installed_yanked,
            is_deprecated=record.is_installed_deprecated,
            is_package_unpublished=record.is_installed_package_unpublished,
            epss=record.epss,
            runs_code_at_install=record.runs_code_at_install,
            install_execution_reason=record.install_execution_reason,
            strategy=StrategySelectionExport.from_domain(record.strategy_selection),
            unresolved_peers=[UnresolvedPeerExport.from_domain(peer) for peer in record.unresolved_peers],
            is_private=record.is_private,
            **stability_export_fields(record),
            **provenance_export_fields(record),
        )


# ── v1.3 models ──────────────────────────────────────────────────────────────

CONSTRAINT_TYPE_MAP: list[str] = ["DECLARED", "NARROWED", "PINNED", "ADDITIVE", "OVERRIDE"]
CONSTRAINT_TYPE_INDEX: dict[str, int] = {v: i for i, v in enumerate(CONSTRAINT_TYPE_MAP)}


class DependencyTreeNode(BaseModel):
    """One node in the dependency tree, carrying edge-specific constraint data."""

    ref: int = Field(description="Index into the transitive_packages array")
    ct: int = Field(description="Index into the top-level constraint_type_map array")
    version_constraint: str | None = Field(
        default=None,
        description="Version constraint declared by the immediate parent",
    )
    dependency_name: str | None = Field(
        default=None,
        description="Alias name declared by the immediate parent (None when no alias is used)",
    )
    extras: list[str] | None = Field(
        default=None,
        description="PyPI extras for this dependency (None for non-PyPI or when unused)",
    )
    children: list["DependencyTreeNode"] = Field(
        default_factory=list,
        description="Transitive packages directly required by this package",
    )

    @model_serializer(mode="wrap")
    def drop_empty(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return {k: v for k, v in handler(self).items() if not (v is None or v == [])}


DependencyTreeNode.model_rebuild()


class DependencyTreeRoot(BaseModel):
    """Root entry in the dependency tree, anchored at a direct production dependency."""

    package_name: str = Field(description="Name of the direct production dependency")
    children: list[DependencyTreeNode] = Field(
        default_factory=list,
        description="Transitive packages directly required by this production dependency",
    )

    @model_serializer(mode="wrap")
    def drop_empty(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return {k: v for k, v in handler(self).items() if not (v is None or v == [])}


class TransitivePackageMetrics(
    ProfiledExportModel,
    LadderFields,
    CompatibilityFields,
    NextActionFields,
    PeerFields,
    RegistryStatusFields,
    PrivacyFields,
    ProvenanceFields,
):
    """
    Metrics for a transitive package (schema v1.3+).

    One entry per unique (package_name, installed_version). Path-specific data
    (constraint type, version constraint, ancestry) lives in the dependency_tree
    top-level field; this model holds only package metrics.
    """

    # Nulls and empty lists were dropped from transitive entries before profiles existed; the SPA
    # reads absence as "nothing here", so the full profile keeps doing it.
    omit_empty_always: ClassVar[bool] = True

    id: int = Field(
        description="Zero-based index into the transitive_packages array (used for ref cross-reference)",
        json_schema_extra=FULL_ONLY,
    )
    package_name: str = Field(description="Package name (canonical registry name)")
    is_optional_dependency: bool = Field(
        description="Whether this is a development/optional dependency; always False for transitive deps",
        json_schema_extra=FULL_ONLY,
    )
    installed_version: str = Field(description="Currently installed version")
    latest_version: str | None = Field(description="Latest available version")
    recommended_version: str | None = Field(
        default=None,
        description=(
            "The version OSS IQ would move this transitive to; the version recommended_module_system "
            "describes. Null when it should stay where it is"
        ),
    )
    required_by: list[str] = Field(
        default_factory=list,
        description=(
            "Direct dependencies whose subtree installs this package - the manifest entries to change "
            "to move it. The dependency_tree (full profile) holds the complete paths"
        ),
    )
    rejected_candidates: list[RejectedCandidateExport] = Field(
        default_factory=list,
        description=(
            "Releases that would have been the recommendation but were held back by a "
            "requires-consistency conflict; capped at one per ladder rung"
        ),
    )
    time_lag_days: int | None = Field(description="Days between installed and latest version")
    version_age_days: int | None = Field(
        default=None,
        description="Days since the installed version was published to the registry",
        json_schema_extra=FULL_ONLY,
    )
    releases_lag: int | None = Field(description="Number of releases between installed and latest")
    cve: list[CVEInfo] = Field(default_factory=list, description="Known CVEs for this package")
    constraint_ossiq_authored: bool = Field(
        default=False,
        description=(
            "Whether the override governing this package is one OSS IQ wrote itself rather than the user's. "
            "The dependency_tree nodes (ct) say OVERRIDE either way"
        ),
        json_schema_extra={**FULL_ONLY, **SINCE_V1_6},
    )
    constraint_source_file: str | None = Field(
        default=None,
        description="File that introduced a non-DECLARED constraint for this package",
        json_schema_extra=FULL_ONLY,
    )
    repo_url: str | None = Field(default=None, description="Source code repository URL", json_schema_extra=FULL_ONLY)
    homepage_url: str | None = Field(default=None, description="Package homepage URL", json_schema_extra=FULL_ONLY)
    package_url: str | None = Field(default=None, description="Package registry page URL", json_schema_extra=FULL_ONLY)
    license: list[str] | None = Field(
        default=None,
        description="SPDX license identifiers parsed from the package license expression",
        json_schema_extra=FULL_ONLY,
    )
    purl: str | None = Field(default=None, description="Package URL (PURL) per ECMA-386", json_schema_extra=FULL_ONLY)
    is_prerelease: bool = Field(default=False, description="Whether the installed version is a pre-release")
    is_yanked: bool = Field(default=False, description="Whether the installed version is yanked or unpublished")
    is_deprecated: bool = Field(
        default=False, description="Whether the installed version, or the whole package, is deprecated or archived"
    )  # noqa: E501
    is_package_unpublished: bool = Field(
        default=False, description="Whether the entire package has been removed from the registry (npm-only)"
    )  # noqa: E501
    epss: float | None = Field(default=None, description="Highest EPSS score among this package's CVEs")
    runs_code_at_install: bool | None = Field(
        default=None,
        description="Whether the installed version executes arbitrary code during install",
    )
    install_execution_reason: str | None = Field(
        default=None,
        description="Human-readable reason for runs_code_at_install; None when unknown or not detected",
    )
    maintenance_coverage: float | None = Field(
        default=None,
        description="Fraction of the maintenance observations that were available (0.0-1.0)",
        json_schema_extra=FULL_ONLY,
    )
    maintenance_risk: float | None = Field(
        default=None,
        description="P(abandoned) + P(deprecated) from the maintenance-state model; the value that "
        "feeds triage. Null when no observation was available",
    )
    maintenance_state: str | None = Field(
        default=None,
        description="Most probable maintenance state: maintained, winding_down, abandoned or deprecated",
    )
    gap_cv: float | None = Field(
        default=None,
        description="Coefficient of variation of inter-commit gaps from the last 100 commits; volume-free, "
        "unlike a weekly-bucket CV. Null below 20 sampled gaps",
        json_schema_extra=FULL_ONLY,
    )
    median_gap_days: float | None = Field(
        default=None,
        description="Median inter-commit gap, in days, from the sampled commits",
        json_schema_extra=FULL_ONLY,
    )
    silence_days: float | None = Field(
        default=None, description="Days since the most recent sampled commit", json_schema_extra=FULL_ONLY
    )
    silence_p: float | None = Field(
        default=None,
        description="Empirical probability, from this repository's own gap history, of a silence this long",
        json_schema_extra=FULL_ONLY,
    )
    commits_sampled: int | None = Field(
        default=None, description="Non-bot commits that entered the gap measurement", json_schema_extra=FULL_ONLY
    )
    span_days: float | None = Field(
        default=None, description="Time span, in days, covered by the sampled commits", json_schema_extra=FULL_ONLY
    )
    flow_trend: str | None = Field(
        default=None,
        description="Direction of the issue/PR flow ratio over the engagement window: improving, stable "
        "or declining. Null without the GraphQL activity sample",
        json_schema_extra=FULL_ONLY,
    )
    engagement_buckets: list[list[int]] | None = Field(
        default=None,
        description="Raw flow buckets behind flow_trend, oldest ~30-day bucket first: one "
        "[issues_opened, issues_closed, prs_opened, prs_closed] row per bucket, kept for offline "
        "recalibration. Null without the GraphQL activity sample",
        json_schema_extra=FULL_ONLY,
    )
    deprecation_signals: list[str] = Field(
        default_factory=list,
        description="Explicit end-of-life markers found: archived, registry_deprecated, "
        "inactive_classifier, topic_tagged, description_marked, readme_marked, pinned_notice, successor_named",
    )
    deprecation_successor: str | None = Field(
        default=None, description="Replacement package named in the metadata / deprecation message / README"
    )
    days_since_push: int | None = Field(
        default=None, description="Days since the last push to the repository", json_schema_extra=FULL_ONLY
    )
    archived: bool | None = Field(default=None, description="Whether the upstream repository is archived")
    dependency_health_action: str | None = Field(
        default=None,
        description=(
            "Advisory dependency-health verdict from the EPSS x maintenance triage matrix: evict, patch, "
            "refactor or retain. Answers 'is this dependency healthy long-term?' - next_action says what "
            "to do now."
        ),
    )

    @field_serializer(
        "epss",
        "maintenance_coverage",
        "maintenance_risk",
        "gap_cv",
        "median_gap_days",
        "silence_days",
        "silence_p",
        "span_days",
    )
    def serialize_risk_float(self, value: float | None) -> float | None:
        """Round so exported output stays diffable."""
        return None if value is None else round(value, 4)

    @classmethod
    def from_domain_group(
        cls,
        idx: int,
        records: list[ScanRecord],
        constraint_source_file: str | None,
        schema_version: ExportJsonSchemaVersion = LATEST_SCHEMA_VERSION,
        *,
        project_path: str,
        update_strategy: str | None,
    ) -> "TransitivePackageMetrics":
        """Build one TransitivePackageMetrics from a group of ScanRecords sharing (package_name, installed_version)."""
        first = records[0]
        facts = first.compatibility
        return cls(
            id=idx,
            package_name=first.package_name,
            is_optional_dependency=first.is_optional_dependency,
            installed_version=first.installed_version,
            latest_version=first.latest_version,
            latest_in_range=facts.latest_in_range,
            latest_in_major=facts.latest_in_major,
            latest_compatible_major=facts.latest_compatible_major,
            latest_preserving_module_system=facts.latest_preserving_module_system,
            module_system=facts.module_system.value if facts.module_system else None,
            module_system_note=facts.module_system_note,
            recommended_module_system=(
                facts.recommended_module_system.value if facts.recommended_module_system else None
            ),
            engine_requirement=facts.engine_requirement,
            engine_compatible=facts.engine_compatible,
            # Nulls are dropped (omit_empty_always), so an absent next_action on a transitive means
            # "nothing due", matching whats_next rendering an empty cell for a None label.
            next_action=next_action_label(
                first,
                provenance=schema_version.at_least(ExportJsonSchemaVersion.V1_7),
                cutoff_fixes=schema_version.at_least(ExportJsonSchemaVersion.V1_8),
            ),
            cutoff_held_fix=CutoffHeldFixExport.from_domain(
                first.cutoff_held_fix, project_path=project_path, update_strategy=update_strategy
            ),
            recommended_version=first.recommended_version,
            required_by=sorted({record.dependency_path[0] for record in records if record.dependency_path}),
            rejected_candidates=[
                RejectedCandidateExport(version=rc.version, reason=rc.full_reason) for rc in first.rejected_candidates
            ],
            time_lag_days=first.time_lag_days,
            version_age_days=first.version_age_days,
            releases_lag=first.releases_lag,
            cve=[CVEInfo.from_domain(cve) for cve in first.cve],
            constraint_ossiq_authored=any(record.constraint_info.is_ossiq_authored for record in records),
            constraint_source_file=constraint_source_file,
            repo_url=first.repo_url,
            homepage_url=first.homepage_url,
            package_url=first.package_url,
            license=first.license,
            purl=first.purl,
            is_prerelease=first.is_installed_prerelease,
            is_yanked=first.is_installed_yanked,
            is_deprecated=first.is_installed_deprecated,
            is_package_unpublished=first.is_installed_package_unpublished,
            epss=first.epss,
            runs_code_at_install=first.runs_code_at_install,
            install_execution_reason=first.install_execution_reason,
            unresolved_peers=[UnresolvedPeerExport.from_domain(peer) for peer in first.unresolved_peers],
            is_private=first.is_private,
            **stability_export_fields(first),
            **provenance_export_fields(first),
        )


# ── Export data containers ────────────────────────────────────────────────────


class RuntimeMismatchExport(BaseModel):
    """The project's own runtime pin disagreeing with the runtime the scan checked against."""

    engine: str = Field(description="Runtime the pin is for, e.g. 'node' or 'python'")
    pinned: str = Field(description="Version the project pins")
    pin_file: str = Field(description="File that pins it, e.g. '.nvmrc' or '.python-version'")
    runtime: str = Field(description="Version the scan checked engine requirements against")
    runtime_source: str = Field(description="Where that version came from: provided, detected, declared or none")

    @classmethod
    def from_domain(cls, mismatch: RuntimeMismatch | None) -> "RuntimeMismatchExport | None":
        """Build from the scan's RuntimeMismatch, or None when the pin and the runtime agree."""
        if mismatch is None:
            return None
        return cls(
            engine=mismatch.engine,
            pinned=mismatch.pinned,
            pin_file=mismatch.pin_file,
            runtime=mismatch.runtime,
            runtime_source=mismatch.runtime_source.value,
        )


class RuntimeContextExport(ProfiledExportModel):
    """The runtime this scan checked engine requirements against, stated once for the whole scan.

    One fact about the scan, not about each package: `engine_context_source` used to be repeated on
    every PackageMetrics and TransitivePackageMetrics, where it had already drifted - one scan
    reported "detected" on actionable records and "none" on the rest.
    """

    engine_versions: dict[str, str] = Field(
        default_factory=dict,
        description="Runtime versions every record's engine_compatible was checked against, e.g. {'node': '20.11.0'}",
    )
    engine_context_source: str = Field(
        default="none",
        description=(
            "Which source populated engine_versions: 'provided' (the caller stated it: MCP runtime, "
            "CLI --engine), 'detected' (actually-installed runtime), 'declared' (manifest floor), or 'none'"
        ),
    )
    npm_cli_version: str | None = Field(
        default=None,
        description=(
            "Deprecated since 1.7, use package_manager_version: detected npm CLI version; "
            "display-only, null on PyPI and pnpm projects or when not probed"
        ),
    )
    package_manager: str | None = Field(
        default=None,
        description="The CLI the project's package manager is driven through: 'uv', 'pip', 'npm' or 'pnpm'",
        json_schema_extra=SINCE_V1_7,
    )
    package_manager_version: str | None = Field(
        default=None,
        description="Detected version of package_manager; display-only, null when not probed or the CLI is missing",
        json_schema_extra=SINCE_V1_7,
    )
    project_declares_esm: bool = Field(
        default=False,
        description='Whether the project\'s own manifest declares `"type": "module"` (npm only)',
    )
    runtime_mismatch: RuntimeMismatchExport | None = Field(
        default=None,
        description=(
            "Set when the project's own runtime pin (.nvmrc, .python-version, ...) disagrees with "
            "engine_versions - usually a version read from the wrong shell; null when they agree"
        ),
    )

    @classmethod
    def from_domain(cls, data: "ScanResult") -> "RuntimeContextExport":
        """Build from a ScanResult's engine context and runtime facts."""
        return cls(
            engine_versions=dict(data.engine_context.versions),
            engine_context_source=data.engine_context.source.value,
            npm_cli_version=data.package_manager_version if data.package_manager == PackageManagerCli.NPM else None,
            package_manager=data.package_manager.value if data.package_manager else None,
            package_manager_version=data.package_manager_version,
            project_declares_esm=data.declares_esm,
            runtime_mismatch=RuntimeMismatchExport.from_domain(data.runtime_mismatch),
        )


class IgnoredPackageExport(BaseModel):
    """A declared dependency the scan left out - its absence from the package lists is deliberate."""

    name: str = Field(description="Dependency name as declared")
    spec: str = Field(description="The declaration as written, e.g. a git URL")
    reason: str = Field(
        description="Why it was left out: unresolvable source, excluded with --ignore, or not returned by the registry"
    )

    @classmethod
    def from_domain(cls, dependency: IgnoredDependency) -> "IgnoredPackageExport":
        return cls(name=dependency.name, spec=dependency.spec, reason=dependency.reason)


class UpgradePathExport(BaseModel):
    """A constraint-widening opportunity for a direct dependency of a project without a lockfile."""

    package_name: str = Field(description="Direct dependency the opportunity is for")
    current_constraint: str = Field(description="Constraint the manifest declares today")
    latest_in_range: str = Field(description="Newest release the current constraint admits")
    latest_available: str = Field(description="Newest release overall")
    suggested_constraint: str = Field(description="Constraint that would admit latest_available")

    @classmethod
    def from_domain(cls, path: UpgradePath) -> "UpgradePathExport":
        return cls(
            package_name=path.package_name,
            current_constraint=path.current_constraint,
            latest_in_range=path.latest_in_range,
            latest_available=path.latest_available,
            suggested_constraint=path.suggested_constraint,
        )


class PeerRepairMoveExport(BaseModel):
    """A stale copy of a package a peer repair moves, so its family is one version again."""

    package_name: str = Field(description="Package whose stale copy moves")
    current_version: str = Field(description="Version of the stale copy")
    projected_version: str = Field(description="Version it moves to, written as a keyed override")


class PeerRepairExport(BaseModel):
    """How the plan puts a peer back where the packages that declare it can load it (npm only)."""

    package_name: str = Field(
        description="The peer to add to the manifest, so npm installs it where its requirers load it"
    )
    suggested_constraint: str = Field(description="The range to write for it, in the style of the family it belongs to")
    is_dev_dependency: bool = Field(
        description="Whether it goes in devDependencies: every package that needs it is a development one"
    )
    requirers: list[str] = Field(description="Installed packages that declare the peer and cannot reach it today")
    family_moves: list[PeerRepairMoveExport] = Field(
        default_factory=list,
        description="Stale copies of the peer's exact-pinned family that move with it; empty when none need to",
    )

    @classmethod
    def from_domain(cls, repair: PeerRepair) -> "PeerRepairExport":
        return cls(
            package_name=repair.package,
            suggested_constraint=repair.spec,
            is_dev_dependency=repair.is_dev,
            requirers=list(repair.requirers),
            # A family move is an OVERRIDE_BUMP, which always has both versions; the filter only
            # narrows the optional types.
            family_moves=[
                PeerRepairMoveExport(
                    package_name=move.package_name,
                    current_version=move.current_version,
                    projected_version=move.projected_version,
                )
                for move in repair.family_moves
                if move.current_version and move.projected_version
            ],
        )


class ExportDataBase(ProfiledExportModel):
    """Common fields shared across all export schema versions."""

    metadata: ExportMetadata = Field(description="Export metadata")
    project: ProjectInfo = Field(description="Project information")
    runtime_context: RuntimeContextExport = Field(
        default_factory=RuntimeContextExport,
        description="The runtime this scan checked engine requirements against",
    )
    summary: ProjectSummary = Field(description="Summary statistics")
    production_packages: list[PackageMetrics] = Field(
        default_factory=list,
        description="Production dependency metrics",
    )
    development_packages: list[PackageMetrics] = Field(
        default_factory=list,
        description="Development dependency metrics",
    )


class ExportData(ExportDataBase):
    """Root export data structure (schema v1.5 and v1.6; fields newer than the declared version are left out)."""

    constraint_type_map: list[str] = Field(
        default_factory=lambda: list(CONSTRAINT_TYPE_MAP),
        description="Lookup table for ct integer field in dependency_tree nodes",
        json_schema_extra=FULL_ONLY,
    )
    transitive_packages: list[TransitivePackageMetrics] = Field(
        default_factory=list,
        description=(
            "Transitive dependency metrics, one entry per unique (package_name, installed_version); path and "
            "constraint data lives in dependency_tree (full profile only). The standard profile keeps only the "
            "entries that need attention"
        ),
    )
    dependency_tree: list[DependencyTreeRoot] = Field(
        default_factory=list,
        description="Dependency tree rooted at direct production dependencies; nodes carry edge constraint data",
        json_schema_extra=FULL_ONLY,
    )
    ignored_packages: list[IgnoredPackageExport] = Field(
        default_factory=list,
        description="Declared dependencies the scan left out, and why - they are absent from every package list",
    )
    upgrade_paths: list[UpgradePathExport] = Field(
        default_factory=list,
        description="Constraint-widening opportunities for direct dependencies of a project without a lockfile",
    )
    manifest_lock_divergent: list[str] = Field(
        default_factory=list,
        description=(
            "Packages whose manifest declaration and lockfile entry are out of sync; regenerate the "
            "lockfile (e.g. `uv lock`) before acting on their recommendations"
        ),
    )
    peer_repairs: list[PeerRepairExport] = Field(
        default_factory=list,
        description=(
            "Peers installed only out of the reach of the packages that declare them, and how `ossiq apply` "
            "puts them back: add the package to the manifest and move its family's stale copies with it. "
            "Empty for PyPI projects and when every peer resolves"
        ),
        json_schema_extra=SINCE_V1_6,
    )


# ── Factory ───────────────────────────────────────────────────────────────────


def build_transitive_data(
    records: list[ScanRecord],
    profile: ExportProfile,
    schema_version: ExportJsonSchemaVersion = LATEST_SCHEMA_VERSION,
    *,
    project_path: str,
    update_strategy: str | None,
) -> tuple[list[TransitivePackageMetrics], list[DependencyTreeRoot], int]:
    """Build the deduplicated transitive list, the dependency tree and the count of distinct transitives.

    The standard profile keeps only the entries `needs_attention` selects, plus (from schema 1.6,
    which can say why) the ones with an unresolved peer, and builds no tree - it has nowhere to put
    one - so its `id`s (full-only) never have to index anything.
    """
    groups: dict[tuple[str, str], list[ScanRecord]] = {}
    first_csf: dict[tuple[str, str], str | None] = {}
    for r in records:
        key = (r.package_name, r.installed_version)
        groups.setdefault(key, []).append(r)
        if key not in first_csf:
            first_csf[key] = None
        if first_csf[key] is None and r.constraint_info and r.constraint_info.type != ConstraintType.DECLARED:
            first_csf[key] = r.constraint_info.source_file

    if profile == ExportProfile.STANDARD:
        reports_peers = schema_version.at_least(ExportJsonSchemaVersion.V1_6)
        reports_provenance = schema_version.at_least(ExportJsonSchemaVersion.V1_7)
        kept = [
            (key, group)
            for key, group in groups.items()
            if needs_attention(group[0])
            or (reports_peers and group[0].unresolved_peers)
            or (reports_provenance and group[0].provenance is not None and group[0].provenance.violations)
        ]
        transitive = [
            TransitivePackageMetrics.from_domain_group(
                i, group, first_csf[key], schema_version, project_path=project_path, update_strategy=update_strategy
            )
            for i, (key, group) in enumerate(kept)
        ]
        return transitive, [], len(groups)

    pkg_to_idx = {key: i for i, key in enumerate(groups.keys())}
    transitive = [
        TransitivePackageMetrics.from_domain_group(
            i, g, first_csf[key], schema_version, project_path=project_path, update_strategy=update_strategy
        )
        for i, (key, g) in enumerate(groups.items())
    ]
    tree = build_dependency_tree(records, pkg_to_idx)
    return transitive, tree, len(groups)


def build_dependency_tree(
    records: list[ScanRecord],
    pkg_to_idx: dict[tuple[str, str], int],
) -> list[DependencyTreeRoot]:
    """Build a tree of DependencyTreeRoot from flat ScanRecords sorted by path length."""
    roots: dict[str, DependencyTreeRoot] = {}
    node_registry: dict[str, DependencyTreeNode] = {}

    for rec in sorted(records, key=lambda r: len(r.dependency_path or [])):
        path = rec.dependency_path or []
        if not path:
            continue

        idx = pkg_to_idx.get((rec.package_name, rec.installed_version))
        if idx is None:
            continue

        leaf_path_key = "/".join(path + [rec.package_name])
        if leaf_path_key in node_registry:
            continue

        direct_dep = path[0]
        if direct_dep not in roots:
            roots[direct_dep] = DependencyTreeRoot(package_name=direct_dep, children=[])

        dep_name = rec.dependency_name if rec.dependency_name != rec.package_name else None
        leaf_node = DependencyTreeNode(
            ref=idx,
            ct=CONSTRAINT_TYPE_INDEX[rec.constraint_info.type.value],
            version_constraint=rec.version_constraint,
            dependency_name=dep_name,
            extras=rec.extras,
            children=[],
        )

        if len(path) == 1:
            roots[direct_dep].children.append(leaf_node)
        else:
            parent_node = node_registry.get("/".join(path))
            if parent_node is None:
                continue
            parent_node.children.append(leaf_node)

        node_registry[leaf_path_key] = leaf_node

    return list(roots.values())


def build_export_data(
    data: ScanResult,
    schema_version: ExportJsonSchemaVersion,
    update_strategy: str | None = None,
    profile: ExportProfile = ExportProfile.FULL,
) -> ExportData:
    """Create export data from a ScanResult.

    Args:
        data: The finished scan.
        schema_version: The schema the document declares.
        update_strategy: The tier the run targeted, echoed in the metadata.
        profile: Which transitives to keep and whether to build the tree. Fields are dropped at
            dump time, by `export_json`, from the profile recorded in `metadata.profile`.

    Returns:
        The export document, ready for `export_json`.
    """
    all_direct = data.production_packages + data.optional_packages
    total_cves = sum(len(pkg.cve) for pkg in all_direct)
    packages_with_cves = sum(1 for pkg in all_direct if len(pkg.cve) > 0)
    packages_outdated = sum(1 for pkg in all_direct if pkg.versions_diff_index.diff_index > 0)

    metadata = ExportMetadata(
        schema_version=schema_version,
        profile=profile,
        update_strategy=update_strategy,
        data_completeness=DataCompletenessExport.from_domain(data.data_completeness),
        warnings=list(data.source_warnings),
    )
    project = ProjectInfo(
        name=data.project_name,
        path=data.project_path,
        registry=data.packages_registry,
    )
    runtime_context = RuntimeContextExport.from_domain(data)
    transitive, tree, transitive_total = build_transitive_data(
        data.transitive_packages,
        profile,
        schema_version,
        project_path=data.project_path,
        update_strategy=update_strategy,
    )
    summary = ProjectSummary(
        total_packages=len(all_direct),
        production_packages=len(data.production_packages),
        development_packages=len(data.optional_packages),
        transitive_packages=transitive_total,
        packages_with_cves=packages_with_cves,
        total_cves=total_cves,
        packages_outdated=packages_outdated,
        project_epss=data.project_epss.score if data.project_epss else None,
        packages_with_epss=data.project_epss.scored_packages if data.project_epss else 0,
        packages_with_unscored_cves=data.project_epss.unscored_cve_packages if data.project_epss else 0,
        # Stability spans transitives too, so these come from the project aggregate rather than
        # being recounted over all_direct like every other summary figure above.
        packages_with_stability=data.project_stability.scored_packages if data.project_stability else 0,
        packages_unmaintained=data.project_stability.unmaintained_packages if data.project_stability else 0,
        packages_deprecated=data.project_stability.deprecated_packages if data.project_stability else 0,
        packages_stability_unknown=data.project_stability.unknown_packages if data.project_stability else 0,
    )
    production = [
        PackageMetrics.from_domain(pkg, schema_version, project_path=data.project_path, update_strategy=update_strategy)
        for pkg in data.production_packages
    ]
    development = [
        PackageMetrics.from_domain(pkg, schema_version, project_path=data.project_path, update_strategy=update_strategy)
        for pkg in data.optional_packages
    ]

    return ExportData(
        metadata=metadata,
        project=project,
        runtime_context=runtime_context,
        summary=summary,
        production_packages=production,
        development_packages=development,
        transitive_packages=transitive,
        dependency_tree=tree,
        ignored_packages=[IgnoredPackageExport.from_domain(dependency) for dependency in data.ignored_packages],
        upgrade_paths=[UpgradePathExport.from_domain(path) for path in data.upgrade_paths],
        manifest_lock_divergent=list(data.manifest_lock_divergent),
        peer_repairs=[PeerRepairExport.from_domain(repair) for repair in data.peer_repairs],
    )


def export_json(export_data: ExportData) -> str:
    """Serialise an export document for the profile and schema version its metadata names.

    The single place a document becomes JSON, so the file export, stdout and the HTML report can't
    disagree about which fields a profile or a version carries.
    """
    return export_data.model_dump_json(
        context={"profile": export_data.metadata.profile, "schema_version": export_data.metadata.schema_version}
    )
