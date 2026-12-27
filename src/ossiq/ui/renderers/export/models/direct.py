"""The export of a direct dependency."""

from typing import ClassVar

from pydantic import (
    Field,
    field_serializer,
)

from ossiq.domain.common import ConstraintType, ExportJsonSchemaVersion
from ossiq.domain.strategy import WIDENING_RUNGS
from ossiq.service.project.next_action import next_action_label
from ossiq.ui.renderers.export.models.fields import (
    CompatibilityFields,
    CutoffHeldFixExport,
    CVEInfo,
    LadderFields,
    NextActionFields,
    PeerFields,
    PrivacyFields,
    ProvenanceFields,
    RegistryStatusFields,
    RejectedCandidateExport,
    TransitiveImpactExport,
    UnresolvedPeerExport,
    provenance_export_fields,
    stability_export_fields,
)
from ossiq.ui.renderers.export.models.profile import FULL_ONLY, LATEST_SCHEMA_VERSION, SINCE_V1_6, ProfiledExportModel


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
            "tier's base ceiling, so `ossiq upgrade` writes it after a widening confirmation instead of holding it"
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
            "ADDITIVE (narrowed by uv constraint-dependencies), or OVERRIDE (forces a version "
            "regardless of other requirements)"
        ),
    )
    constraint_ossiq_authored: bool = Field(
        default=False,
        description=(
            "Whether the OVERRIDE governing this package is one OSS IQ wrote itself (recorded in its own "
            "metadata block, still holding the value it wrote) rather than the user's. OSS IQ moves its own "
            "overrides with the next `ossiq upgrade`, so one is not a hold. False for any other constraint type"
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
            "- i.e. recommended_from_rung is 'in_major' or 'latest'. `ossiq upgrade plan` reports these under "
            "constraint widening and `ossiq upgrade` does not write them, unless the package's tier is latest or "
            "cutting-edge or strategy.widening_authorized is true."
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
        "or declining. Null when changelog IQ measured none",
        json_schema_extra=FULL_ONLY,
    )
    engagement_buckets: list[list[int]] | None = Field(
        default=None,
        description="Raw flow buckets behind flow_trend, oldest ~30-day bucket first: one "
        "[issues_opened, issues_closed, prs_opened, prs_closed] row per bucket, kept for offline "
        "recalibration. Null when changelog IQ measured none",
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
                holds=schema_version.at_least(ExportJsonSchemaVersion.V1_8),
            ),
            held=record.held_reason,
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
