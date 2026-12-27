"""The export of a transitive dependency."""

from typing import ClassVar

from pydantic import (
    Field,
    field_serializer,
)

from ossiq.domain.common import ExportJsonSchemaVersion
from ossiq.service.project.models import ScanRecord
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
    UnresolvedPeerExport,
    provenance_export_fields,
    stability_export_fields,
)
from ossiq.ui.renderers.export.models.profile import FULL_ONLY, LATEST_SCHEMA_VERSION, SINCE_V1_6, ProfiledExportModel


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
                holds=schema_version.at_least(ExportJsonSchemaVersion.V1_8),
            ),
            held=first.held_reason,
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
