"""CVEs and the field groups direct and transitive packages share."""

from typing import Any, ClassVar

from pydantic import (
    BaseModel,
    Field,
    SerializerFunctionWrapHandler,
    field_serializer,
    model_serializer,
)

from ossiq.domain.cve import CVE, Severity
from ossiq.domain.holds import CutoffHeldFix
from ossiq.domain.project import UnresolvedPeer
from ossiq.risk.maintenance import OBSERVATION_COUNT
from ossiq.service.project.cutoff_fixes import exemption_command
from ossiq.service.project.stability import RepositoryStability
from ossiq.ui.renderers.export.models.profile import FULL_ONLY, SINCE_V1_6, SINCE_V1_7, SINCE_V1_8, ProfiledExportModel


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
    as a zero score or a negative flag.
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
    six named objects per package cost several times the bytes. None when changelog IQ measured none.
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
    held: str | None = Field(
        default=None,
        description=(
            "Why `upgrade.holds` in .ossiq.yaml keeps this package where it is; null when it doesn't. "
            "`ossiq upgrade` leaves the package alone, and its recommendation is still reported. Such a "
            "package that is behind reads 'Held'"
        ),
        json_schema_extra=SINCE_V1_8,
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
            "Whether the project keeps this package's name off public services (OSV, changelog IQ and "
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
            "How well the package's source repository protects its default branch, as changelog IQ read it recently "
            "rather than as it was when the release was cut: version-controlled, protected-history (force-pushes "
            "and deletion blocked) or reviewed (protected history, and a pull request with an approval is required). "
            "Null for transitive packages and for repositories changelog IQ could not read"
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
