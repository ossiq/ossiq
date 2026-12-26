"""The root of the export document and its project-level sections."""

from pydantic import (
    BaseModel,
    Field,
)

from ossiq.domain.packages_manager import PackageManagerCli
from ossiq.domain.runtime import RuntimeMismatch
from ossiq.domain.update_plan import PeerRepair
from ossiq.service.library_scan import UpgradePath
from ossiq.service.project.models import IgnoredDependency, ScanResult
from ossiq.ui.renderers.export.models.direct import PackageMetrics
from ossiq.ui.renderers.export.models.metadata import ExportMetadata, ProjectInfo, ProjectSummary
from ossiq.ui.renderers.export.models.profile import FULL_ONLY, SINCE_V1_6, SINCE_V1_7, ProfiledExportModel
from ossiq.ui.renderers.export.models.transitive import TransitivePackageMetrics
from ossiq.ui.renderers.export.models.tree import CONSTRAINT_TYPE_MAP, DependencyTreeRoot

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
            "Peers installed only out of the reach of the packages that declare them, and how `ossiq upgrade` "
            "puts them back: add the package to the manifest and move its family's stale copies with it. "
            "Empty for PyPI projects and when every peer resolves"
        ),
        json_schema_extra=SINCE_V1_6,
    )
