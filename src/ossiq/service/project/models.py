"""
Dataclasses for the project scan pipeline.
"""

from dataclasses import dataclass, field

from ossiq.domain.common import RegistryStatus
from ossiq.domain.compatibility import CompatibilityFacts
from ossiq.domain.cve import CVE
from ossiq.domain.diagnostics import DataCompleteness, DegradeReason, SignalCoverage
from ossiq.domain.holds import CutoffHeldFix, RejectedCandidate
from ossiq.domain.naming import display_package_name
from ossiq.domain.package import Package
from ossiq.domain.packages_manager import PackageManagerCli
from ossiq.domain.privacy import PrivateNames
from ossiq.domain.project import ConstraintSource, InstalledCopy, PeerRequirement, UnresolvedPeer
from ossiq.domain.provenance import ProvenanceFacts
from ossiq.domain.repository import PackageMeta, Repository
from ossiq.domain.runtime import EngineContext, RuntimeMismatch
from ossiq.domain.strategy import RecommendationRung
from ossiq.domain.update_plan import ConfigHold, PeerRepair, RecommendationReason, TransitiveImpact
from ossiq.domain.version import PackageVersion, VersionsDifference
from ossiq.risk.maintenance import DeprecationEvidence, MaintenanceAssessment
from ossiq.service.library_scan import UpgradePath
from ossiq.service.project.epss import ProjectEpss
from ossiq.service.project.stability import ProjectStability, RemoteMaintenance, RepositoryStability, TriageResult
from ossiq.strategy.targeting import StrategySelection


@dataclass(frozen=True)
class DependencyDescriptor:
    name: str
    canonical_name: str
    version: str
    is_optional: bool
    dependency_path: list[str] | None
    version_constraint: str | None
    constraint_info: ConstraintSource
    extras: list[str] | None = None
    # Hard version specifiers a candidate must satisfy, beyond version_constraint.
    # Transitive deps: every direct parent's specifier (diamond-dep correctness).
    # Direct deps: the peer requirements other installed packages place on them.
    all_constraints: list[str] = field(default_factory=list)
    peer_requirements: list[PeerRequirement] = field(default_factory=list)
    # Peers this package declares that resolve to nothing from where it is installed (npm only).
    unresolved_peers: list[UnresolvedPeer] = field(default_factory=list)
    # Every physical copy of this package in the tree, newest first; `version` is the first one.
    installed_copies: list[InstalledCopy] = field(default_factory=list)
    # The root manifest's own declared specifier for this package, mirroring
    # Dependency.version_constraint_declared. None for transitive-only deps with no
    # root-manifest entry. This, not version_constraint, is what user-facing surfaces
    # should read as "the declared constraint" - see domain/project.py.
    version_constraint_declared: str | None = None


@dataclass
class ScanRecord:
    """
    Main aggregated output of the OSS IQ tool.
    """

    package_name: str
    """Canonical registry name of the package (post alias-resolution). Never None."""

    dependency_name: str | None
    """Name as declared by the importer (may be an npm alias); None when unavailable.

    Read it through `identity_name`, which falls back to `package_name`. Two npm aliases of one
    package share a `package_name`, so that is what tells them apart — see `UpdateEntry.identity`,
    which carries the same distinction into the update plan and the manifest writer.
    """

    is_optional_dependency: bool
    """True if this dependency is only pulled in via an optional/extra group."""

    installed_version: str
    """Version currently resolved in the lockfile (or manifest, if there's no lockfile)."""

    latest_version: str | None
    """Newest version available in the registry; None if it could not be determined."""

    versions_diff_index: VersionsDifference
    """Classification of how far installed_version trails latest_version (major/minor/patch/...)."""

    time_lag_days: int | None
    """Days between the installed and latest release publish dates. None if undeterminable."""

    releases_lag: int | None
    """Count of releases published after installed_version, up to latest_version."""

    cve: list[CVE]
    """Known CVEs affecting installed_version."""

    constraint_info: ConstraintSource
    """Where the active version constraint on this dependency came from (file, scope)."""

    version_constraint: str | None = None
    """Effective version specifier used internally for solver/ladder computation, e.g. "^1.2.0".
    Last-writer-wins across every parent that declares a spec for this package (see
    tree/edges.py settle_version_defined) - it is NOT guaranteed to be the root manifest's own declaration.
    User-facing surfaces must read version_constraint_declared instead."""

    version_constraint_declared: str | None = None
    """The root manifest's own declared specifier for this package, e.g. "^1.2.0"; None for
    transitive-only deps with no root-manifest entry, or unconstrained direct deps. This is the
    value every user-facing surface (console, export, agent reasons) should show as "the declared
    constraint" - see domain/project.py's Dependency.version_constraint_declared."""

    version_age_days: int | None = None
    """Days since installed_version was published. None if the publish date is unknown."""

    latest_release_age_days: int | None = None
    """Days since latest_version was published. None if the publish date is unknown.

    The registry-side half of the maintenance signal: days_since_push says the repository is
    being worked on, this says something reached users. A package can be quiet on one clock and
    alive on the other, and telling a finished library from a dying one needs both."""

    dependency_path: list[str] | None = None
    """Chain of package names from a root dependency down to this one; None for direct deps."""

    extras: list[str] | None = None
    """PyPI extras requested for this dependency, e.g. ["security", "tests"]."""

    license: list[str] | None = None
    """SPDX license identifiers, parsed from the package's declared license expression."""

    repo_url: str | None = None
    """Source repository URL: changelog IQ's when it resolved one, else what the package registry reports."""

    repository: Repository | None = None
    """Fetched repository metadata (stars, activity, etc.) for repo_url, if resolved."""

    signal_coverage: SignalCoverage = SignalCoverage.FULL
    """Whether changelog IQ could read this package's repository signals, and if not, why.
    Written once, in service.project.records.scan_record, beside repo_url and repository. Defaults
    to FULL on the same "absent means ok" convention as DataCompleteness.status_for."""

    homepage_url: str | None = None
    """Project homepage URL reported by the package registry."""

    package_url: str | None = None
    """Canonical package page URL on the registry (e.g. PyPI/npm package page). None for a private package:
    the public registry has no page for it."""

    is_private: bool = False
    """True if the project keeps this package's name off public services; see domain/privacy.py. Written
    only by service.project.records.scan_record."""

    purl: str | None = None
    """Package URL (purl spec) identifying this exact package + version."""

    is_installed_prerelease: bool = False
    """True if installed_version is a pre-release (alpha/beta/rc)."""

    is_installed_yanked: bool = False
    """True if installed_version was yanked or unpublished from the registry."""

    is_installed_deprecated: bool = False
    """True if installed_version or the package itself is marked deprecated."""

    registry_status: RegistryStatus | None = None
    """The registry's verdict on the package as a whole; None when it gave none. Unlike
    `is_installed_deprecated`, a deprecated *version* of an otherwise live package does not show here."""

    deprecation_message: str | None = None
    """The maintainer's note (npm) or the index's reason (PEP 792). The package's own, else the
    installed release's."""

    is_installed_package_unpublished: bool = False
    """True if the package as a whole has been unpublished from the registry."""

    held_reason: str | None = None
    """Why `upgrade.holds` in `.ossiq.yaml` keeps this package where it is; None when it doesn't. The record
    still carries its recommendation and CVEs. Written only by service.project.scan.pipeline.scan."""

    recommended_version: str | None = None
    """Version the solver recommends upgrading to; None if no upgrade is recommended."""

    recommended_version_reason: RecommendationReason | None = None
    """Human-readable explanation of why recommended_version was chosen."""

    recommended_from_rung: RecommendationRung | None = None
    """Which version-ladder rung recommended_version came from. SOLVER and IN_RANGE sit inside
    version_constraint. None only when recommended_version is None."""

    rejected_candidates: list[RejectedCandidate] = field(default_factory=list)
    """Releases that would have been the recommendation but were held back by a transitive-dependency
    conflict. Capped at one per ladder rung (newest rejected at IN_RANGE/IN_MAJOR/LATEST). Populated by
    service.project.strategy.apply.apply_update_strategy for direct deps, by
    service.project.recommendations.apply_solver_rejections for transitive deps."""

    all_constraints: list[str] = field(default_factory=list)
    """All version specifiers from every direct parent; mirrors DependencyDescriptor.all_constraints.
    Passed to the transitive solver so each parent constraint is enforced as a separate L1 clause."""

    installed_copies: list[InstalledCopy] = field(default_factory=list)
    """Every physical copy of this package in the tree, newest first, each with the edges that resolve to
    it; `installed_version` is the first. A single entry except under a package manager that nests
    copies (npm). Empty on a record built without graph data, which readers treat as one copy at
    `installed_version`."""

    update_transitive_impacts: list[TransitiveImpact] = field(default_factory=list)
    """Populated by Phase 4c after solve_direct: transitive impacts of the final recommendation."""

    peer_requirements: list[PeerRequirement] = field(default_factory=list)
    """All peer requirements placed on this package by other installed packages."""

    peer_violations: list[PeerRequirement] = field(default_factory=list)
    """Subset of peer_requirements where installed_version doesn't satisfy the spec."""

    unresolved_peers: list[UnresolvedPeer] = field(default_factory=list)
    """Peers this package declares that nothing installed within its reach satisfies: a required
    peer npm left missing, or an optional one installed only nested under some other package."""

    constraint_conflict: list[str] = field(default_factory=list)
    """Populated when the solver found no valid version satisfying all constraints."""

    epss: float | None = None
    """Highest EPSS score among this package's CVEs. Computed in ossiq.risk.epss.package_epss."""

    stability: RepositoryStability | None = None
    """Commit-gap dormancy and engagement-flow signals for the upstream repository, as changelog IQ measured
    them. None when it gave no verdict: a transitive dependency, a host it does not measure, the API off."""

    deprecation: DeprecationEvidence | None = None
    """Explicit end-of-life markers found in registry / repo metadata and the README. Populated
    in service.project.records.scan_record; None only when package metadata was unavailable."""

    maintenance: MaintenanceAssessment | None = None
    """Maintenance-state posterior as changelog IQ measured it. None without a verdict.
    Populated in service.project.stability.populate_stability."""

    triage: TriageResult | None = None
    """Recommended action from the EPSS x maintenance matrix. Populated in service.project.stability."""

    days_since_push: int | None = None
    """Days since the last push to the upstream repository, measured against the scan's cutoff.
    The graded abandonment signal - `Repository.archived` is its saturating case, and covers far
    fewer packages because most dead projects are never formally archived."""

    runs_code_at_install: bool | None = None
    """True if the installed version executes arbitrary code during install
    (pip build backend / npm lifecycle script / node-gyp). Populated in service.project.records.scan_record
    from the installed PackageVersion."""

    install_execution_reason: str | None = None
    """Human-readable reason for runs_code_at_install, e.g. "npm lifecycle: postinstall" or
    "PyPI source distribution build". None when the signal is unknown or execution was not detected."""

    compatibility: CompatibilityFacts = field(default_factory=CompatibilityFacts)
    """Where this record sits on the version ladder and what is true about the version it picked -
    see domain/compatibility.py. Eight fields that answer one question together, lifted off this
    record because ~50 flat fields had made it the bottleneck for every new surface."""

    strategy_selection: StrategySelection | None = None
    """The update-strategy selector's verdict for this record. Populated in
    service.project.strategy.apply.apply_update_strategy, after populate_stability. None for transitive
    records (v1 scope: the strategy applies to direct dependencies only) or an ignored package."""

    cutoff_held_fix: CutoffHeldFix | None = None
    """The nearest CVE fix the package manager's release cutoff refuses; set only by
    `annotate_cutoff_held_fixes`."""

    provenance: ProvenanceFacts | None = None
    """Build evidence behind the installed release, and whether it breaks the configured policy.
    Written only by service.project.provenance.populate_provenance; None before that step has run."""

    package_advisories: list[CVE] = field(default_factory=list)
    """Every advisory the package has, whatever version it affects: what a target release is judged by.
    Empty when nothing newer exists or the package is not asked about."""

    @property
    def identity_name(self) -> str:
        """The manifest key this record answers for — `dependency_name`, else `package_name`.

        The counterpart of `UpdateEntry.identity`, so one definition of "which declaration is
        this?" spans the scan and the update plan.
        """
        return self.dependency_name or self.package_name

    @property
    def display_name(self) -> str:
        """How to name this record to a human — see domain.naming.display_package_name."""
        return display_package_name(self.package_name, self.dependency_name)

    @property
    def known_advisories(self) -> list[CVE]:
        """The installed version's CVEs plus the package's other advisories: what judges another release."""
        installed = {cve.id for cve in self.cve}
        return [*self.cve, *(cve for cve in self.package_advisories if cve.id not in installed)]


@dataclass
class PrefetchedData:
    """Data pre-fetched in bulk before building ScanRecords, passed explicitly to build_records."""

    packages_info: dict[str, Package]
    cve_map: dict[tuple[str, str], set[CVE]]
    versions_since_map: dict[tuple[str, str], list[PackageVersion]]
    meta: dict[str, PackageMeta] = field(default_factory=dict)
    """Canonical package name -> what changelog IQ says about its repository. An absent name is private or got
    no answer."""
    remote_maintenance: dict[str, RemoteMaintenance] | None = None
    """Canonical package name -> the verdict changelog IQ measured. None when it was not asked
    (--cutoff-date, --no-stability); {} when it was asked and nothing came back."""
    data_completeness: DataCompleteness = field(default_factory=DataCompleteness)
    """B4: per-step status (ok/partial/unreachable/rate_limited) for the data sources fetched
    above - see prefetch_scan_data. Carried onto ScanResult so the CLI, export, and exit-code
    logic can all tell a genuinely clean result apart from one built on missing data."""
    unavailable: dict[str, DegradeReason] = field(default_factory=dict)
    """Canonical name -> why the registry did not return the package. Such a package is in no other
    field here; `leave_out_unavailable` takes it out of the scan."""
    private_names: PrivateNames = field(default_factory=PrivateNames)
    """Which packages stayed off which public service in this prefetch, so `build_records` can say so."""
    advisories: dict[str, set[CVE]] = field(default_factory=dict)
    """Package name -> every advisory it has, asked only for packages with a newer release."""


@dataclass
class IgnoredDependency:
    """A dependency excluded from the scan — either git/URL-hosted (unresolvable) or via --ignore."""

    name: str
    spec: str
    reason: str


@dataclass
class ScanResult:
    project_name: str
    packages_registry: str
    project_path: str
    production_packages: list[ScanRecord]
    optional_packages: list[ScanRecord]
    transitive_packages: list[ScanRecord] = field(default_factory=list)
    manifest_lock_divergent: list[str] = field(default_factory=list)
    unneeded_overrides: tuple[str, ...] = ()
    """Keys of the `overrides` OSS IQ wrote that no installed copy needs any longer (npm and pnpm)."""
    upgrade_paths: list[UpgradePath] = field(default_factory=list)
    ignored_packages: list[IgnoredDependency] = field(default_factory=list)
    project_epss: ProjectEpss | None = None
    project_stability: ProjectStability | None = None
    data_completeness: DataCompleteness = field(default_factory=DataCompleteness)
    """Per-step data-source status for this scan. See PrefetchedData.data_completeness."""
    declares_esm: bool = False
    """Whether the project's own manifest declares `"type": "module"` (npm only)"""
    engine_context: EngineContext = field(default_factory=EngineContext)
    """Runtime versions every record's engine_compatible was checked against, and where they came
    from. The sole home for both: the provenance used to be copied onto every ScanRecord as well,
    and the two copies drifted."""
    package_manager: PackageManagerCli | None = None
    """The CLI the project's package manager is driven through (uv, pip, npm or pnpm)"""
    package_manager_version: str | None = None
    """Best-effort detected version of `package_manager`, display-only"""
    runtime_mismatch: RuntimeMismatch | None = None
    """The project's own runtime pin (`.nvmrc`, `.python-version`, ...) disagreeing with the runtime
    the scan checked against - usually a version read from the wrong shell. None when they agree or
    there is nothing to compare."""
    holds: list[ConfigHold] = field(default_factory=list)
    """The scanned packages `upgrade.holds` in `.ossiq.yaml` keeps where they are. Their records still carry a
    recommendation and their CVEs, so a surface that advises on updates has to say they are held."""
    source_warnings: list[str] = field(default_factory=list)
    peer_repairs: list[PeerRepair] = field(default_factory=list)
    """Peers installed only out of their requirers' reach, and how the plan puts them back (npm only)."""
    """Non-fatal problems found while assembling the project's sources, e.g. a tree containing more
    than one registry. Carried as a value so each surface decides how to show it - `sources/` used
    to print these itself, which reached stderr even for the JSON front doors."""
