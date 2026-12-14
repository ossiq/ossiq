"""
Put all the important constants in one place to avoid
mutual dependencies.
"""

import importlib.metadata
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import Enum, StrEnum
from urllib.parse import quote

# Source of versions data within target source code repository
VERSION_DATA_SOURCE_GITHUB_RELEASES = "GITHUB-RELEASES"
VERSION_DATA_SOURCE_GITHUB_TAGS = "GITHUB-TAGS"


class RepositoryProvider(StrEnum):
    PROVIDER_GITHUB = "GITHUB"
    PROVIDER_UNKNOWN = "UNKNOWN"


class SignalCoverage(StrEnum):
    """Whether a package's upstream-activity signals could be read at all, and if not, why.

    The commit, engagement and README channels are GitHub-only, so a package hosted elsewhere is
    unmeasured rather than unhealthy - a distinction a bare `stability is None` cannot carry, which
    is why a scan could report "7 unassessed" without being able to name one of the seven.
    """

    FULL = "full"
    NO_REPOSITORY = "no_repository"
    """The registry declared no source repository for this package."""

    UNSUPPORTED_HOST = "unsupported_host"
    """A repository, but not on GitHub - GitLab, Codeberg, self-hosted. Never fetched."""

    REPOSITORY_UNAVAILABLE = "repository_unavailable"
    """A GitHub repository that returned nothing: renamed, private, deleted, or rate-limited."""

    WITHHELD = "withheld"
    """A private package whose repository was never asked for, because the project keeps its name off GitHub."""

    ACTIVITY_UNAVAILABLE = "activity_unavailable"
    """The repository answered, but its commit history did not, so the package has metadata and
    no maintenance assessment. Only reachable for a direct dependency: the commit, README and
    engagement channels are fetched for those alone, so a transitive package missing them is out
    of scope rather than degraded."""


class ProjectPackagesRegistry(StrEnum):
    NPM = "NPM"
    PYPI = "PYPI"


class RegistryStatus(StrEnum):
    """A registry's own verdict on a whole package, in PEP 792's vocabulary.

    npm maps onto it too: a deprecated `latest` release is `DEPRECATED`, anything else is
    `ACTIVE`. Absence of a verdict (failed fetch, unrecognised value) is `None` on the carrier,
    never a member here, so "the registry did not say" cannot be mistaken for "active".
    """

    ACTIVE = "active"
    DEPRECATED = "deprecated"
    ARCHIVED = "archived"
    QUARANTINED = "quarantined"


END_OF_LIFE_STATUSES: frozenset[RegistryStatus] = frozenset({RegistryStatus.DEPRECATED, RegistryStatus.ARCHIVED})
"""The maintainers are done with the package. These drive `Package.is_deprecated`."""

INACTIVE_STATUSES: frozenset[RegistryStatus] = END_OF_LIFE_STATUSES | {RegistryStatus.QUARANTINED}
"""The registry says stop using the package. Quarantine is an administrator's safety verdict, not a
maintainer's decision, so it is here but not in `END_OF_LIFE_STATUSES`: counting it as deprecated
would push the maintenance model and the end-of-life update motive onto a malware suspect."""


class CveDatabase(StrEnum):
    OSV = "OSV"
    GHSA = "GHSA"
    NVD = "NVD"
    SNYK = "SNYK"
    OTHER = "OTHER"


class UserInterfaceType(Enum):
    """
    What kind of presentation methods available. Default likely should be Console,
    potentailly could be HTML and JSON/YAML.
    """

    CONSOLE = "console"
    HTML = "html"
    JSON = "json"
    AGENT = "agent"


class Command(Enum):
    """
    List of available commands, used by presentation layer to map
    command with respective presentation layer.
    """

    STATUS = "status"
    EXPORT = "export"
    HTML = "html"
    INFO = "info"
    ADD = "add"
    CHECK = "check"
    PLAN = "plan"
    APPLY = "apply"
    UPDATE_CONTEXT = "update-context"
    UPGRADE = "upgrade"


class ExportUnknownSchemaVersion(StrEnum):
    """Supported export schema versions."""

    UNKNOWN = "UNKNOWN"


class ExportJsonSchemaVersion(StrEnum):
    """Supported export schema versions."""

    V1_5 = "1.5"
    V1_6 = "1.6"
    V1_7 = "1.7"
    V1_8 = "1.8"

    @property
    def numbers(self) -> tuple[int, ...]:
        """The version as integers, so "1.10" orders after "1.6" where the strings would not."""
        return tuple(int(part) for part in self.value.split("."))

    def at_least(self, other: "ExportJsonSchemaVersion") -> bool:
        """Whether this version is *other* or newer."""
        return self.numbers >= other.numbers


class ExportProfile(StrEnum):
    """How much of the scan an export carries; each profile has its own JSON schema.

    `standard` is a projection of `full` - same field names and meanings, fewer fields and fewer
    transitive entries - so a consumer written for `full` still reads it.
    """

    STANDARD = "standard"
    """Every direct dependency and the transitives that need attention, decision fields only."""

    FULL = "full"
    """Everything the scan produced: every transitive, the dependency tree, provenance URLs and the
    raw upstream signals behind each verdict. What the HTML report embeds."""


DEFAULT_EXPORT_PROFILE = ExportProfile.STANDARD


class ConstraintType(StrEnum):
    """How a version constraint was applied for a dependency.

    Priority ordering (highest wins for display): OVERRIDE > ADDITIVE > PINNED > NARROWED > DECLARED
    """

    DECLARED = "DECLARED"  # loose/default — any, ^x, ~x, >=x (lower-bound only)
    NARROWED = "NARROWED"  # explicit range with bounds — >=x <y, ~=x, ==x.*, compound
    PINNED = "PINNED"  # exactly one version — ==x.y.z (PyPI) or bare x.y.z (npm)
    ADDITIVE = "ADDITIVE"  # narrows range without adding a direct dep (pip -c, uv constraint-dependencies)
    OVERRIDE = "OVERRIDE"  # completely replaces resolution (npm overrides, uv override-dependencies)


class RecommendationRung(StrEnum):
    """Which rung of the version ladder a ScanRecord.recommended_version came from.

    SOLVER and IN_RANGE sit inside the declared version_constraint and are safe for the writers
    to apply directly. IN_MAJOR and LATEST are only reachable by widening the constraint first —
    build_update_plan holds those back into UpdatePlan.held_for_widening instead of writing them,
    unless the run's tier or an escalating CVE/end-of-life motive authorizes the widening.
    """

    SOLVER = "solver"  # the SAT solver's own pick (post apply_recommendations/clamp_recommendations)
    IN_RANGE = "in_range"  # ladder fallback: newest version satisfying the declared constraint
    IN_MAJOR = "in_major"  # ladder fallback: newest version within the installed major line
    LATEST = "latest"  # ladder fallback: newest version overall


WIDENING_RUNGS: frozenset[RecommendationRung] = frozenset({RecommendationRung.IN_MAJOR, RecommendationRung.LATEST})
"""Rungs only reachable by widening the declared constraint first. The single definition — it
decides whether an entry lands in UpdatePlan.held_for_widening (unless the tier or
`widening_authorized` lifts the hold), whether an agent entry carries requires_constraint_widening,
and, unless the tier or `widening_authorized` lifts the hold, whether "Constrained" is the right next
action. Anything not in here is writable as-is."""


class UpdateStrategy(StrEnum):
    """A tier of the update pyramid, from the smallest diff to the newest possible version."""

    SECURITY = "security"
    DEPRECATION = "deprecation"
    STANDARD = "standard"
    LATEST = "latest"
    CUTTING_EDGE = "cutting-edge"


DEFAULT_STRATEGY = UpdateStrategy.STANDARD


RUNG_ORDER: Mapping[RecommendationRung, int] = {
    RecommendationRung.IN_RANGE: 0,
    RecommendationRung.IN_MAJOR: 1,
    RecommendationRung.LATEST: 2,
}
"""Total order over the three ladder rungs a strategy can reach. SOLVER sits outside the ladder
and is never compared here, so indexing this with it is a KeyError by design."""


def rung_scope_label(rung: RecommendationRung | None) -> str:
    """How far a widening rung reaches, in the wording the plan table and info block both use.

    Args:
        rung: The rung a recommendation came from.

    Returns:
        "new major" for LATEST, "same major" for anything else.
    """
    return "new major" if rung == RecommendationRung.LATEST else "same major"


def display_package_name(package_name: str, dependency_name: str | None) -> str:
    """How to name a dependency to a human: the manifest key, plus the registry name when aliased.

    npm aliases let one package be installed several times under different keys
    (`uuid-v7: "npm:uuid@^7.0.0"`), and every one of them carries `uuid` as its registry name.
    Printing only that name renders them as indistinguishable duplicate rows.

    One function rather than a property on each of ScanRecord and UpdateEntry, so the scan and the
    update plan can never name the same dependency two different ways.

    Args:
        package_name: The canonical registry name.
        dependency_name: The manifest key, when known and possibly different.

    Returns:
        "key (registry-name)" for an alias, the plain name otherwise.
    """
    if dependency_name and dependency_name != package_name:
        return f"{dependency_name} ({package_name})"
    return package_name


@dataclass(frozen=True)
class RejectionDetail:
    """The specs behind a rejection headline, unjoined so a table can elide them.

    Kept apart from the headline because the two want different treatment: the headline is one
    short clause every surface prints, while `items` can run to a dozen specs that would widen a
    console table's first column for every other row in it.
    """

    label: str
    """What `items` are, e.g. "no version satisfies" or "3.5.43 violates"."""

    items: tuple[str, ...]

    def render(self) -> str:
        """The whole list, for the surfaces that print one line and can afford it."""
        return f"{self.label}: {', '.join(self.items)}"


@dataclass(frozen=True)
class OverrideHold:
    """An override the user wrote that kept an update from happening.

    Named so a surface can point at the line of the manifest to look at: OSS IQ never rewrites an
    override it did not write, so only the user can release one.
    """

    package: str
    """The package the override forces."""

    value: str
    """What it forces it to (a version, a range, or a `$name` reference)."""

    key: str | None = None
    """The range the override is keyed to (`foo@^1`); None when it applies to every version."""

    source_file: str | None = None

    blocked: tuple[str, ...] = ()
    """What it kept from moving, as `name@version`."""


@dataclass(frozen=True)
class PeerHold:
    """A peer range an installed package places on another, which kept a newer release of it out.

    Named so a surface can say whose range to look at: a peer range is its requirer's to widen,
    which OSS IQ can neither rewrite nor move past.
    """

    package: str
    """The package whose newer release was refused."""

    blocked_version: str
    """The release that was refused."""

    requirer: str
    """An installed package that peer-requires `package` outside that release."""

    spec: str
    """The range `requirer` asks of it."""

    others: int = 0
    """How many further requirers rule the same release out."""


@dataclass(frozen=True)
class PassOrdering:
    """Why one update has to land in an earlier install pass than another (npm only).

    The requirer's installed release still peer-requires a range the peer's target falls outside of,
    so the requirer moves first. Installing both at once makes npm refuse the tree.
    """

    requirer_key: str
    """`UpdateEntry.move_key` of the package that has to land first."""

    requirer: str
    """The requirer, named for a human."""

    requirer_version: str
    """Its installed version, whose peer range is the obstacle."""

    peer: str
    """The package that has to wait, named for a human."""

    peer_version: str
    """The version it is waiting to move to."""

    spec: str
    """The range the requirer's installed release asks of the peer."""

    honoured: bool = True
    """False when the requirer and the peer could not be separated: both share a pass and npm decides."""

    peer_key: str = ""
    """`UpdateEntry.move_key` of the package that has to wait; what a step groups lockstep pairs by."""


@dataclass(frozen=True)
class RejectedCandidate:
    """A release that would otherwise have been a candidate, held back by a transitive conflict."""

    version: str

    reason: str
    """The headline: the one thing holding this release back, e.g. "@vue/shared requires 3.5.43"."""

    detail: RejectionDetail | None = None
    """The specs behind `reason`, when the producer had them. None from producers that don't."""

    held_by_override: OverrideHold | None = None
    """The user's own override that rules this release out; None when nothing of theirs is involved."""

    held_by_peer: PeerHold | None = None
    """The peer range that rules this release out; None when no installed package peer-requires around it."""

    held_by_policy: bool = False
    """True when a configured supply-chain policy rules this release out; `reason` says which rule."""

    @property
    def full_reason(self) -> str:
        """Headline and detail as one line - what every non-tabular surface prints."""
        return f"{self.reason} ({self.detail.render()})" if self.detail else self.reason


@dataclass(frozen=True)
class CooldownHold:
    """The newest reachable release, withheld because it is too young to move to yet.

    Carries the version rather than a rendered sentence so every surface can word it its own way;
    `age_days` is None when the registry gave no publish date, which is also the only case where a
    release is treated as aged rather than fresh (never hold on missing data).

    Two rules produce a hold: OSS IQ's own cooldown, which an exploitable CVE or end-of-life can
    override, and the package manager's release cutoff, which nothing OSS IQ decides can override
    because the installer refuses the release outright. `enforced_by` tells them apart.
    """

    version: str
    age_days: int | None
    cooldown_period: int
    enforced_by: str | None = None
    """The package-manager setting that refuses the release (e.g. "uv exclude-newer"); None when
    OSS IQ's own cooldown is what holds it."""
    cutoff: datetime | None = None
    """The newest publish instant `enforced_by` admits. Set exactly when `enforced_by` is."""


@dataclass(frozen=True)
class CutoffHeldFix:
    """The nearest release that clears a package's CVEs, refused only by the package manager's release cutoff.

    Nothing OSS IQ picks lifts that cutoff, so this stays a fact beside the recommendation rather than
    becoming one: the user decides whether to exempt the release.
    """

    package_name: str
    installed_version: str
    version: str
    published_at: datetime
    enforced_by: str
    """The setting that refuses the release (e.g. "uv exclude-newer")."""
    exception_setting: str
    """Where an exception for the release is written (e.g. "[tool.uv] exclude-newer-package")."""
    cutoff: datetime | None
    """The newest publish instant `enforced_by` admits for this package."""
    fixes: tuple[str, ...]
    """IDs of the qualifying CVEs this release clears."""


class ModuleSystem(StrEnum):
    """A package release's own module format, as declared by its registry metadata (npm only).

    Derived heuristically from `type`/`exports` in the npm registry doc — not a spec-complete
    `exports`-map resolver. Always None on PyPI releases (no analogous machine-readable signal).
    """

    ESM_ONLY = "esm-only"
    CJS = "cjs"
    DUAL = "dual"


class EngineContextSource(StrEnum):
    """Which source supplied the engine versions a record's compatibility was checked against.

    Each engine is held to the stricter of the runtime and the project's own manifest floor, so
    DECLARED means that floor (Project.engine_constraints) is what binds for at least one engine,
    DETECTED that the probe (see adapters.runtime_environment) binds throughout, PROVIDED that the
    caller-stated runtime (MCP `runtime`, CLI `--engine`) binds throughout, and NONE that nothing
    was available.
    """

    DETECTED = "detected"
    PROVIDED = "provided"
    DECLARED = "declared"
    NONE = "none"


# Which engine key a registry's packages declare requirements against. Also decides which runtime
# probes are worth spawning: a pure-PyPI scan has no use for `node --version`.
ENGINE_CONTEXT_KEY_BY_REGISTRY: Mapping[ProjectPackagesRegistry, str] = {
    ProjectPackagesRegistry.NPM: "node",
    ProjectPackagesRegistry.PYPI: "python",
}


@dataclass(frozen=True)
class EngineContext:
    """The runtime versions a scan checked engine requirements against, and where they came from.

    One value rather than two parallel fields: the versions and their provenance were threaded
    separately through the pipeline and the renderers, and the pair drifted - one scan reported
    `detected` on actionable records and `none` on the rest. `versions` is a plain dict (mutable
    inside a frozen dataclass, as elsewhere in the codebase); treat it as read-only.
    """

    versions: dict[str, str] = field(default_factory=dict)
    source: EngineContextSource = EngineContextSource.NONE


@dataclass(frozen=True)
class ProvidedRuntime:
    """The runtime a caller states the project runs on, in place of probing for it.

    An agent has already built and tested the project in its real environment, so it knows the
    runtime better than a probe run from whatever PATH the MCP server inherited. `unknown` is an
    explicit "I can't say": no probe, no stated version, only the manifest floor.
    """

    versions: dict[str, str] = field(default_factory=dict)
    unknown: bool = False


@dataclass(frozen=True)
class RuntimeMismatch:
    """A version pin in the project (`.nvmrc`, `.python-version`, ...) disagreeing with the runtime.

    A value rather than a warning printed on the spot: the renderer decides how to show it. It's
    how an agent that ran `node -v` in the wrong shell gets caught.
    """

    engine: str
    pinned: str
    pin_file: str
    runtime: str
    runtime_source: EngineContextSource


class ScanStep(StrEnum):
    """The stages a project scan moves through, and the keys its completeness is reported under.

    One definition shared by the pipeline that emits the events (`service.project.scan`), the
    stepper that draws them (`ui.system.SCAN_STEPS` supplies only the labels), and
    `DataCompleteness.by_step`. They used to be magic strings duplicated across all three.

    Only PACKAGES, REPOSITORIES, MAINTENANCE, VULNERABILITIES and EPSS report a DataSourceStatus.
    MAINTENANCE is changelog IQ's verdicts and exists only in a scan that asks for them (not
    --disable-ossiq-api):

    - PACKAGES is the registry batch (`packages_info_batch`). A package the registry does not
      return is left out of the scan and listed under the ignored dependencies.
    - VERSIONS reads the documents PACKAGES already fetched, so it has no outcome of its own.
    - PROJECT / SOLVER touch no external data source at all, so a DataSourceStatus would be a
      category error, not a missing feature.
    """

    PROJECT = "project"
    PACKAGES = "packages"
    REPOSITORIES = "repositories"
    MAINTENANCE = "maintenance"
    VULNERABILITIES = "vulnerabilities"
    EPSS = "epss"
    VERSIONS = "versions"
    SOLVER = "solver"


class DataSourceStatus(StrEnum):
    """Whether an external data source (OSV, GitHub, ...) actually delivered data for this scan.

    B4: a scan step reaching completion is not the same as it succeeding. These are the explicit
    per-source states the defect report calls for, replacing a checkmark that previously meant
    only "we moved past this step" regardless of whether any data came back.
    """

    OK = "ok"
    PARTIAL = "partial"  # some chunks failed or were dropped; the rest of the data is real
    UNREACHABLE = "unreachable"  # nothing came back at all - connection/timeout/HTTP failures
    RATE_LIMITED = "rate_limited"  # the source's quota was exhausted mid-scan


class DegradeReason(StrEnum):
    """Why one fetch inside a data source failed - the question `DataSourceStatus` can't answer.

    Three renamed repositories and an exhausted quota both render as a bare `partial`, which is
    exactly how a dead repo URL gets mistaken for a rate limit. The status says whether the source
    delivered; this says what stopped it, so the warning can name the cause.
    """

    NOT_FOUND = "not_found"  # 404 - the resource is gone, renamed, or private
    RATE_LIMITED = "rate_limited"  # the source's quota ran out mid-fetch
    UNAVAILABLE = "unavailable"  # timeouts, connection errors, 5xx - retried and still failing
    UNAUTHORIZED = "unauthorized"  # 401 - the registry does not accept the login, whatever the package
    REJECTED = "rejected"  # other 4xx: no read access, validation, blocked resource
    EMPTY_RESPONSE = "empty_response"  # 2xx with no usable body to map
    ABORTED = "aborted"  # dropped with no attempt at all, after a global abort
    UNKNOWN = "unknown"  # the response arrived but mapping it raised


@dataclass(frozen=True)
class RateLimitBudget:
    """What one API's quota looked like, either observed mid-scan or forecast before it.

    `needed` is set only by a pre-flight forecast, where the question is "will this scan fit in
    what's left?"; a budget read off a response's headers reports what remained and leaves it None.
    """

    resource: str
    """The quota this covers, as the API names it - GitHub meters `core` and `graphql` apart."""

    limit: int | None = None
    remaining: int | None = None
    reset_at: float | None = None
    """Epoch seconds at which the window rolls over, as the API reported it."""

    needed: int | None = None
    """Requests this scan is expected to spend against `resource`, when this is a forecast."""

    @property
    def short_by(self) -> int:
        """How many requests the forecast is short by; 0 when it fits or isn't a forecast."""
        if self.needed is None or self.remaining is None:
            return 0
        return max(0, self.needed - self.remaining)

    @property
    def exhausted(self) -> bool:
        return self.remaining == 0

    def seconds_until_reset(self, now: float) -> float | None:
        """Seconds until the window rolls over, or None when the API didn't say."""
        return max(0.0, self.reset_at - now) if self.reset_at is not None else None

    def worse_of(self, other: "RateLimitBudget") -> "RateLimitBudget":
        """The tighter of two readings of the same resource - the lower `remaining` wins.

        Quota only falls within a window, so the lowest reading is the most recent one; `needed`
        survives from whichever side forecast it.
        """
        if self.remaining is None:
            tighter, looser = other, self  # a reading that says nothing never wins over one that does
        elif other.remaining is None or self.remaining <= other.remaining:
            tighter, looser = self, other
        else:
            tighter, looser = other, self
        return replace(tighter, needed=tighter.needed if tighter.needed is not None else looser.needed)


@dataclass(frozen=True)
class FetchDiagnostics:
    """Why a fetch came back degraded, and what the source's quota looked like while it ran.

    Rule 3 of the architecture: a failed fetch is a value the renderer decides how to show. This
    is that value for the "why" - counts rather than messages, so the wording stays in `ui/`.
    """

    failures: tuple[tuple[DegradeReason, int], ...] = ()
    """(reason, count) pairs, counted over chunks - the same granularity as the status itself."""

    budgets: tuple[RateLimitBudget, ...] = ()
    """One entry per metered resource the fetch touched."""

    def merge(self, other: "FetchDiagnostics") -> "FetchDiagnostics":
        """Combine two fetches' diagnostics: failure counts add, budgets keep the tighter reading."""
        counts: dict[DegradeReason, int] = {}
        for reason, count in self.failures + other.failures:
            counts[reason] = counts.get(reason, 0) + count
        budgets: dict[str, RateLimitBudget] = {}
        for budget in self.budgets + other.budgets:
            known = budgets.get(budget.resource)
            budgets[budget.resource] = known.worse_of(budget) if known else budget
        return FetchDiagnostics(
            failures=tuple(sorted(counts.items())),
            budgets=tuple(budgets[resource] for resource in sorted(budgets)),
        )


def merge_diagnostics(items: Iterable[FetchDiagnostics]) -> FetchDiagnostics:
    """Fold several fetches' diagnostics into the one a scan step reports."""
    merged = FetchDiagnostics()
    for item in items:
        merged = merged.merge(item)
    return merged


@dataclass(frozen=True)
class SourceFetch[T]:
    """What one fetch from an external source returned, and whether the source delivered it.

    Adapters used to answer the second half by leaving a summary on themselves for the caller to
    read afterwards (`last_summary`), which forced the scan pipeline to hold adapter instances
    just to interrogate them. Returning the pair keeps the diagnostic a value, per the house rule
    that lower layers return diagnostics rather than stashing them.
    """

    data: T
    status: DataSourceStatus = DataSourceStatus.OK
    diagnostics: FetchDiagnostics = field(default_factory=FetchDiagnostics)
    """Why the status is what it is - empty when the fetch had nothing to report."""

    failed: Mapping[str, DegradeReason] = field(default_factory=dict)
    """The items the source did not deliver and why, keyed as the caller named them. Fetches that only
    count failures leave it empty."""


@dataclass(frozen=True)
class RegistryCredential:
    """What a package manager's config sends to one registry prefix, and the line that says so.

    The header is kept out of `repr`, so a credential in a log line or a traceback cannot leak it.
    """

    source: str
    """Where the credential comes from, as a reader finds it: "`//npm.corp/:_authToken` in the project .npmrc"."""

    authorization: str | None = field(default=None, repr=False)
    """The `Authorization` header value; None when the line names a variable that is not set."""

    missing_variable: str | None = None
    """The unset `${VAR}` the line reads its secret from. The registry is then asked without a credential."""


@dataclass(frozen=True)
class PypiIndex:
    """One package index a Python project's config names, and the setting that names it."""

    url: str
    """As written, so it can carry userinfo (`https://__token__:secret@host/simple`)."""

    source: str
    """The setting it comes from, as a reader finds it: "`PIP_INDEX_URL`" or "`index-url` in your pip config"."""

    name: str | None = None
    """uv's name for the index, which names the `UV_INDEX_<NAME>_USERNAME` and `_PASSWORD` it logs in with."""

    default: bool = False
    """The index packages come from unless something says otherwise; every other one is an extra index."""

    explicit: bool = False
    """uv asks it only for a package pinned to it."""


def combine_statuses(statuses: Iterable[DataSourceStatus]) -> DataSourceStatus:
    """Merge several fetches' outcomes into one status for the source they came from.

    A mix of success and failure is PARTIAL rather than the worse of the two: one failed GitHub
    stream out of four does not mean GitHub was unreachable. RATE_LIMITED wins outright, because
    the cause is a quota that applies to every later call as well.

    Distinct from DataCompleteness.overall, which asks the project-level question ("is this whole
    report degraded?") and is deliberately a plain worst-of.

    Args:
        statuses: The outcomes of the individual fetches that make up one source.

    Returns:
        The single status to report for that source. An empty input is OK - nothing was attempted.
    """
    seen = list(statuses)
    if not seen:
        return DataSourceStatus.OK
    if DataSourceStatus.RATE_LIMITED in seen:
        return DataSourceStatus.RATE_LIMITED
    failed = [s for s in seen if s != DataSourceStatus.OK]
    if not failed:
        return DataSourceStatus.OK
    if len(failed) == len(seen) and all(s == DataSourceStatus.UNREACHABLE for s in failed):
        return DataSourceStatus.UNREACHABLE
    return DataSourceStatus.PARTIAL


@dataclass(frozen=True)
class DataCompleteness:
    """Per-scan-step completeness (B4), keyed by `ScanStep` so the checkmark rendering, the export
    metadata, and the exit-code logic all agree on what actually happened during a scan.

    A step absent from `by_step` is treated as ok - see ScanStep for which steps report a status
    and why the rest cannot.
    """

    by_step: dict[ScanStep, DataSourceStatus] = field(default_factory=dict)

    diagnostics: dict[ScanStep, FetchDiagnostics] = field(default_factory=dict)
    """Why each degraded step degraded, and the quota its source reported while it ran. Optional:
    a step that reports a status but no diagnostics is the old behaviour, not an error."""

    def status_for(self, step: ScanStep) -> DataSourceStatus:
        return self.by_step.get(step, DataSourceStatus.OK)

    def diagnostics_for(self, step: ScanStep) -> FetchDiagnostics:
        return self.diagnostics.get(step, FetchDiagnostics())

    @property
    def budgets(self) -> tuple[RateLimitBudget, ...]:
        """Every metered resource this scan touched, tightest reading per resource."""
        return merge_diagnostics(self.diagnostics.values()).budgets

    @property
    def overall(self) -> DataSourceStatus:
        """Worst status across every tracked step, in the order a user should care about it.

        Deliberately not `combine_statuses`: this answers "is the whole report degraded?", where
        one failed source taints the result. `combine_statuses` answers "did this one source
        deliver?", where a mix of success and failure is PARTIAL rather than the worse of the two.
        """
        statuses = set(self.by_step.values())
        for candidate in (DataSourceStatus.RATE_LIMITED, DataSourceStatus.UNREACHABLE, DataSourceStatus.PARTIAL):
            if candidate in statuses:
                return candidate
        return DataSourceStatus.OK

    @property
    def degraded_steps(self) -> dict[ScanStep, DataSourceStatus]:
        """Only the steps that didn't come back ok - what a warning message should list."""
        return {step: status for step, status in self.by_step.items() if status != DataSourceStatus.OK}


# Domain-specific Exceptions


class UnsupportedProjectType(Exception):
    pass


class UnsupportedPackageRegistry(Exception):
    pass


class UnsupportedRepositoryProvider(Exception):
    pass


class UnknownCommandException(Exception):
    pass


class UnknownUserInterfaceType(Exception):
    pass


class NoPackageVersionsFound(Exception):
    pass


class PackageNotInstalled(Exception):
    pass


_PURL_TYPE: dict[str, str] = {
    "NPM": "npm",
    "PYPI": "pypi",
}


# Leading distribution name in a dependency specifier (stops at version operators, the extras
# bracket, environment markers, whitespace).
_DIST_NAME_RE = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?)")


def normalize_dist_name(spec: str) -> str:
    """Extract and normalise a distribution name from a dependency specifier.

    Strips version operators, extras, environment markers and whitespace, then applies PyPA name
    normalization (lowercase; collapse runs of [-_.] to a single '-'). Scoped npm names survive
    intact apart from case, since the pattern doesn't match a leading '@'.

    Examples:
        "urllib3<2.0"             -> "urllib3"
        "requests[security]>=2.0" -> "requests"
        "My_Package"              -> "my-package"
        "@Scope/Pkg"              -> "@scope/pkg"
    """
    spec = spec.strip()
    m = _DIST_NAME_RE.match(spec)
    name = m.group(1) if m else spec
    return re.sub(r"[-_.]+", "-", name).lower()


class NameValueSpecError(ValueError):
    """A malformed or conflicting `name=value` CLI spec.

    Carries the offending spec and package so a front door can render its own wording without
    parsing the message back out of the string.
    """

    def __init__(self, message: str, *, value: str | None = None, package: str | None = None):
        super().__init__(message)
        self.value = value
        self.package = package


def parse_name_value_specs[T](
    raw: Iterable[str] | None,
    *,
    separator: str,
    flag: str,
    value_parser: Callable[[str], T],
) -> tuple[tuple[str, T], ...]:
    """Parse repeatable `name<separator>value` CLI specs into normalised (name, value) pairs.

    One parser for `--override pkg==version` and `--strategy-override pkg=tier`, which had
    diverged: only the latter normalised names, so the same spelling resolved to different
    packages depending on which flag you used.

    Args:
        raw: The raw option values, or None when the option was never given.
        separator: What splits the name from the value ("==" or "=").
        flag: The option name, used in error messages.
        value_parser: Turns the value half into its final type; may raise ValueError.

    Returns:
        (canonical_name, parsed_value) pairs, deduplicated, in first-seen order.

    Raises:
        NameValueSpecError: On a malformed spec, or the same package given two conflicting values.
        ValueError: Whatever `value_parser` raises for a value it rejects.
    """
    parsed: dict[str, T] = {}
    for entry in raw or []:
        name, found, value_raw = entry.partition(separator)
        name = name.strip()
        value_raw = value_raw.strip()
        if not found or not name or not value_raw:
            raise NameValueSpecError(f"Invalid {flag} value '{entry}'; expected package{separator}value", value=entry)
        canonical = normalize_dist_name(name)
        value = value_parser(value_raw)
        if canonical in parsed and parsed[canonical] != value:
            raise NameValueSpecError(f"Conflicting {flag} values for '{canonical}'", package=canonical)
        parsed[canonical] = value
    return tuple(parsed.items())


def build_purl(registry: "ProjectPackagesRegistry", name: str, version: str) -> str:
    """
    Build a Package URL (PURL) string per the PURL specification (ECMA-386).

    Examples:
        build_purl(ProjectPackagesRegistry.PYPI, "requests", "2.25.1")
        -> "pkg:pypi/requests@2.25.1"

        build_purl(ProjectPackagesRegistry.NPM, "@babel/core", "7.0.0")
        -> "pkg:npm/%40babel%2Fcore@7.0.0"

    Args:
        registry: The package registry enum value.
        name: The canonical package name (may include npm scope like "@scope/pkg").
        version: The resolved package version string.

    Returns:
        A PURL string in the form "pkg:{type}/{encoded_name}@{version}".
    """
    purl_type = _PURL_TYPE[registry.value]
    # Per PURL spec the name component must be percent-encoded.
    # quote() with safe="" encodes "@" and "/" which appear in npm scoped packages.
    encoded_name = quote(name, safe="")
    return f"pkg:{purl_type}/{encoded_name}@{version}"


def parse_spdx_expression(expr: str | None) -> list[str] | None:
    """
    Parse an SPDX license expression into individual license identifiers.

    Splits on AND/OR boolean operators. Preserves WITH clauses (license exceptions)
    as a single token. Filters out NOASSERTION tokens.

    Examples:
        parse_spdx_expression("Apache-2.0")
        -> ["Apache-2.0"]

        parse_spdx_expression("Apache-2.0 AND BSD-2-Clause")
        -> ["Apache-2.0", "BSD-2-Clause"]

        parse_spdx_expression("MIT OR Apache-2.0")
        -> ["MIT", "Apache-2.0"]

        parse_spdx_expression("GPL-2.0-only WITH Classpath-exception-2.0")
        -> ["GPL-2.0-only WITH Classpath-exception-2.0"]

        parse_spdx_expression("Apache-2.0 AND NOASSERTION")
        -> ["Apache-2.0"]
    """
    if not expr:
        return None

    tokens = re.split(r"\s+(?:AND|OR)\s+", expr)
    licenses = [token.strip().strip("()") for token in tokens]
    licenses = [lic for lic in licenses if lic and lic != "NOASSERTION"]

    return licenses if licenses else None


def get_version():
    """
    Get OSS IQ version
    """
    try:
        return importlib.metadata.version("ossiq")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"
