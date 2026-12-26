"""What a scan could and could not fetch: statuses, rate limits and signal coverage."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum


class SignalCoverage(StrEnum):
    """Whether a package's upstream-activity signals could be read at all, and if not, why.

    A package changelog IQ cannot read is unmeasured rather than unhealthy - a distinction a bare
    `stability is None` cannot carry, which is why a scan could report "7 unassessed" without being able
    to name one of the seven.
    """

    FULL = "full"
    NO_REPOSITORY = "no_repository"
    """The registry declared no source repository for this package."""

    UNSUPPORTED_HOST = "unsupported_host"
    """A repository on a host changelog IQ cannot read."""

    REPOSITORY_UNAVAILABLE = "repository_unavailable"
    """A repository that could not be read (renamed, private, deleted, or the host was down), or no answer
    came back about it."""

    WITHHELD = "withheld"
    """Nothing was asked: the project keeps the name off changelog IQ."""

    ACTIVITY_UNAVAILABLE = "activity_unavailable"
    """The repository answered, but its commit history did not, so the package has metadata and
    no maintenance assessment. Only reachable for a direct dependency: the commit, README and
    engagement channels are fetched for those alone, so a transitive package missing them is out
    of scope rather than degraded."""


class ScanStep(StrEnum):
    """The stages a project scan moves through, and the keys its completeness is reported under.

    One definition shared by the pipeline that emits the events (`service.project.scan`), the
    stepper that draws them (`ui.system.SCAN_STEPS` supplies the labels and which steps share a row), and
    `DataCompleteness.by_step`. They used to be magic strings duplicated across all three.

    Only PACKAGES, REPOSITORIES, MAINTENANCE, VULNERABILITIES and EPSS report a DataSourceStatus.
    MAINTENANCE is changelog IQ's verdicts and exists only in a scan that asks for them (not
    --no-stability or --cutoff-date):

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
    """Whether an external data source (OSV, changelog IQ, ...) actually delivered data for this scan.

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


def combine_statuses(statuses: Iterable[DataSourceStatus]) -> DataSourceStatus:
    """Merge several fetches' outcomes into one status for the source they came from.

    A mix of success and failure is PARTIAL rather than the worse of the two: one failed request
    out of four does not mean the source was unreachable. RATE_LIMITED wins outright, because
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
