"""
Computes repository stability and maintenance state across the dependency graph.

Neither stability nor maintenance composes: "at least one dependency is unmaintained" is not a
probability, so there is deliberately no project-level index. The project view reports counts,
including how many packages could not be assessed at all.
"""

import logging
import statistics
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from ossiq.risk.maintenance import (
    MAINTENANCE_THRESHOLD,
    NOT_MAINTAINED,
    STATES,
    DeprecationEvidence,
    DeprecationSignal,
    MaintenanceAssessment,
    MaintenanceState,
    assess_maintenance,
    gated_observations,
    push_age_bucket,
    release_age_bucket,
)
from ossiq.risk.stability import (
    ENGAGEMENT_BUCKET_DAYS,
    MIN_GAPS,
    RESPONSIVENESS_WINDOW_DAYS,
    SECONDS_PER_DAY,
    EngagementBucket,
    EngagementSeries,
    commit_gaps,
    commit_timestamps,
    flow_ratios,
    flow_trend,
    gap_dispersion,
    has_stopped,
    is_bot_author,
    silence_survival,
)
from ossiq.risk.triage import TriageResult, triage
from ossiq.timeutil import age_days_from_iso

if TYPE_CHECKING:  # annotations only; a real import would close a cycle with models
    from ossiq.service.project import models

__all__ = (
    "MaintenanceAssessment",
    "ProjectStability",
    "RemoteMaintenance",
    "RepositoryStability",
    "TriageResult",
    "engagement_series",
    "populate_stability",
    "remote_maintenance",
    "repository_stability",
)

logger = logging.getLogger(__name__)


def iso_epoch(value: str | None) -> float | None:
    """Epoch seconds for a GraphQL ISO-8601 timestamp, or None."""
    return datetime.fromisoformat(value).timestamp() if value else None


def engagement_series(activity: Mapping, boundary: float) -> EngagementSeries:
    """Reduce one repo's raw GraphQL activity payload to ~30-day flow buckets and a trend verdict.

    `boundary` is epoch seconds (now, or the scan's cutoff). Bots are filtered before counting.
    Items are bucketed by *opened* date; closes land in the bucket they closed in, regardless of
    when they opened - the cohort-matched denominator arXiv:2508.01358's cumulative totals
    lacked. Pull requests are counted by `closedAt`, which GitHub sets on a merge too, so a
    merged and a rejected PR both count as the maintainer responding. Bucket index 0 is the
    oldest in the window.
    """

    bucket_count = RESPONSIVENESS_WINDOW_DAYS // ENGAGEMENT_BUCKET_DAYS
    bucket_seconds = ENGAGEMENT_BUCKET_DAYS * SECONDS_PER_DAY

    def bucket_of(epoch: float | None) -> int | None:
        if epoch is None:
            return None
        offset = boundary - epoch
        if offset < 0 or offset >= bucket_count * bucket_seconds:
            return None
        return bucket_count - 1 - int(offset // bucket_seconds)

    issues_opened = [0] * bucket_count
    issues_closed = [0] * bucket_count
    prs_opened = [0] * bucket_count
    prs_closed = [0] * bucket_count

    def tally(nodes: Iterable[Mapping], opened: list[int], done: list[int], done_field: str) -> None:
        for node in nodes:
            if is_bot_author(node.get("author")):
                continue
            opened_bucket = bucket_of(iso_epoch(node.get("createdAt")))
            if opened_bucket is not None:
                opened[opened_bucket] += 1
            done_bucket = bucket_of(iso_epoch(node.get(done_field)))
            if done_bucket is not None:
                done[done_bucket] += 1

    tally(activity.get("issues") or [], issues_opened, issues_closed, "closedAt")
    tally(activity.get("pulls") or [], prs_opened, prs_closed, "closedAt")

    buckets = [
        EngagementBucket(
            index=index,
            issues_opened=issues_opened[index],
            issues_closed=issues_closed[index],
            prs_opened=prs_opened[index],
            prs_closed=prs_closed[index],
        )
        for index in range(bucket_count)
    ]
    ratios = flow_ratios([(b.issues_opened + b.prs_opened, b.issues_closed + b.prs_closed) for b in buckets])
    return EngagementSeries(buckets, flow_trend(ratios))


@dataclass(frozen=True)
class RepositoryStability:
    """Repository stability signals for one package's upstream repository.

    The commit-gap fields drive the validated `has_stopped` dormancy test; the engagement trends
    are directional inputs to the maintenance-state model. Neither is a score.
    """

    gap_cv: float | None = None
    """Coefficient of variation of inter-commit gaps from the last 100 commits - volume-free,
    unlike a weekly-bucket CV. None below MIN_GAPS gaps."""

    median_gap_days: float | None = None
    """Median inter-commit gap, in days, from the sampled commits."""

    silence_days: float | None = None
    """Days since the most recent sampled commit."""

    silence_p: float | None = None
    """Empirical probability, from this repo's own gap history, of a silence this long."""

    commits_sampled: int = 0
    """Non-bot commits that entered the gap measurement."""

    span_days: float | None = None
    """Time span, in days, covered by the sampled commits."""

    flow_trend: str | None = None
    """Direction of the issue / PR flow ratio over the engagement window: `improving` / `stable`
    / `declining`. None without a GraphQL activity sample or too few active buckets."""

    engagement: EngagementSeries | None = None
    """Raw ~30-day flow buckets behind flow_trend, for offline recalibration."""


@dataclass(frozen=True)
class ProjectStability:
    """Project-wide maintenance counts. There is no project index - maintenance does not compose."""

    scored_packages: int
    """Distinct packages with a maintenance assessment."""

    unmaintained_packages: int
    """Assessed packages whose most probable state is `abandoned` or `deprecated`."""

    deprecated_packages: int
    """Assessed packages whose most probable state is `deprecated`."""

    unknown_packages: int
    """Packages with no assessment: no repository, no deprecation evidence, nothing to go on."""


def repository_stability(
    commits: list[dict], now: datetime | None, activity: Mapping | None = None
) -> RepositoryStability | None:
    """Build the stability record from a repository's last 100 commits and activity sample.

    None when no non-bot commit was sampled at all - a repo that doesn't exist, is private, or
    was rate-limited. Any repository with at least one sampled commit gets a record;
    `commits_sampled` / `span_days` populate even without enough gaps for `gap_cv`, and the
    engagement trends populate only when `activity` is present.
    """

    boundary = (now or datetime.now(tz=UTC)).timestamp()
    timestamps = commit_timestamps(commits)
    if not timestamps:
        return None

    gaps = commit_gaps(timestamps)
    silence_days = (boundary - max(timestamps)) / SECONDS_PER_DAY
    engagement = engagement_series(activity, boundary) if activity else None

    return RepositoryStability(
        gap_cv=gap_dispersion(gaps) if len(gaps) >= MIN_GAPS else None,
        median_gap_days=statistics.median(gaps) if gaps else None,
        silence_days=silence_days,
        silence_p=silence_survival(gaps, silence_days),
        commits_sampled=len(timestamps),
        span_days=(max(timestamps) - min(timestamps)) / SECONDS_PER_DAY,
        flow_trend=engagement.flow_trend if engagement else None,
        engagement=engagement,
    )


def maintenance_observations(
    stability: RepositoryStability | None,
    deprecation: DeprecationEvidence | None,
    days_since_push: int | None,
    latest_release_age_days: int | None,
) -> dict[str, object]:
    """The observation dict for one package, before None values are dropped by the model.

    A `"none"` deprecation strength on its own is not enough to assess a package: a repository we
    never measured and found no markers on stays unknown rather than pinned to the prior. The
    other gates live in `gated_observations`, shared with the calibration harness. Takes values,
    not a `ScanRecord`, so the changelog IQ server composes the same verdict from the same code.

    Args:
        stability: The repository's commit-rhythm record, None when it could not be measured.
        deprecation: Every deprecation marker found for the package, None when none were collected.
        days_since_push: Days since the repository's last push, None when unknown.
        latest_release_age_days: Days since the registry's latest release, None when unknown.

    Returns:
        Observation name to value, with None for an observation that is unknown or gated off.
    """

    strength = deprecation.strength if deprecation is not None and deprecation.signals else None
    stopped = has_stopped(stability.silence_p, stability.silence_days) if stability is not None else None
    return gated_observations(
        deprecation_strength=strength,
        has_stopped=stopped,
        push_age=push_age_bucket(days_since_push),
        flow_trend=stability.flow_trend if stability is not None else None,
        release_age=release_age_bucket(latest_release_age_days),
    )


@dataclass(frozen=True)
class RemoteMaintenance:
    """One package's maintenance verdict as changelog IQ measured it, already validated."""

    stability: RepositoryStability | None
    """None when the server found no repository on GitHub or no non-bot commit."""

    deprecation: DeprecationEvidence
    """Every marker the server found, including the README and pinned issues this machine never fetched."""

    maintenance: MaintenanceAssessment | None
    """None when the server had no observation to assess."""


def whole_number(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"expected an integer, got {value!r}")
    return value


def optional_float(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"expected a number, got {value!r}")
    return float(value)


def probability(value: object) -> float:
    number = optional_float(value)
    if number is None or not 0.0 <= number <= 1.0:
        raise ValueError(f"expected a probability, got {value!r}")
    return number


def optional_text(value: object) -> str | None:
    if value is not None and not isinstance(value, str):
        raise TypeError(f"expected text, got {value!r}")
    return value


def mapping_of(value: object) -> Mapping:
    if not isinstance(value, Mapping):
        raise TypeError(f"expected an object, got {value!r}")
    return value


def engagement_from_payload(data: Mapping) -> EngagementSeries:
    buckets = [
        EngagementBucket(
            index=whole_number(bucket["index"]),
            issues_opened=whole_number(bucket["issues_opened"]),
            issues_closed=whole_number(bucket["issues_closed"]),
            prs_opened=whole_number(bucket["prs_opened"]),
            prs_closed=whole_number(bucket["prs_closed"]),
        )
        for bucket in (mapping_of(item) for item in data["buckets"])
    ]
    return EngagementSeries(buckets, optional_text(data.get("flow_trend")))


def stability_from_payload(data: Mapping) -> RepositoryStability:
    engagement = data.get("engagement")
    return RepositoryStability(
        gap_cv=optional_float(data.get("gap_cv")),
        median_gap_days=optional_float(data.get("median_gap_days")),
        silence_days=optional_float(data.get("silence_days")),
        silence_p=optional_float(data.get("silence_p")),
        commits_sampled=whole_number(data.get("commits_sampled", 0)),
        span_days=optional_float(data.get("span_days")),
        flow_trend=optional_text(data.get("flow_trend")),
        engagement=engagement_from_payload(mapping_of(engagement)) if engagement is not None else None,
    )


def assessment_from_payload(data: Mapping) -> MaintenanceAssessment:
    state = data["state"]
    if state not in STATES:
        raise ValueError(f"unknown maintenance state {state!r}")
    posterior = {key: probability(value) for key, value in mapping_of(data["posterior"]).items()}
    if not posterior or not set(posterior) <= set(STATES):
        raise ValueError(f"unknown posterior states {sorted(posterior)}")
    return MaintenanceAssessment(
        posterior=posterior,
        state=state,
        p_not_maintained=probability(data["p_not_maintained"]),
        observations=dict(mapping_of(data.get("observations") or {})),
    )


def remote_maintenance(payload: Mapping) -> RemoteMaintenance | None:
    """Rebuild changelog IQ's `/maintenance` answer into the dataclasses a local scan would have built.

    This is the trust boundary for the server's JSON: the state and the posterior's keys must be known
    states, probabilities must lie in [0, 1] and deprecation signals must be known ones. Unknown keys
    are ignored so a newer server stays readable. `signals` travels as a sorted list because a frozenset
    is not JSON, and is turned back into one here.

    Args:
        payload: The decoded body of a 200 answer.

    Returns:
        The verdict, or None when anything in it is malformed: the package then stays unmeasured.
    """
    try:
        stability = payload.get("stability")
        assessment = payload.get("maintenance")
        deprecation = mapping_of(payload["deprecation"])
        return RemoteMaintenance(
            stability=stability_from_payload(mapping_of(stability)) if stability is not None else None,
            deprecation=DeprecationEvidence(
                frozenset(DeprecationSignal(signal) for signal in deprecation["signals"]),
                optional_text(deprecation.get("successor")),
            ),
            maintenance=assessment_from_payload(mapping_of(assessment)) if assessment is not None else None,
        )
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        logger.debug("Ignoring a malformed maintenance verdict from changelog IQ: %r", exc)
        return None


def populate_stability(
    records: Iterable["models.ScanRecord"],
    commits: Mapping[str, list[dict]],
    now: datetime | None = None,
    activity: Mapping[str, dict] | None = None,
    *,
    cve_data_unavailable: bool = False,
    remote: Mapping[str, RemoteMaintenance] | None = None,
) -> ProjectStability:
    """Assign `record.stability`, `record.maintenance` and `record.triage` on every record.

    `commits` and `activity` are keyed by repository URL, so packages sharing a monorepo are
    measured once and the result reused. `activity` is empty when the responsiveness channel is
    disabled (no token / --no-stability-responsiveness).

    `remote` is changelog IQ's verdict by canonical package name. A record it covers takes
    `stability` and `maintenance` from it as measured; every other record, transitive ones and direct
    ones the server could not answer for, is assessed here from whatever this machine has.

    `cve_data_unavailable` (N1): this scan's vulnerabilities fetch was itself degraded, so an
    empty `record.cve` cannot be read as "checked, found nothing" - forwarded to every triage()
    call so its reason text does not claim a confidence the scan does not have.
    """

    by_url: dict[str, RepositoryStability | None] = {}
    by_package: dict[str, MaintenanceAssessment | None] = {}

    for record in records:
        verdict = remote.get(record.package_name) if remote else None
        url = record.repo_url or ""
        repo_commits = commits.get(url)
        if verdict is not None:
            record.stability = verdict.stability
        elif repo_commits:
            if url not in by_url:
                repo_activity = activity.get(url) if activity else None
                by_url[url] = repository_stability(repo_commits, now, repo_activity)
            record.stability = by_url[url]

        if record.repository is not None:
            record.days_since_push = age_days_from_iso(record.repository.pushed_at, now=now)

        if verdict is not None:
            record.maintenance = verdict.maintenance
        else:
            record.maintenance = assess_maintenance(
                maintenance_observations(
                    record.stability, record.deprecation, record.days_since_push, record.latest_release_age_days
                )
            )
        unstable = None
        if record.maintenance is not None:
            unstable = record.maintenance.p_not_maintained >= MAINTENANCE_THRESHOLD
        record.triage = triage(record.cve, unstable, cve_data_unavailable=cve_data_unavailable)

        if record.maintenance is not None or record.package_name not in by_package:
            by_package[record.package_name] = record.maintenance

    scored = [assessment for assessment in by_package.values() if assessment is not None]
    return ProjectStability(
        scored_packages=len(scored),
        unmaintained_packages=sum(1 for assessment in scored if assessment.state in NOT_MAINTAINED),
        deprecated_packages=sum(1 for assessment in scored if assessment.state == MaintenanceState.DEPRECATED),
        unknown_packages=len(by_package) - len(scored),
    )
