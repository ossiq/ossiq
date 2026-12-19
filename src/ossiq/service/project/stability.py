"""
Reads changelog IQ's repository stability and maintenance verdicts into the scan's records.

Neither stability nor maintenance composes: "at least one dependency is unmaintained" is not a
probability, so there is deliberately no project-level index. The project view reports counts,
including how many packages could not be assessed at all.
"""

import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from ossiq.risk.maintenance import (
    MAINTENANCE_THRESHOLD,
    NOT_MAINTAINED,
    STATES,
    DeprecationEvidence,
    DeprecationSignal,
    MaintenanceAssessment,
    MaintenanceState,
)
from ossiq.risk.stability import EngagementBucket, EngagementSeries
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
    "populate_stability",
    "remote_maintenance",
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RepositoryStability:
    """Repository stability signals for one package's upstream repository.

    The commit-gap fields drive the validated `has_stopped` dormancy test; the engagement trends
    are directional inputs to the maintenance-state model. Neither is a score.
    """

    gap_cv: float | None = None
    """Coefficient of variation of inter-commit gaps from the last 100 commits - volume-free,
    unlike a weekly-bucket CV. None below the server's minimum number of gaps."""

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


@dataclass(frozen=True)
class RemoteMaintenance:
    """One package's maintenance verdict as changelog IQ measured it, already validated."""

    stability: RepositoryStability | None
    """None when the server could not measure a repository or found no non-bot commit."""

    deprecation: DeprecationEvidence
    """Every marker the server found, including the README and pinned issues this machine never reads."""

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
    """Rebuild changelog IQ's `/maintenance` answer into the scan's dataclasses.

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
    now: datetime | None = None,
    *,
    cve_data_unavailable: bool = False,
    remote: Mapping[str, RemoteMaintenance] | None = None,
) -> ProjectStability:
    """Assign `record.stability`, `record.maintenance` and `record.triage` on every record.

    `remote` is changelog IQ's verdict by canonical package name, the only source of `stability` and
    `maintenance`. A record it does not cover (a transitive dependency, or one the server could not answer
    for) stays unknown, which is never the same as healthy or unmaintained.

    `cve_data_unavailable` (N1): this scan's vulnerabilities fetch was itself degraded, so an
    empty `record.cve` cannot be read as "checked, found nothing" - forwarded to every triage()
    call so its reason text does not claim a confidence the scan does not have.
    """

    by_package: dict[str, MaintenanceAssessment | None] = {}

    for record in records:
        verdict = remote.get(record.package_name) if remote else None
        record.stability = verdict.stability if verdict else None
        record.maintenance = verdict.maintenance if verdict else None

        if record.repository is not None:
            record.days_since_push = age_days_from_iso(record.repository.pushed_at, now=now)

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
