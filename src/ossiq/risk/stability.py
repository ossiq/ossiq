"""
The issue / pull-request flow series in changelog IQ's verdict.

The server measures repository stability (commit gaps and engagement flow); these are the types its
answer is read back into.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class EngagementBucket:
    """One ~30-day slice of issue / pull-request flow. `index` 0 is the oldest bucket in the window.

    `*_closed` counts items that closed *in* this bucket regardless of when they opened - the
    cohort-matched denominator that arXiv:2508.01358's cumulative totals lacked. A pull request
    counts as outflow when it closes, merged or not: rejecting a PR is the maintainer responding,
    and counting only merges made every project with a high bar for contributions read as
    unresponsive.
    """

    index: int
    issues_opened: int
    issues_closed: int
    prs_opened: int
    prs_closed: int


@dataclass(frozen=True)
class EngagementSeries:
    """Bucketed engagement flow plus the flow-trend verdict fitted over it. `buckets` is persisted
    raw so the trend can be re-fitted offline, the same rule the gap fields follow."""

    buckets: list[EngagementBucket]
    flow_trend: str | None
