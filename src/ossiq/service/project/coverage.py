"""Which packages changelog IQ could say nothing about, and why.

A package it cannot read is unmeasured, not unhealthy, but that must not be silent: `ScanRecord.stability`,
`.maintenance` and `.triage` all come back None whether the package has no repository, sits on a host the
server cannot read, or could not be fetched. This module is where those are told apart, once, so every surface
can name the packages behind `ProjectStability.unknown_packages`.
"""

from collections import defaultdict
from collections.abc import Iterable
from typing import TYPE_CHECKING

from ossiq.domain.diagnostics import SignalCoverage
from ossiq.domain.repository import RepositoryStatus

if TYPE_CHECKING:
    from ossiq.service.project import models

UNREAD_COVERAGE = {
    RepositoryStatus.NO_REPOSITORY: SignalCoverage.NO_REPOSITORY,
    RepositoryStatus.UNSUPPORTED_HOST: SignalCoverage.UNSUPPORTED_HOST,
    RepositoryStatus.UNAVAILABLE: SignalCoverage.REPOSITORY_UNAVAILABLE,
}


def classify_signal_coverage(
    status: RepositoryStatus | None,
    *,
    commits_expected: bool = False,
    has_commits: bool = False,
    withheld: bool = False,
) -> SignalCoverage:
    """Say whether this package's upstream signals were readable, and if not, what stopped it.

    `commits_expected` exists rather than being inferred from a missing commit sample, because a flag the
    user set (`--no-stability`) is not a gap in the data.

    Args:
        status: What changelog IQ said about the repository, None when it gave no answer.
        commits_expected: Whether a maintenance verdict was asked for this package at all - true only for
            a direct dependency on a scan that reads verdicts.
        has_commits: Whether that verdict came with commit statistics.
        withheld: Whether nothing was asked, because the name is kept private.

    Returns:
        The coverage state, FULL when nothing was missing.
    """
    if withheld:
        return SignalCoverage.WITHHELD
    if status is not RepositoryStatus.FOUND:
        return UNREAD_COVERAGE.get(status, SignalCoverage.REPOSITORY_UNAVAILABLE)
    if commits_expected and not has_commits:
        return SignalCoverage.ACTIVITY_UNAVAILABLE
    return SignalCoverage.FULL


def coverage_gaps(records: Iterable["models.ScanRecord"]) -> dict[SignalCoverage, list[str]]:
    """Group the packages that contributed no upstream signal by what stopped them.

    Args:
        records: The scan records to summarise; FULL records are left out entirely.

    Returns:
        Display names per state, deduplicated and sorted. States with no packages are absent, so
        an empty mapping means every package was covered.
    """
    grouped: dict[SignalCoverage, set[str]] = defaultdict(set)
    for record in records:
        if record.signal_coverage != SignalCoverage.FULL:
            grouped[record.signal_coverage].add(record.display_name)
    return {state: sorted(names) for state, names in grouped.items()}
