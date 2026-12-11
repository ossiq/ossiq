"""Progress events a scan emits, as callbacks the caller passes in."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from ossiq.domain.common import DataSourceStatus, FetchDiagnostics, RateLimitBudget, ScanStep


def ignore_step_start(step: ScanStep) -> None:
    """Default `ScanProgress.on_step_start`: a caller that wants no progress passes nothing."""


class StepOutcome(Protocol):
    """What a step reports when it finishes: its outcome and, optionally, why.
    A protocol rather than a plain `Callable`, so `diagnostics` stays optional and a caller that only
    cares whether the step succeeded still writes a two-argument callback.
    """

    def __call__(
        self, step: ScanStep, status: DataSourceStatus, diagnostics: FetchDiagnostics | None = None
    ) -> None: ...


def ignore_step_done(step: ScanStep, status: DataSourceStatus, diagnostics: FetchDiagnostics | None = None) -> None:
    """Default `ScanProgress.on_step_done`: a caller that wants no progress passes nothing."""


def ignore_budget(budgets: tuple[RateLimitBudget, ...]) -> None:
    """Default `ScanProgress.on_budget`: a caller that wants no progress passes nothing."""


@dataclass(frozen=True)
class ScanProgress:
    """The events a scan emits, one callback each: a step starting, a step finishing, a quota reading.
    Every callback defaults to a no-op, so a caller passes only the ones it wants. Not every step
    reports an outcome; see `ScanStep` for which ones do.
    """

    # field(default=...) rather than a bare function: CodeQL reads a function assigned in a class body as a
    # method and flags every `progress.on_step_start(step)` call for passing too many arguments.
    on_step_start: Callable[[ScanStep], None] = field(default=ignore_step_start)
    on_step_done: StepOutcome = field(default=ignore_step_done)
    on_budget: Callable[[tuple[RateLimitBudget, ...]], None] = field(default=ignore_budget)
    """A quota reading, forecast against what the scan still needs. Emitted before the fetches that
    spend it, so a doomed run can say so up front instead of after minutes of retries. The scan
    reports the numbers; whether they are worth showing is the renderer's call."""
