"""Progress events a scan emits, as callbacks the caller passes in."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from ossiq.domain.diagnostics import DataSourceStatus, FetchDiagnostics, ScanStep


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


@dataclass(frozen=True)
class ScanProgress:
    """The events a scan emits, one callback each: a step starting and a step finishing.
    Every callback defaults to a no-op, so a caller passes only the ones it wants. Not every step
    reports an outcome; see `ScanStep` for which ones do.
    """

    # field(default=...) rather than a bare function: CodeQL reads a function assigned in a class body as a
    # method and flags every `progress.on_step_start(step)` call for passing too many arguments.
    on_step_start: Callable[[ScanStep], None] = field(default=ignore_step_start)
    on_step_done: StepOutcome = field(default=ignore_step_done)
