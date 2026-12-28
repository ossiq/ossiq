"""What an upgrade run needs from its caller."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from ossiq.domain.update_plan import UpdatePlan
from ossiq.service.project.models import ScanResult
from ossiq.service.update.models import PlanOptions
from ossiq.service.upgrade.preview import ChangelogFetcher
from ossiq.settings import Settings
from ossiq.sources.project_sources import ProjectSources

Planned = tuple[ProjectSources, ScanResult, UpdatePlan]


@dataclass(frozen=True)
class UpgradeEnv:
    """What the engine needs from its caller; planning is injected so only the console shows scan progress."""

    settings: Settings
    plan: Callable[[PlanOptions], Planned]
    on_line: Callable[[str], None] | None = None
    """Receives a line as an install starts, the test command line, and its output when it fails."""
    live: bool = False
    """`--verbose`: send the test command's output as it arrives."""
    fetch_changelog: ChangelogFetcher | None = None
    """Looks up changelogs; None leaves them out of previews and makes `changelog` show nothing."""
