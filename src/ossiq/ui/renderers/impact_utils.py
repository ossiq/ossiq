"""Shared Rich-rendering utilities for transitive impact display."""

from collections.abc import Sequence
from datetime import UTC, datetime

from rich.table import Table

from ossiq.domain.common import RegistryStatus
from ossiq.domain.holds import CutoffHeldFix, RejectionDetail
from ossiq.domain.provenance import SourceLevel, TrustTier
from ossiq.domain.update_plan import ImpactKind, TransitiveImpact
from ossiq.domain.version import (
    VERSION_DIFF_BUILD,
    VERSION_DIFF_MAJOR,
    VERSION_DIFF_MINOR,
    VERSION_DIFF_PATCH,
    VERSION_DIFF_PRERELEASE,
    VERSION_LATEST,
    VersionsDifference,
)
from ossiq.messages import HELP_CUTOFF_HELD_FIX, HELP_CUTOFF_HELD_FIX_HEADER, HELP_CUTOFF_HELD_FIX_HINT
from ossiq.risk.maintenance import NOT_MAINTAINED, MaintenanceState
from ossiq.risk.triage import ACTION_EVICT, ACTION_PATCH, ACTION_REFACTOR, ACTION_RETAIN, TriageResult
from ossiq.service.project.cutoff_fixes import exemption_command
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.next_action import (
    CHECK_FOR_THE_FIX,
    CHECK_RELEASE_NOTES,
    CONSIDER_ALTERNATIVE,
    CONSTRAINED_CHECK_NEWER,
    FIND_ALTERNATIVE,
    HELD,
    REVIEW_PROVENANCE,
    UPDATE_IMMEDIATELY,
    WAIT_FOR_COOLDOWN,
    WITHHELD_BY_STRATEGY,
    next_action_label,
)
from ossiq.timeutil import format_time_days

REGISTRY_STATUS_BADGES: dict[RegistryStatus, str] = {
    RegistryStatus.QUARANTINED: " [bold red][QUARANTINED][/]",
    RegistryStatus.ARCHIVED: " [bold yellow][ARCHIVED][/]",
    RegistryStatus.DEPRECATED: " [bold yellow][DEPRECATED][/]",
}


def registry_status_badge(status: RegistryStatus | None) -> str:
    """Inline badge for a registry verdict that retires or flags a package; empty when none does."""
    if status is None:
        return ""
    return REGISTRY_STATUS_BADGES.get(status, "")


def format_status_badge(record: ScanRecord) -> str:
    """Inline lifecycle badge for the installed version; empty string when nothing is flagged.

    The registry's verdict on the whole package outranks a single deprecated release, which is
    what `is_installed_deprecated` alone can mean.
    """
    if record.is_installed_package_unpublished:
        return " [bold red][UNPUBLISHED][/]"
    if record.is_installed_yanked:
        return " [bold red][YANKED][/]"
    registry_badge = registry_status_badge(record.registry_status)
    if registry_badge:
        return registry_badge
    if record.is_installed_deprecated:
        return " [bold yellow][DEPRECATED][/]"
    if record.is_installed_prerelease:
        return " [yellow][pre][/]"
    return ""


def format_probability(value: float | None) -> str:
    """Percentage rendering for a probability channel; em dash when unknown."""
    if value is None:
        return "[dim]—[/dim]"
    return f"{value * 100:.1f}%"


TRIAGE_STYLE: dict[str, str] = {
    ACTION_EVICT: "bold red",
    ACTION_PATCH: "bold yellow",
    ACTION_REFACTOR: "yellow",
    ACTION_RETAIN: "green",
}


def format_triage(result: TriageResult | None) -> str:
    """Triage action cell, styled by urgency; em dash when triage has not run."""
    if result is None:
        return "[dim]—[/dim]"
    style = TRIAGE_STYLE.get(result.action, "default")
    return f"[{style}]{result.action}[/]"


def format_cutoff(cutoff: datetime) -> str:
    """Format a package manager's release cutoff to the minute, in UTC.

    A relative cutoff ("7 days") resolves to an arbitrary instant mid-day, so a bare date would
    misreport which side of it a same-day release falls on.
    """
    return cutoff.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def cutoff_fix_lines(
    fixes: Sequence[CutoffHeldFix], project_path: str, update_strategy: str | None = None
) -> list[str]:
    """The block that closes a report holding CVE fixes the release cutoff refuses: which, then one command.

    Plain text with no markup, so a caller escapes it before handing it to Rich.

    Args:
        fixes: The held fixes; a package listed twice is shown and exempted once.
        project_path: The scanned project, named in the command.
        update_strategy: The tier the report was made under, carried into the command.

    Returns:
        A header, one line per fix, the explanation and the `ossiq upgrade start --override ...` command,
        or [] when nothing is held.
    """
    by_package = {fix.package_name: fix for fix in fixes}
    if not by_package:
        return []
    first = next(iter(by_package.values()))
    cutoffs = {fix.cutoff for fix in by_package.values()}
    # Per-package cutoffs can differ; a single date is only stated when it is the one that applies to all.
    cutoff = f" ({format_cutoff(first.cutoff)})" if len(cutoffs) == 1 and first.cutoff is not None else ""
    return [
        HELP_CUTOFF_HELD_FIX_HEADER.format(setting=first.enforced_by, cutoff=cutoff),
        *(
            "  "
            + HELP_CUTOFF_HELD_FIX.format(
                package=fix.package_name,
                installed=fix.installed_version,
                version=fix.version,
                fixes=", ".join(fix.fixes),
            )
            for fix in by_package.values()
        ),
        HELP_CUTOFF_HELD_FIX_HINT.format(exception_setting=first.exception_setting),
        "  " + exemption_command(project_path, by_package.values(), update_strategy),
    ]


def format_time_delta(days: int | None, lag_threshold_days: int) -> str:
    """Format time delta with color highlighting."""
    if days is None:
        return "N/A"
    formatted_string = format_time_days(days)
    return f"[bold red]{formatted_string}" if days >= lag_threshold_days else formatted_string


def format_lag_status(vdiff: VersionsDifference) -> str:
    """Format version lag status with color coding."""
    if vdiff.diff_index == VERSION_DIFF_MAJOR:
        return "[red][bold]Major"
    elif vdiff.diff_index == VERSION_DIFF_MINOR:
        return "[yellow][bold]Minor"
    elif vdiff.diff_index == VERSION_DIFF_PATCH:
        return "[bold blue]Patch"
    elif vdiff.diff_index == VERSION_DIFF_PRERELEASE:
        return "[yellow][bold]Prerelease"
    elif vdiff.diff_index == VERSION_DIFF_BUILD:
        return "[bold blue]Build"
    elif vdiff.diff_index == VERSION_LATEST:
        return "[green][bold]Latest"
    else:
        return "[bold]N/A"


def format_state(record: ScanRecord) -> str:
    """Colored maintenance-state cell; em dash when the package was not assessed."""
    maintenance = record.maintenance
    if maintenance is None:
        return "[dim]—[/dim]"
    if maintenance.state in NOT_MAINTAINED:
        style = "bold red"
    elif maintenance.state == MaintenanceState.WINDING_DOWN:
        style = "yellow"
    else:
        style = "green"
    return f"[{style}]{maintenance.state}[/]"


BUILD_PROVENANCE_LABEL: dict[TrustTier, tuple[str, str]] = {
    TrustTier.TRUSTED_PUBLISHER: ("trusted", "green"),
    TrustTier.PROVENANCE: ("attested", "green"),
    # Dim, not a warning colour: most packages publish without provenance today, so colouring "none" would paint
    # the whole table. Only a policy violation turns the cell red.
    TrustTier.NONE: ("none", "dim"),
}
"""Console wording and colour per build tier. Presentation only; the tier names are the contract."""


def build_badge(tier: TrustTier) -> str:
    """`L0` to `L2`: the tier's place on the ladder, weakest first."""
    return f"L{tier.rank}"


def format_build_provenance(record: ScanRecord) -> str:
    """The Bld cell: the installed release's build tier as a badge, red when a build rule rules it out.

    Args:
        record: The package to describe.

    Returns:
        Rich markup such as `L2`, or `✗L0` on a violation; an em dash when the registry could not be read,
        which is not the same as `L0`.
    """
    facts = record.provenance
    if facts is None or facts.build_tier is None:
        return "[dim]—[/dim]"
    badge = build_badge(facts.build_tier)
    if facts.build_violations:
        return f"[bold red]✗{badge}[/]"
    return f"[{BUILD_PROVENANCE_LABEL[facts.build_tier][1]}]{badge}[/]"


SOURCE_LEVEL_LABEL: dict[SourceLevel, tuple[str, str]] = {
    SourceLevel.REVIEWED: ("reviewed", "green"),
    SourceLevel.PROTECTED_HISTORY: ("protected", "green"),
    SourceLevel.VERSION_CONTROLLED: ("vcs", "dim"),
}
"""Console wording and colour per source level. Presentation only; the level names are the contract."""


def source_badge(level: SourceLevel) -> str:
    """`L1` to `L3`: the level's place on the ladder, numbered from 1 because a source we could read is already L1."""
    return f"L{level.rank + 1}"


def format_source_level(record: ScanRecord) -> str:
    """The Src cell: how the repository protects its history as a badge, red when the source rule rules it out.

    Args:
        record: The package to describe.

    Returns:
        Rich markup such as `L2`, or `✗L1` on a violation; an em dash when the repository was not read
        (transitive, or changelog IQ could not say).
    """
    facts = record.provenance
    if facts is None or facts.source_level is None:
        return "[dim]—[/dim]"
    badge = source_badge(facts.source_level)
    if facts.source_violations:
        return f"[bold red]✗{badge}[/]"
    return f"[{SOURCE_LEVEL_LABEL[facts.source_level][1]}]{badge}[/]"


def provenance_legend() -> tuple[str, str]:
    """What each Src and Bld badge stands for, in the console's own words, for the `--full` footer.

    Returns:
        The Src line and the Bld line as plain text; the Bld line also explains the `✗` and `—` marks.
    """
    source = " · ".join(f"{source_badge(level)} {SOURCE_LEVEL_LABEL[level][0]}" for level in SourceLevel)
    build = " · ".join(f"{build_badge(tier)} {BUILD_PROVENANCE_LABEL[tier][0]}" for tier in TrustTier)
    return source, f"{build} · ✗ breaks your policy · — not read"


WHATS_NEXT_STYLE: dict[str, str] = {
    CHECK_FOR_THE_FIX: "bold red",
    REVIEW_PROVENANCE: "bold red",
    FIND_ALTERNATIVE: "bold red",
    CONSIDER_ALTERNATIVE: "bold yellow",
    CHECK_RELEASE_NOTES: "default",
    UPDATE_IMMEDIATELY: "default",
    # Dim for the same reason as WITHHELD_BY_STRATEGY: nothing is wrong with the package, there is
    # simply nothing to do about it yet.
    WAIT_FOR_COOLDOWN: "dim",
    CONSTRAINED_CHECK_NEWER: "yellow",
    # Dim, not yellow: nothing is wrong with the package, this run just did not ask for it.
    WITHHELD_BY_STRATEGY: "dim",
    HELD: "dim",
}


WHATS_NEXT_SHORT: dict[str, str] = {
    CHECK_FOR_THE_FIX: "Check fix",
    REVIEW_PROVENANCE: "Provenance",
    FIND_ALTERNATIVE: "Refactor out",
    CONSIDER_ALTERNATIVE: "Alternative",
    CHECK_RELEASE_NOTES: "Check RN",
    UPDATE_IMMEDIATELY: "Update",
    WAIT_FOR_COOLDOWN: "Cooldown",
    CONSTRAINED_CHECK_NEWER: "Constrained",
    WITHHELD_BY_STRATEGY: "Withheld",
    HELD: "Held",
}
"""Console-only codes for the What's Next labels: `status --full` always prints them, and the default
table does below MIN_WIDTH_DEFAULT. Presentation, not contract: the canonical label is what
next_action_label returns and what every machine-readable surface carries. Keyed by the canonical
label, so no style entry is ever needed twice. At most 12 characters, the width of the `--full` column."""


def whats_next(record: ScanRecord, *, short: bool = False) -> str:
    """The package's next action (service.project.next_action) styled by urgency; empty when none.

    Args:
        record: The package to describe.
        short: Use the abbreviated wording where one exists, for consoles too narrow to fit the
            full label on one line.

    Returns:
        The label with Rich markup, or an empty string when nothing is due.
    """
    label = next_action_label(record)
    if label is None:
        return ""
    text = WHATS_NEXT_SHORT.get(label, label) if short else label
    return f"[{WHATS_NEXT_STYLE[label]}]{text}[/]"


REJECTION_DETAIL_LIMIT = 5
"""How many specs a table cell shows before it starts counting. Five fits the narrowest console
the status table supports; the rest is a number, not an omission — the export, the agent output
and `ossiq info` all print RejectedCandidate.full_reason in full."""


def format_rejection_detail(detail: RejectionDetail, limit: int = REJECTION_DETAIL_LIMIT) -> str:
    """Render a spec list short enough for a table cell.

    Args:
        detail: The label and specs behind a rejection.
        limit: How many specs to show before summarising the remainder.

    Returns:
        `no version satisfies: a, b, c, d, e (+7 more)`, or the whole list when it fits.
    """
    shown = ", ".join(detail.items[:limit])
    hidden = len(detail.items) - limit
    return f"{detail.label}: {shown}" + (f" (+{hidden} more)" if hidden > 0 else "")


def impact_sub_row_texts(impacts: list[TransitiveImpact]) -> list[str]:
    """Return Rich-markup strings for each transitive impact, one per sub-row."""
    is_actionable = all(not i.has_conflict for i in impacts if i.current_version is not None)
    rows: list[str] = []
    if not is_actionable:
        rows.append("[red]  ✗ no actionable update found[/red]")

    conflicts = [i for i in impacts if i.has_conflict]
    new_deps = [i for i in impacts if i.current_version is None]
    # npm installs these beside the copy it already has, so "moves from X to Y" would be wrong.
    new_copies = [i for i in impacts if i.kind == ImpactKind.NEW_COPY and not i.has_conflict]
    normal = [
        i for i in impacts if not i.has_conflict and i.current_version is not None and i.kind != ImpactKind.NEW_COPY
    ]

    show_detail = (len(impacts) - len(new_deps) - len(new_copies)) <= 3

    for impact in conflicts:
        summary = format_rejection_detail(impact.conflict) if impact.conflict else "conflict"
        rows.append(f"[yellow]  ↳ ⚠ {impact.package_name}: {summary}[/yellow]")

    if show_detail:
        for impact in normal:
            suffix = " (override)" if impact.kind == ImpactKind.OVERRIDE_BUMP else ""
            rows.append(
                f"[dim]  ↳ {impact.package_name} {impact.current_version} → {impact.projected_version}{suffix}[/dim]"
            )
    elif normal:
        rows.append(f"[dim]  ↳ {len(normal)} transitive dep(s) also updated[/dim]")

    if len(new_copies) <= 3:
        for impact in new_copies:
            rows.append(f"[dim blue]  + {impact.package_name} {impact.projected_version} (new copy)[/dim blue]")
    elif new_copies:
        rows.append(f"[dim blue]  + {len(new_copies)} transitive dep(s) gain a new copy[/dim blue]")

    for impact in new_deps:
        version_info = impact.projected_version or impact.new_constraint
        rows.append(f"[dim blue]  + {impact.package_name} {version_info} (new dep)[/dim blue]")

    return rows


def is_fresh_new_dep(impact: TransitiveImpact, cooldown_period: int) -> bool:
    """True when a new dep's projected version is younger than the cooldown period."""
    if cooldown_period <= 0 or impact.projected_age_days is None:
        return False
    return impact.projected_age_days < cooldown_period


def new_transitive_deps_table(impacts: list[TransitiveImpact], cooldown_period: int = 0) -> Table | None:
    """Build a Rich table of brand-new transitive deps introduced by recommended updates.

    New deps are resolved by the package manager outside the cooldown hold, so versions
    younger than cooldown_period are flagged with a ⚠ marker instead of being withheld.
    Returns None when there are no new deps, so the caller can skip printing.
    """
    new_deps = [i for i in impacts if i.current_version is None]
    if not new_deps:
        return None

    table = Table(
        title="New transitive dependencies introduced by recommended updates",
        title_style="bold",
        box=None,
        padding=(0, 2),
    )
    table.add_column("Package", justify="left", style="bold")
    table.add_column("Version", justify="left")
    table.add_column("Constraint", justify="left")
    table.add_column("Age", justify="left", style="dim")
    table.add_column("Required By", justify="left", style="dim")

    for impact in new_deps:
        pkg_cell = impact.package_name
        if is_fresh_new_dep(impact, cooldown_period):
            pkg_cell = f"[yellow]⚠ {impact.package_name}[/yellow]"
        age = f"{impact.projected_age_days}d" if impact.projected_age_days is not None else "—"
        version = impact.projected_version or "—"
        table.add_row(pkg_cell, version, impact.new_constraint, age, impact.driven_by)

    return table
