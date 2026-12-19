"""Console renderer for status command."""

from dataclasses import dataclass
from typing import Literal

from rich.console import Console, Group
from rich.markup import escape
from rich.padding import Padding
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from ossiq.domain.common import Command, EngineContext, SignalCoverage, UserInterfaceType
from ossiq.domain.project import InstalledCopy
from ossiq.domain.version import VERSION_DIFF_MAJOR, VERSION_DIFF_MINOR, VERSION_DIFF_PATCH
from ossiq.messages import (
    HELP_STATUS_COOLDOWN_HOLD,
    HELP_STATUS_COVERAGE_ACTIVITY_UNAVAILABLE,
    HELP_STATUS_COVERAGE_HEADER,
    HELP_STATUS_COVERAGE_INTRO,
    HELP_STATUS_COVERAGE_NO_REPOSITORY,
    HELP_STATUS_COVERAGE_REPOSITORY_UNAVAILABLE,
    HELP_STATUS_COVERAGE_UNSUPPORTED_HOST,
    HELP_STATUS_COVERAGE_WITHHELD,
    HELP_STATUS_CUTOFF_NO_VERDICTS,
    HELP_STATUS_PACKAGE_MANAGER_HOLD,
    HELP_STATUS_PACKAGE_MANAGER_UNDATED_HOLD,
    HELP_STATUS_PEER_MISSING,
    HELP_STATUS_PEER_OUT_OF_REACH,
    HELP_STATUS_POLICY_VIOLATION,
    HELP_STATUS_UNNEEDED_OVERRIDES,
)
from ossiq.risk.maintenance import NOT_MAINTAINED
from ossiq.service.library_scan import UpgradePath
from ossiq.service.project.coverage import coverage_gaps
from ossiq.service.project.models import ScanRecord, ScanResult
from ossiq.service.project.next_action import CONSTRAINED_CHECK_NEWER, engine_mismatch_summary, next_action_label
from ossiq.settings import Settings
from ossiq.ui.interfaces import AbstractUserInterfaceRenderer
from ossiq.ui.renderers.impact_utils import (
    cutoff_fix_lines,
    format_build_provenance,
    format_cutoff,
    format_lag_status,
    format_probability,
    format_rejection_detail,
    format_source_level,
    format_state,
    format_status_badge,
    format_time_delta,
    impact_sub_row_texts,
    new_transitive_deps_table,
    provenance_legend,
    whats_next,
)

BEHIND_DIFFS: frozenset[int] = frozenset({VERSION_DIFF_MAJOR, VERSION_DIFF_MINOR, VERSION_DIFF_PATCH})

MAIN_COLUMNS_DEFAULT: tuple[str, ...] = (
    "Package",
    "CVEs",
    "Installed",
    "Latest",
    "Recommended",
    "What's Next",
)
# Console width at which this column set still fits the 32-char "Constrained. Check newer version"
# on one line, measured against a 24-character package name. Below it the label is abbreviated
# rather than wrapped onto a second row. Pinned by test_compact_row_fits_at_the_threshold_width —
# adding a column means re-measuring, not adjusting by eye.
MIN_WIDTH_DEFAULT = 110

COVERAGE_LABELS: dict[SignalCoverage, str] = {
    SignalCoverage.REPOSITORY_UNAVAILABLE: HELP_STATUS_COVERAGE_REPOSITORY_UNAVAILABLE,
    SignalCoverage.ACTIVITY_UNAVAILABLE: HELP_STATUS_COVERAGE_ACTIVITY_UNAVAILABLE,
    SignalCoverage.UNSUPPORTED_HOST: HELP_STATUS_COVERAGE_UNSUPPORTED_HOST,
    SignalCoverage.NO_REPOSITORY: HELP_STATUS_COVERAGE_NO_REPOSITORY,
    SignalCoverage.WITHHELD: HELP_STATUS_COVERAGE_WITHHELD,
}
"""The coverage panel's rows, failed fetches first: those are the states that also raised the
scan's degraded warning, so they are what a reader arrives looking for. FULL is absent by design —
it is the state the panel exists to exclude, so iterating this can never print a "covered" row."""

COVERAGE_NAME_LIMIT = 12
"""How many package names one row lists before it starts counting. A whole dependency graph can
sit behind one unreachable host, and a row that long buries the other reasons."""


def add_status_column(table: Table, name: str) -> None:
    """Add one main-table column with the justification / style it uses."""
    if name == "Package":
        table.add_column(name, style="bold")
    elif name == "Recommended":
        table.add_column(name, justify="left", style="bold green", no_wrap=True)
    elif name == "CVEs":
        table.add_column(name, justify="center", no_wrap=True)
    elif name in ("Installed", "Latest"):
        table.add_column(name, justify="left", no_wrap=True)
    else:  # What's Next
        table.add_column(name, justify="left")


def recommended_cell(pkg: ScanRecord) -> str:
    """Recommended-column cell: a conflict marker, a highlighted off-latest version, or plain text."""
    if pkg.constraint_conflict:
        return "[bold red][NO RESOLUTION][/]"
    if pkg.recommended_version is None:
        return ""
    if pkg.recommended_version != pkg.latest_version:
        return f"[bold yellow]{pkg.recommended_version}[/]"
    return pkg.recommended_version


def forced_by_override(copy: InstalledCopy) -> bool:
    """Whether an override rule of the user's governs this copy; only a package manager that reads values reports it.

    A rule OSS IQ wrote is not flagged: it moves with the next `apply`, so it says nothing the user must act on.
    """
    info = copy.constraint_info
    return info.is_user_override and info.override_value is not None


def installed_cell(pkg: ScanRecord) -> str:
    """Installed-column cell: the version the record stands for, plus any other copy installed.

    npm can install a package at several versions at once; showing only one would hide the others,
    and a CVE or a stale pin may sit on the one that isn't shown.
    """
    text = pkg.installed_version
    others = [copy.version for copy in pkg.installed_copies if copy.version != pkg.installed_version]
    if others:
        text += f" [dim](+{', '.join(others)})[/]"
    if any(forced_by_override(copy) for copy in pkg.installed_copies):
        text += " [yellow]⚑ override[/]"
    return text


def copy_sub_row_texts(pkg: ScanRecord, limit: int = 2) -> list[str]:
    """One row per installed copy of a package that has several, naming who requires it.

    The list is short on purpose: every sub-row lives in the first column, so a long one wraps
    there and a copy with a dozen requirers would stretch the whole table.

    Args:
        pkg: The record being explained.
        limit: How many requirers a row names before it starts counting.

    Returns:
        Rich-markup strings, or an empty list when the package is installed once.
    """
    if len(pkg.installed_copies) < 2:
        return []
    rows = []
    for copy in pkg.installed_copies:
        edges = [f"{edge.requirer_name} {edge.spec}" for edge in copy.edges]
        shown = ", ".join(edges[:limit]) + (f" (+{len(edges) - limit} more)" if len(edges) > limit else "")
        forced = f" [yellow]⚑ forced to {copy.constraint_info.override_value}[/]" if forced_by_override(copy) else ""
        rows.append(f"  [dim]↳ {copy.version} ← {shown or 'no requirer'}[/]{forced}")
    return rows


def blocker_sub_row_texts(pkg: ScanRecord) -> list[str]:
    """Explain why a package behind the registry's latest has no target, or return nothing.

    Two different things produce "no writable target", and saying the wrong one is worse than
    saying nothing. `scikit-learn 1.8.0` declared `<2.0.0` under `--update-strategy security`
    used to print `↳ <2.0.0 caps this below 1.9.1` — but `<2.0.0` admits 1.9.1; the tier withheld
    it. The declared range is named only when it genuinely admits nothing newer than what is
    installed, which is what `latest_in_range` records.

    Args:
        pkg: The record being explained.

    Returns:
        Rich-markup sub-row strings, one per blocker, or an empty list.
    """
    selection = pkg.strategy_selection
    if selection is not None and selection.withheld_reason:
        return [f"  [dim]↳ {selection.withheld_reason}[/]"]

    # A third producer of "no writable target", and the one that looks most like a bug from the
    # outside: a blank Recommended cell next to a newer Latest. Named ahead of the declared range
    # below, since the range is not what is holding the package back here.
    if selection is not None and selection.cooldown_hold is not None:
        hold = selection.cooldown_hold
        if hold.enforced_by is not None and hold.age_days is None:
            message = HELP_STATUS_PACKAGE_MANAGER_UNDATED_HOLD.format(version=hold.version, setting=hold.enforced_by)
        elif hold.enforced_by is not None and hold.cutoff is not None:
            message = HELP_STATUS_PACKAGE_MANAGER_HOLD.format(
                version=hold.version, setting=hold.enforced_by, cutoff=format_cutoff(hold.cutoff)
            )
        else:
            message = HELP_STATUS_COOLDOWN_HOLD.format(
                version=hold.version, age_days=hold.age_days, days=hold.cooldown_period
            )
        return [f"  [dim]{message}[/]"]

    if not pkg.version_constraint_declared or next_action_label(pkg) != CONSTRAINED_CHECK_NEWER:
        return []
    in_range = pkg.compatibility.latest_in_range
    if in_range is not None and in_range != pkg.installed_version:
        # The range admits something newer, so it is not what is holding the package back —
        # a rejected candidate or an engine mismatch is, and those draw their own rows.
        return []
    ladder_note = ""
    if pkg.compatibility.latest_in_major and pkg.compatibility.latest_in_major != pkg.latest_version:
        ladder_note = f"; {pkg.compatibility.latest_in_major} is the newest in the current major line"
    return [f"  [yellow]↳ {pkg.version_constraint_declared} caps this below {pkg.latest_version}{ladder_note}[/]"]


def signal_coverage_table(records: list[ScanRecord]) -> Table | None:
    """Name the packages whose upstream signals were never read, grouped by what stopped them.

    The detail behind two numbers that could not previously be acted on: the header's
    `Unassessed: N`, and the scan's `partial — N not found` warning. That warning counts failed
    requests, so one package that lost its repository, its commits and its README raised three of
    them — which is why the count alone never matched anything a reader could see.

    Args:
        records: Every package the scan assessed, transitive ones included: repository facts are read
            for the whole graph, so a transitive package's failure is in that count too.

    Returns:
        The panel's table, or None when every package gave up its full signal set.
    """
    gaps = coverage_gaps(records)
    if not gaps:
        return None

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("State", style="dim", no_wrap=True)
    table.add_column("Packages")

    for state, label in COVERAGE_LABELS.items():
        names = gaps.get(state)
        if not names:
            continue
        shown = ", ".join(names[:COVERAGE_NAME_LIMIT])
        hidden = len(names) - COVERAGE_NAME_LIMIT
        if hidden > 0:
            shown += f" (+{hidden} more)"
        table.add_row(f"{label} ({len(names)})", f"[dim]{shown}[/dim]")

    return table


def unresolved_peer_texts(pkg: ScanRecord) -> list[str]:
    """One line per peer the package declares that nothing within its reach satisfies."""
    texts: list[str] = []
    for peer in pkg.unresolved_peers:
        if peer.installed_elsewhere:
            texts.append(
                HELP_STATUS_PEER_OUT_OF_REACH.format(
                    optional="optional " if peer.optional else "",
                    package=peer.package,
                    spec=peer.spec,
                    versions=", ".join(peer.installed_elsewhere),
                )
            )
        else:
            texts.append(HELP_STATUS_PEER_MISSING.format(package=peer.package, spec=peer.spec))
    return texts


def policy_violation_texts(pkg: ScanRecord) -> list[str]:
    """One line per supply-chain rule the installed release breaks."""
    if pkg.provenance is None:
        return []
    return [HELP_STATUS_POLICY_VIOLATION.format(reason=reason) for reason in pkg.provenance.violations]


def detail_sub_row_texts(pkg: ScanRecord, engine_context: EngineContext) -> list[str]:
    """The explanation rows `--full` adds under a package: other copies, rejected candidates, breaking change, engine.

    Args:
        pkg: The record being explained.
        engine_context: The runtime versions this scan checked against, and their provenance.

    Returns:
        Rich-markup strings in display order, each carrying its own leading indent.
    """
    texts = [*copy_sub_row_texts(pkg)]

    for rc in pkg.rejected_candidates:
        texts.append(f"  [dim]↳ {rc.version} rejected: {rc.reason}[/]")
        if rc.detail is not None:
            # The spec list on its own indented line: joined onto the headline it ran to a dozen specs.
            texts.append(f"      [dim]{format_rejection_detail(rc.detail)}[/]")

    if pkg.compatibility.breaking_change:
        texts.append(f"  [yellow]↳ {pkg.compatibility.breaking_change}[/]")
        if pkg.compatibility.module_system_note:
            texts.append(f"      [dim]{pkg.compatibility.module_system_note}[/]")

    if pkg.compatibility.engine_compatible is False:
        # engine_compatible is denormalized onto the record; only draw the row when the check
        # still finds a conflict to name. The source suffix is presentation, so it is applied
        # here rather than inside engine_mismatch_summary.
        mismatch = engine_mismatch_summary(pkg, engine_context.versions)
        if mismatch:
            texts.append(f"  [red]↳ {mismatch} ({engine_context.source})[/]")

    return texts


def alert_sub_row_texts(pkg: ScanRecord) -> list[str]:
    """The rows shown in every mode: a broken tree or a release someone else may have published is not detail.

    Args:
        pkg: The record being explained.

    Returns:
        Rich-markup strings: the constraint conflict, then unresolved peers, then policy violations.
    """
    texts: list[str] = []
    if pkg.constraint_conflict:
        texts.append(f"  [bold red]↳ no version satisfies: {' + '.join(pkg.constraint_conflict)}[/]")
    texts += [f"  [yellow]{text}[/]" for text in unresolved_peer_texts(pkg)]
    texts += [f"  [bold red]{text}[/]" for text in policy_violation_texts(pkg)]
    return texts


FULL_MIN_WIDTH = 120
"""Console width from which `--full` uses the wide columns, one per field. Below it the narrow
layout merges Mode+Lag, CVEs+EPSS and Src+Bld so a row still fits 80 columns. Pinned by
test_full_rows_fit_their_console_width — adding a column means re-measuring."""

FULL_PACKAGE_MIN = 10
FULL_PACKAGE_MAX = 28

VERSIONS_HEADER = "Installed ➔ Rec"


def middle_ellipsis(text: str, width: int) -> str:
    """Shorten `text` to `width` characters, keeping its head and its tail.

    Both ends carry the identity of a package name or a version (`@typescript-eslint/…-plugin`,
    `1.0.…1820`), so cutting only the end would drop the part that tells two of them apart.
    """
    if len(text) <= width:
        return text
    head = width // 2
    tail = width - 1 - head
    return f"{text[:head]}…{text[len(text) - tail :]}"


@dataclass(frozen=True)
class FullLayout:
    """The columns of the `--full` table: header, width and justification for each.

    A row is a line of text rather than a `rich.table.Table` row because a `↳` note has to run the
    full width under its package, and a table cell can't span columns. Package's width is None: it
    takes what the other columns and the gaps leave.
    """

    columns: tuple[tuple[str, int | None, Literal["left", "right"]], ...]
    gap: str

    def widths(self, console_width: int) -> dict[str, int]:
        """Resolve every column's width for a console of `console_width` characters."""
        fixed = sum(width or 0 for _, width, _ in self.columns) + len(self.gap) * (len(self.columns) - 1)
        package = min(FULL_PACKAGE_MAX, max(FULL_PACKAGE_MIN, console_width - fixed))
        return {name: width or package for name, width, _ in self.columns}

    def line(self, cells: dict[str, Text], widths: dict[str, int]) -> Text:
        """Fit each cell to its column and join them into one line.

        The line is cut with an ellipsis at the console edge rather than wrapped: below 80 columns
        the right-hand columns go first. shortcut: add a stacked layout if anyone needs under 80.
        """
        fitted = []
        for name, _, justify in self.columns:
            cell = cells[name]
            cell.truncate(widths[name], overflow="ellipsis")
            cell.align(justify, widths[name])
            fitted.append(cell)
        line = Text(self.gap, no_wrap=True, overflow="ellipsis").join(fitted)
        line.rstrip()
        return line


FULL_WIDE = FullLayout(
    columns=(
        ("Package", None, "left"),
        (VERSIONS_HEADER, 20, "left"),
        ("Mode", 6, "left"),
        ("Lag", 4, "right"),
        ("State", 12, "left"),
        ("CVEs", 4, "right"),
        ("EPSS", 6, "right"),
        ("Src", 4, "left"),
        ("Bld", 4, "left"),
        ("What's Next", 12, "left"),
    ),
    gap="  ",
)
FULL_NARROW = FullLayout(
    columns=(
        ("Package", None, "left"),
        (VERSIONS_HEADER, 15, "left"),
        ("Mode Lag", 9, "left"),
        ("State", 12, "left"),
        ("CVE EPSS", 8, "left"),
        ("Src/Bld", 7, "left"),
        ("What's Next", 12, "left"),
    ),
    gap=" ",
)


def new_target(pkg: ScanRecord) -> str | None:
    """The recommended version when it is a move away from the installed one, else None.

    None covers a package with nothing to recommend, one already on its recommendation, and one
    whose constraints contradict each other: in none of them is there a version to point at.
    """
    if pkg.constraint_conflict or pkg.recommended_version == pkg.installed_version:
        return None
    return pkg.recommended_version


def versions_cell(pkg: ScanRecord, width: int) -> Text:
    """The installed version, then `➔ recommended` only when there is a newer version to move to.

    Each side is shortened from the middle when the pair would overflow. The target is yellow when
    it is not the registry's latest (the default table's rule). The installed version is red when
    the constraints leave no version to recommend; the alert note spells the conflict out.
    """
    installed = pkg.installed_version
    target = new_target(pkg)
    if target is None:
        return Text(middle_ellipsis(installed, width), style="bold red" if pkg.constraint_conflict else "")
    if len(installed) + len(target) + 3 > width:
        side = (width - 3) // 2
        installed, target = middle_ellipsis(installed, side), middle_ellipsis(target, side)
    return Text.assemble(installed, " ➔ ", (target, "bold yellow" if target != pkg.latest_version else ""))


def full_cells(pkg: ScanRecord, widths: dict[str, int], lag_threshold_days: int) -> dict[str, Text]:
    """Every cell either `--full` layout can ask for, keyed by its header.

    Each value is parsed on its own: the cell formatters leave tags such as `[red][bold]Major`
    unclosed, and in one joined string they would colour everything after them.
    """
    mode = Text.from_markup(format_lag_status(pkg.versions_diff_index))
    lag = Text.from_markup(format_time_delta(pkg.time_lag_days, lag_threshold_days))
    cves = Text.from_markup(f"[bold red]{len(pkg.cve)}[/]" if pkg.cve else "[dim]—[/dim]")
    epss = Text.from_markup(format_probability(pkg.epss))
    src = Text.from_markup(format_source_level(pkg))
    bld = Text.from_markup(format_build_provenance(pkg))
    return {
        "Package": Text(middle_ellipsis(pkg.display_name, widths["Package"]), style="bold"),
        VERSIONS_HEADER: versions_cell(pkg, widths[VERSIONS_HEADER]),
        "Mode": mode,
        "Lag": lag,
        "State": Text.from_markup(format_state(pkg)),
        "CVEs": cves,
        "EPSS": epss,
        "Src": src,
        "Bld": bld,
        "Mode Lag": Text(" ").join([mode, lag]),
        "CVE EPSS": Text(" ").join([cves, epss]),
        "Src/Bld": Text("/").join([src, bld]),
        "What's Next": Text.from_markup(whats_next(pkg, short=True)),
    }


def latest_note_texts(pkg: ScanRecord) -> list[str]:
    """The registry's latest, when the Versions cell does not already show it."""
    if pkg.latest_version and pkg.latest_version not in (pkg.installed_version, new_target(pkg)):
        return [f"  [dim]↳ latest[/] {pkg.latest_version}"]
    return []


def installed_note_texts(pkg: ScanRecord) -> list[str]:
    """What the Versions cell leaves out of the installed version: other copies, an override, a lifecycle badge."""
    installed = installed_cell(pkg) + format_status_badge(pkg)
    return [f"  [dim]↳ installed[/] {installed}"] if installed != pkg.installed_version else []


def note_line(markup: str) -> Padding:
    """One `↳` note with a hanging indent, so a note that wraps continues under its own arrow.

    The note helpers indent with leading spaces, which suit a table cell; here that indent becomes
    padding, which applies to wrapped lines too.
    """
    note = Text.from_markup(markup)
    depth = len(note.plain) - len(note.plain.lstrip())
    return Padding(note[depth:], (0, 0, 0, depth), expand=False)


def full_row(
    pkg: ScanRecord,
    layout: FullLayout,
    widths: dict[str, int],
    lag_threshold_days: int,
    engine_context: EngineContext,
) -> Group:
    """One package for `--full`: its line of cells, then the `↳` notes, then a blank line when there are notes.

    Args:
        pkg: The record to describe.
        layout: The column set picked for this console width.
        widths: The layout's column widths, as `FullLayout.widths` resolved them.
        lag_threshold_days: Above this many days the time lag is highlighted.
        engine_context: The runtime versions this scan checked against.

    Returns:
        A renderable ready for `Console.print`.
    """
    impacts = pkg.update_transitive_impacts if pkg.recommended_version != pkg.installed_version else []
    notes = [
        *latest_note_texts(pkg),
        *installed_note_texts(pkg),
        *impact_sub_row_texts(impacts),
        *blocker_sub_row_texts(pkg),
        *detail_sub_row_texts(pkg, engine_context),
        *alert_sub_row_texts(pkg),
    ]
    row = layout.line(full_cells(pkg, widths, lag_threshold_days), widths)
    return Group(row, *(note_line(text) for text in notes), *([Text("")] if notes else []))


class ConsoleStatusRenderer(AbstractUserInterfaceRenderer):
    """Console renderer for status command."""

    command = Command.STATUS
    user_interface_type = UserInterfaceType.CONSOLE

    def __init__(self, settings: Settings):
        super().__init__(settings)
        self.console = Console()

    @staticmethod
    def supports(command: Command, user_interface_type: UserInterfaceType) -> bool:
        """Check if this renderer handles status/console combination."""
        return command == Command.STATUS and user_interface_type == UserInterfaceType.CONSOLE

    def render(self, data: ScanResult, **kwargs) -> None:
        """
        Render project metrics to console.

        Args:
            data: ProjectMetrics from scan service
            **kwargs: Rendering options
                - lag_threshold_days: int - Threshold for highlighting time lag
                - full: bool - When True list every package as a row of a wide table with its
                  notes under it; default keeps only the packages that need action, in a minimal table
        """
        lag_threshold_days = kwargs.get("lag_threshold_days", 180)
        full = kwargs.get("full", False)
        update_strategy = kwargs.get("update_strategy")

        transitive_with_recs = sorted(
            (r for r in data.transitive_packages if r.recommended_version is not None),
            key=lambda r: r.package_name,
        )
        # A package held back with a reason is shown too: a blank with no row is the silence the reason ends.
        transitive_shown = sorted(
            (
                r
                for r in data.transitive_packages
                if r.recommended_version is not None or r.rejected_candidates or r.cutoff_held_fix is not None
            ),
            key=lambda r: r.package_name,
        )

        self.console.print()
        self.console.print(Rule(f"OSS IQ — Status: {data.project_name}", style="bold"))
        self.console.print(
            f"  Registry: [bold]{data.packages_registry}[/bold]  |  Path: [dim]{data.project_path}[/dim]"
        )
        if update_strategy is not None:
            self.console.print(f"  Update strategy: [bold]{update_strategy}[/bold]")
        self.console.print(
            f"  Production: [bold]{len(data.production_packages)}[/bold]  |  "
            f"Dev: [bold]{len(data.optional_packages)}[/bold]  |  "
            f"Transitive recs: [bold]{len(transitive_with_recs)}[/bold]"
        )
        if data.project_epss is not None:
            unscored = data.project_epss.unscored_cve_packages
            unscored_part = f"  |  Unscored: [bold]{unscored}[/bold]" if unscored else ""
            self.console.print(
                f"  Project EPSS: [bold]{format_probability(data.project_epss.score)}[/bold]  |  "
                f"Scored: [bold]{data.project_epss.scored_packages}[/bold]{unscored_part}"
            )
        if data.project_stability is not None and data.project_stability.scored_packages:
            stability = data.project_stability
            deprecated_part = f" ({stability.deprecated_packages} deprecated)" if stability.deprecated_packages else ""
            self.console.print(
                f"  Unmaintained deps: [bold]{stability.unmaintained_packages}[/bold]{deprecated_part} of "
                f"[bold]{stability.scored_packages}[/bold] assessed  |  "
                f"Unassessed: [bold]{stability.unknown_packages}[/bold]"
            )
        if data.unneeded_overrides:
            self.console.print(f"  {HELP_STATUS_UNNEEDED_OVERRIDES.format(count=len(data.unneeded_overrides))}")
        for warning in data.source_warnings:
            self.console.print(f"  [yellow]![/yellow] {warning}")
        if (mismatch := data.runtime_mismatch) is not None:
            self.console.print(
                f"  [yellow]![/yellow] {mismatch.pin_file} pins {mismatch.engine} {mismatch.pinned}, but the scan "
                f"checked against {mismatch.engine} {mismatch.runtime} ({mismatch.runtime_source}) - "
                f"pass --engine {mismatch.engine}=<version> to match the runtime the project actually uses"
            )
        self.console.print()

        if full:
            for label, packages in (("Production", data.production_packages), ("Development", data.optional_packages)):
                if packages:
                    self.console.print(Rule(label, style="dim"))
                    self.console.print()
                    self.print_full_table(packages, lag_threshold_days, data.engine_context)
        elif main_table := self.build_main_table(data.production_packages, data.optional_packages):
            self.console.print(main_table)
            self.console.print()

        if transitive_shown:
            self.console.print(Rule("Transitive Recommendations", style="dim"))
            self.console.print()
            if full:
                self.print_full_table(transitive_shown, lag_threshold_days, data.engine_context)
            else:
                self.console.print(self.transitive_table(transitive_shown))
                self.console.print()

        # Outside the tables, so the command never wraps mid-word and copies whole.
        all_records = data.production_packages + data.optional_packages + data.transitive_packages
        held_fixes = [r.cutoff_held_fix for r in all_records if r.cutoff_held_fix is not None]
        tier = str(update_strategy) if update_strategy is not None else None
        if lines := cutoff_fix_lines(held_fixes, data.project_path, tier):
            self.console.print(Rule("CVE Fixes Held by the Release Cutoff", style="dim"))
            self.console.print()
            for line in lines:
                self.console.print(f"  {escape(line)}", soft_wrap=True)
            self.console.print()

        if full and (data.production_packages or data.optional_packages or transitive_shown):
            source_legend, build_legend = provenance_legend()
            self.console.print(f"  [dim]Src  {source_legend}[/dim]")
            self.console.print(f"  [dim]Bld  {build_legend}[/dim]")
            self.console.print()

        new_dep_impacts = [
            i
            for records in [data.production_packages, data.optional_packages]
            for r in records
            if r.recommended_version and r.recommended_version != r.installed_version
            for i in r.update_transitive_impacts
            if i.current_version is None
        ]
        table_new_deps = new_transitive_deps_table(new_dep_impacts, cooldown_period=self.settings.cooldown_period)
        if table_new_deps:
            self.console.print(table_new_deps)
            self.console.print()

        table_peer = self.peer_status_table(
            data.production_packages + data.optional_packages + data.transitive_packages,
            full=full,
        )
        if table_peer:
            self.console.print(Rule("Peer Constraint Status", style="dim"))
            self.console.print()
            self.console.print(table_peer)
            self.console.print()

        table_upgrade = self.upgrade_paths_table(data.upgrade_paths)
        if table_upgrade:
            self.console.print(Rule("Constraint Widening Opportunities", style="dim"))
            self.console.print()
            self.console.print(table_upgrade)
            self.console.print()

        if data.ignored_packages:
            self.console.print(Rule("Ignored Dependencies", style="dim"))
            self.console.print()
            for dep in data.ignored_packages:
                spec = f"  [dim]{dep.spec}[/dim]" if dep.spec else ""
                self.console.print(f"  [yellow]•[/yellow] {dep.name}{spec}  [dim]({dep.reason})[/dim]")
            self.console.print()

        if full:
            # Transitive records included: repository facts are read for the whole graph, so leaving
            # them out left part of the scan's own degraded count with nothing to point at.
            self.render_signal_coverage(data.production_packages + data.optional_packages + data.transitive_packages)

        self.render_unread_note()

    def render_unread_note(self) -> None:
        """Say in one line what this scan did not ask changelog IQ for, so a blank never reads as clean."""
        if not (self.settings.stability and self.settings.cutoff_date is not None):
            return
        self.console.print(Padding(f"[dim]{HELP_STATUS_CUTOFF_NO_VERDICTS}[/dim]", (0, 2)))
        self.console.print()

    def render_signal_coverage(self, records: list[ScanRecord]) -> None:
        """Print the coverage panel, or nothing when every package contributed a signal.

        Sits below every other section: it explains what the report could not see, which is
        context for the tables above rather than a finding of its own.

        Args:
            records: Production and development records — the packages the tables above covered.
        """
        table = signal_coverage_table(records)
        if table is None:
            return

        gaps = sum(1 for record in records if record.signal_coverage != SignalCoverage.FULL)
        intro = HELP_STATUS_COVERAGE_INTRO.format(gaps=gaps, total=len(records))
        self.console.print(Rule(HELP_STATUS_COVERAGE_HEADER, style="dim"))
        self.console.print()
        # Padding rather than a literal two-space prefix: the intro is long enough to wrap on a
        # narrow console, and a prefix indents only the first line.
        self.console.print(Padding(f"[dim]{intro}[/dim]", (0, 2)))
        self.console.print()
        self.console.print(table)
        self.console.print()

    def print_full_table(
        self, packages: list[ScanRecord], lag_threshold_days: int, engine_context: EngineContext
    ) -> None:
        """Print the `--full` header and one row per package, each followed by its `↳` notes."""
        layout = FULL_WIDE if self.console.width >= FULL_MIN_WIDTH else FULL_NARROW
        widths = layout.widths(self.console.width)
        self.console.print(layout.line({name: Text(name, style="bold dim") for name, _, _ in layout.columns}, widths))
        for pkg in packages:
            self.console.print(full_row(pkg, layout, widths, lag_threshold_days, engine_context))
        self.console.print()

    def build_main_table(
        self,
        prod: list[ScanRecord],
        dev: list[ScanRecord],
        *,
        width: int | None = None,
    ) -> Table | None:
        """Single borderless table merging prod and dev sections.

        Keeps only the packages that need action: drift, a CVE, an unmaintained upstream, an
        unsolvable constraint, an unresolved peer or a policy violation. `--full` lists every
        package as a row of `print_full_table` instead.

        Args:
            prod: Production dependency records.
            dev: Development/optional dependency records.
            width: Console width to lay the table out for; defaults to this renderer's own
                console. Only the What's Next wording depends on it.

        Returns:
            The table, or None when no package needs action.
        """

        def needs_action(pkg: ScanRecord) -> bool:
            state = pkg.maintenance.state if pkg.maintenance is not None else None
            return (
                pkg.versions_diff_index.diff_index in BEHIND_DIFFS
                or bool(pkg.cve)
                or state in NOT_MAINTAINED
                or bool(pkg.constraint_conflict)
                or bool(pkg.unresolved_peers)
                or pkg.recommended_version not in (None, pkg.installed_version)
                or bool(pkg.provenance and pkg.provenance.violations)
            )

        filtered_prod = [pkg for pkg in prod if needs_action(pkg)]
        filtered_dev = [pkg for pkg in dev if needs_action(pkg)]

        if not filtered_prod and not filtered_dev:
            return None

        columns = MAIN_COLUMNS_DEFAULT
        available = self.console.width if width is None else width
        short_labels = available < MIN_WIDTH_DEFAULT

        table = Table(show_header=True, header_style="bold dim", box=None, padding=(0, 2))
        for name in columns:
            add_status_column(table, name)

        blanks = [""] * (len(columns) - 1)
        first_section = True

        def add_section_label(label: str) -> None:
            nonlocal first_section
            if not first_section:
                table.add_section()
                table.add_row(*[""] * len(columns))
                table.add_section()
            first_section = False
            table.add_row(f"[dim]{label}[/dim]", *blanks)
            table.add_section()

        def add_pkg_rows(packages: list[ScanRecord]) -> None:
            for pkg in packages:
                cells = {
                    # Names the manifest key, so two npm aliases of one package are not two
                    # identical rows — the plan table and the acknowledgement prompt agree.
                    "Package": pkg.display_name,
                    "CVEs": f"[bold red]{len(pkg.cve)}" if pkg.cve else "",
                    "Installed": installed_cell(pkg) + format_status_badge(pkg),
                    "Latest": pkg.latest_version or "[dim]—[/dim]",
                    "Recommended": recommended_cell(pkg),
                    "What's Next": whats_next(pkg, short=short_labels),
                }
                table.add_row(*(cells[name] for name in columns))

                for text in alert_sub_row_texts(pkg):
                    table.add_row(text, *blanks)

        if filtered_prod:
            add_section_label("Production")
            add_pkg_rows(filtered_prod)

        if filtered_dev:
            add_section_label("Development")
            add_pkg_rows(filtered_dev)

        return table

    def transitive_table(self, packages: list[ScanRecord], *, width: int | None = None) -> Table:
        """Borderless table for transitive packages with solver-recommended versions."""
        available = self.console.width if width is None else width
        # This table is narrower than the main one (no Latest), so MIN_WIDTH_DEFAULT is a
        # conservative threshold rather than a measured one — it keeps the two tables agreeing on
        # wording at any given width, which matters more than one column.
        short_labels = available < MIN_WIDTH_DEFAULT
        table = Table(show_header=True, header_style="bold dim", box=None, padding=(0, 2))
        table.add_column("Package", justify="left", style="bold")
        table.add_column("CVEs", justify="center")
        table.add_column("Installed", justify="left")
        table.add_column("Recommended", justify="left", style="bold green")
        table.add_column("What's Next", justify="left")

        blanks = [""] * (len(table.columns) - 1)
        for pkg in packages:
            table.add_row(
                pkg.display_name,
                f"[bold red]{len(pkg.cve)}" if pkg.cve else "",
                installed_cell(pkg),
                pkg.recommended_version or "",
                whats_next(pkg, short=short_labels),
            )
            for text in unresolved_peer_texts(pkg):
                table.add_row(f"  [yellow]{text}[/]", *blanks)
            for text in policy_violation_texts(pkg):
                table.add_row(f"  [bold red]{text}[/]", *blanks)
        return table

    def upgrade_paths_table(self, paths: list[UpgradePath]) -> Table | None:
        """Borderless table for constraint widening opportunities."""
        if not paths:
            return None

        table = Table(show_header=True, header_style="bold dim", box=None, padding=(0, 2))
        table.add_column("Package", style="bold")
        table.add_column("Current Range")
        table.add_column("Latest In-Range", style="bold green")
        table.add_column("Latest Available")
        table.add_column("Suggested Range", style="bold yellow")

        for path in sorted(paths, key=lambda p: p.package_name):
            table.add_row(
                path.package_name,
                path.current_constraint,
                path.latest_in_range,
                path.latest_available,
                path.suggested_constraint,
            )

        return table

    def peer_status_table(self, packages: list[ScanRecord], *, full: bool) -> Table | None:
        """Borderless table for peer constraint status."""
        violated_specs_by_pkg: dict[str, set[str]] = {
            record.package_name: {req.spec for req in record.peer_violations}
            for record in packages
            if record.peer_violations
        }

        rows: list[tuple[str, str, str, str, str]] = []
        for record in sorted(packages, key=lambda r: r.package_name):
            if not record.peer_requirements:
                continue
            violated = violated_specs_by_pkg.get(record.package_name, set())
            via_override = record.constraint_info.is_user_override
            for req in record.peer_requirements:
                if req.spec in violated:
                    status = "violation"
                elif via_override:
                    status = "override"
                else:
                    status = "ok"
                if full or status == "violation":
                    rows.append((record.package_name, record.installed_version, req.spec, req.requirer_name, status))

        if not rows:
            return None

        table = Table(show_header=True, header_style="bold dim", box=None, padding=(0, 2))
        table.add_column("Package", justify="left", style="bold")
        table.add_column("Installed", justify="left")
        table.add_column("Peer Constraint", justify="left")
        table.add_column("Required By", justify="left")
        table.add_column("Status", justify="center")

        for pkg_name, installed, spec, requirer, status in rows:
            if status == "violation":
                status_cell = "[bold red]✗ violation[/]"
            elif status == "override":
                status_cell = "[bold yellow]✓ via override[/]"
            else:
                status_cell = "[bold green]✓ satisfied[/]"
            table.add_row(pkg_name, installed, spec, requirer, status_cell)

        return table
