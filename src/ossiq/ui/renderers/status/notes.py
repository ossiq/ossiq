"""The `↳` notes written under a package row, shared by the status tables."""

from rich.markup import escape

from ossiq.domain.project import InstalledCopy
from ossiq.domain.runtime import EngineContext
from ossiq.messages import (
    HELP_STATUS_COOLDOWN_HOLD,
    HELP_STATUS_HELD,
    HELP_STATUS_PACKAGE_MANAGER_HOLD,
    HELP_STATUS_PACKAGE_MANAGER_UNDATED_HOLD,
    HELP_STATUS_PEER_MISSING,
    HELP_STATUS_PEER_OUT_OF_REACH,
    HELP_STATUS_POLICY_VIOLATION,
)
from ossiq.service.project.models import ScanRecord
from ossiq.service.project.next_action import CONSTRAINED_CHECK_NEWER, engine_mismatch_summary, next_action_label
from ossiq.ui.renderers.impact_utils import (
    format_cutoff,
    format_rejection_detail,
)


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


def held_texts(pkg: ScanRecord) -> list[str]:
    """The line naming why `.ossiq.yaml` keeps the package where it is, or nothing."""
    if pkg.held_reason is None:
        return []
    # The reason is the user's own text, so its brackets are not markup.
    return [escape(HELP_STATUS_HELD.format(reason=pkg.held_reason))]


def alert_sub_row_texts(pkg: ScanRecord) -> list[str]:
    """The rows shown in every mode: a broken tree or a release someone else may have published is not detail.

    Args:
        pkg: The record being explained.

    Returns:
        Rich-markup strings: the hold, the constraint conflict, then unresolved peers, then policy violations.
    """
    texts: list[str] = [f"  [dim]{text}[/]" for text in held_texts(pkg)]
    if pkg.constraint_conflict:
        texts.append(f"  [bold red]↳ no version satisfies: {' + '.join(pkg.constraint_conflict)}[/]")
    texts += [f"  [yellow]{text}[/]" for text in unresolved_peer_texts(pkg)]
    texts += [f"  [bold red]{text}[/]" for text in policy_violation_texts(pkg)]
    return texts
