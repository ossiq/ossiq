"""Plan and preview solver-recommended package version changes."""

import typer

from ossiq.domain.common import (
    Command,
    NameValueSpecError,
    UserInterfaceType,
    normalize_dist_name,
    parse_name_value_specs,
)
from ossiq.domain.update_plan import UpdatePlan
from ossiq.messages import (
    ERROR_OVERRIDE_DUPLICATE,
    ERROR_OVERRIDE_IGNORE_CONFLICT,
    ERROR_OVERRIDE_SPEC_INVALID,
    ERROR_OVERRIDE_UNKNOWN_PACKAGES,
    ERROR_PACKAGE_HELD,
    ERROR_STRATEGY_OVERRIDE_IGNORE_CONFLICT,
    HELP_APPLY_PASS,
    HELP_APPLY_RERUN_HINT,
    HELP_PLAN_ACKNOWLEDGE_CONFIRM_HEADER,
    HELP_PLAN_NO_RECOMMENDATIONS,
    HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER,
    WARNING_OVERRIDE_AMBIGUOUS_ALIAS,
    WARNING_OVERRIDE_PAST_RELEASE_CUTOFF,
    WARNING_OVERRIDE_PAST_RELEASE_CUTOFF_EXEMPTED,
    WARNING_OVERRIDE_VERSION_UNKNOWN,
    WARNING_STRATEGY_OVERRIDE_SHADOWED_BY_OVERRIDE,
    WARNING_STRATEGY_OVERRIDE_UNKNOWN_PACKAGE,
)
from ossiq.service.project.models import ScanResult
from ossiq.service.update.models import PlanOptions
from ossiq.service.update.overrides import find_override_record, override_alias_siblings
from ossiq.service.update.plan import plan_project
from ossiq.settings import Settings
from ossiq.sources.project_sources import ProjectSources
from ossiq.strategy.pyramid import DEFAULT_STRATEGY, UpdateStrategy
from ossiq.ui.registry import get_renderer
from ossiq.ui.system import show_error, show_scan_progress


def parse_override_specs(raw: list[str] | tuple[str, ...] | None) -> tuple[tuple[str, str], ...]:
    """Parse --override values of the form `package==version` into (name, version) pairs.

    CLI-boundary wrapper over the shared parser: names are normalised the same way
    `--strategy-override` and `--ignore` normalise them, so one spelling can't resolve to two
    different packages depending on which flag introduced it. Scoped npm names
    (@scope/pkg==1.2.3) survive intact.

    Args:
        raw: The raw --override values, or None when the option was never given.

    Returns:
        (canonical_name, version) pairs.

    Raises:
        typer.BadParameter: On a malformed spec, or a package given two conflicting versions.
    """
    try:
        return parse_name_value_specs(raw, separator="==", flag="--override", value_parser=str)
    except NameValueSpecError as exc:
        if exc.package is not None:
            raise typer.BadParameter(ERROR_OVERRIDE_DUPLICATE.format(package=exc.package)) from exc
        raise typer.BadParameter(ERROR_OVERRIDE_SPEC_INVALID.format(value=exc.value)) from exc


def check_override_ignore_conflict(overrides: tuple[tuple[str, str], ...], ignore_packages: tuple[str, ...]) -> None:
    """Reject any package that is both forced via --override and excluded via --ignore.

    Both sides are compared canonically — the override names already are, and ProjectSources
    normalizes --ignore the same way, so `--override Foo==1.0 --ignore foo` is the conflict it
    looks like.
    """
    ignored = {normalize_dist_name(p) for p in ignore_packages}
    conflicted = sorted({name for name, _ in overrides} & ignored)
    if conflicted:
        raise typer.BadParameter(ERROR_OVERRIDE_IGNORE_CONFLICT.format(packages=", ".join(conflicted)))


def check_strategy_override_ignore_conflict(
    strategy_overrides: tuple[tuple[str, UpdateStrategy], ...], ignore_packages: tuple[str, ...]
) -> None:
    """Reject any package that is both given a --strategy-override and excluded via --ignore.

    Canonical on both sides, for the same reason as check_override_ignore_conflict.
    """
    ignored = {normalize_dist_name(p) for p in ignore_packages}
    conflicted = sorted({name for name, _ in strategy_overrides} & ignored)
    if conflicted:
        raise typer.BadParameter(ERROR_STRATEGY_OVERRIDE_IGNORE_CONFLICT.format(packages=", ".join(conflicted)))


def warn_uninstallable_override_versions(
    sources: ProjectSources,
    scan_result: ScanResult,
    plan: UpdatePlan,
    overrides: tuple[tuple[str, str], ...],
) -> None:
    """Warn when a forced version is one `apply` cannot install as asked (cache is warm after the scan).

    Either the registry has no such version, or the package manager's own release cutoff refuses
    it (`published_past_cutoff`, set by the plan): `--override` bypasses OSS IQ's cooldown, but
    nothing OSS IQ does bypasses the package manager's. A cutoff with an `exception_setting`
    (uv, pnpm, npm) gets an exception for that release instead, and the warning says where.

    The registry is asked for the *canonical* name. `--override uuid-v11==14.0.2` names a manifest
    key, and asking npm for a package called `uuid-v11` raised instead of warning. A name that
    resolves to no record at all is left alone: build_update_plan already collects those into
    unknown_override_packages, which the caller reports as an error.
    """
    for name, version in overrides:
        record = find_override_record(scan_result, name)
        if record is None:
            continue
        releases = {pv.version for pv in sources.packages_registry.package_versions(record.package_name)}
        if releases and version not in releases:
            typer.echo(WARNING_OVERRIDE_VERSION_UNKNOWN.format(package=name, version=version), err=True)
    cutoff = sources.release_cutoff
    if cutoff is None:
        return
    exempted = cutoff.exception_setting is not None
    template = WARNING_OVERRIDE_PAST_RELEASE_CUTOFF_EXEMPTED if exempted else WARNING_OVERRIDE_PAST_RELEASE_CUTOFF
    for entry in plan.all_entries:
        if entry.is_forced and entry.published_past_cutoff is not None:
            message = template.format(
                package=entry.display_name,
                version=entry.recommended_version,
                setting=cutoff.source,
                exception_setting=cutoff.exception_setting,
            )
            typer.echo(message, err=True)


def warn_ambiguous_override_targets(scan_result: ScanResult, overrides: tuple[tuple[str, str], ...]) -> None:
    """Warn when a forced package name is shared by several npm aliases.

    `--override uuid==14.0.2` on a project declaring both `uuid-v7` and `uuid-v11` names two
    separately installed copies, and only one can be forced. Naming the manifest key picks one
    without guessing.
    """
    for name, _version in overrides:
        siblings = override_alias_siblings(scan_result, name)
        if siblings:
            typer.echo(
                WARNING_OVERRIDE_AMBIGUOUS_ALIAS.format(package=name, aliases=", ".join(siblings)),
                err=True,
            )


def warn_strategy_overrides(
    plan: UpdatePlan,
    strategy_overrides: tuple[tuple[str, UpdateStrategy], ...],
    forced_overrides: tuple[tuple[str, str], ...],
) -> None:
    """Warn on stderr for a --strategy-override naming an unknown package, or shadowed by --override.

    Not an error — a monorepo may share one flag set across projects (mirrors
    warn_uninstallable_override_versions), and --override winning over --strategy-override is documented
    policy, not a mistake worth failing the run over.
    """
    forced_names = {name for name, _ in forced_overrides}
    known_names = set(plan.installed_versions)
    for name, _tier in strategy_overrides:
        if name in forced_names:
            typer.echo(WARNING_STRATEGY_OVERRIDE_SHADOWED_BY_OVERRIDE.format(package=name), err=True)
        elif name not in known_names:
            typer.echo(WARNING_STRATEGY_OVERRIDE_UNKNOWN_PACKAGE.format(package=name), err=True)


def check_plan_overrides(
    sources: ProjectSources, scan_result: ScanResult, plan: UpdatePlan, options: PlanOptions
) -> None:
    """Check the user's `--override` and `--strategy-override` against the plan that was just built.

    Raises:
        typer.Exit: With code 2 when an `--override` names a package that is not in the tree.
    """
    if plan.unknown_override_packages:
        packages = ", ".join(plan.unknown_override_packages)
        show_error(ERROR_OVERRIDE_UNKNOWN_PACKAGES.format(packages=packages))
        raise typer.Exit(2)

    holds = {normalize_dist_name(hold.package): hold for hold in plan.held_by_config}
    for name, _ in options.overrides:
        if hold := holds.get(normalize_dist_name(name)):
            show_error(ERROR_PACKAGE_HELD.format(package=name, reason=hold.reason))
            raise typer.Exit(2)

    if options.overrides:
        warn_uninstallable_override_versions(sources, scan_result, plan, options.overrides)
        warn_ambiguous_override_targets(scan_result, options.overrides)
    if options.strategy_overrides:
        warn_strategy_overrides(plan, options.strategy_overrides, options.overrides)


def prepare_plan(ctx: typer.Context, options: PlanOptions) -> tuple[ProjectSources, UpdatePlan] | None:
    """Scan the project and build the update plan. Returns None when nothing needs updating."""
    settings: Settings = ctx.obj

    with show_scan_progress(settings) as progress:
        sources, scan_result, plan = plan_project(settings, options, progress)

    check_plan_overrides(sources, scan_result, plan, options)

    nothing_to_write = not (
        plan.direct_entries or plan.transitive_entries or plan.peer_repairs or plan.unneeded_overrides
    )
    if nothing_to_write and not plan.has_holds:
        if options.update_strategy == DEFAULT_STRATEGY:
            typer.echo(HELP_PLAN_NO_RECOMMENDATIONS)
        else:
            typer.echo(HELP_PLAN_NO_RECOMMENDATIONS_FOR_TIER.format(tier=options.update_strategy.value))
        return None

    return sources, plan


def command_plan(ctx: typer.Context, options: PlanOptions) -> None:
    """Show the plan table."""
    result = prepare_plan(ctx, options)
    if result is None:
        return

    plan = result[1]
    renderer = get_renderer(Command.PLAN, UserInterfaceType.CONSOLE, ctx.obj)
    renderer.render(data=plan, script="")


def confirm_acknowledged(plan: UpdatePlan) -> bool:
    """Second, apt-style confirmation for entries that need explicit acknowledgement.

    Two distinct reasons land here:

    - the pick sits outside the declared constraint, so applying it rewrites the manifest's range;
    - the pick's major line is a known API/module-system break, which means every installable
      release was gated and `build_candidates`' escape hatch admitted the newest anyway rather
      than blanking the recommendation.

    The second case used to pass through silently whenever the pick happened to sit inside the
    declared range: `uuid@>11.0.0` admits ESM-only 14.0.2, so `widens_constraint` was False and
    nothing asked. Both reasons are now named per entry.

    Args:
        plan: The plan about to be applied.

    Returns:
        True when there is nothing to acknowledge, or the user confirmed.
    """
    flagged = [e for e in plan.all_entries if e.widens_constraint or e.carries_known_break]
    if not flagged:
        return True

    typer.echo(HELP_PLAN_ACKNOWLEDGE_CONFIRM_HEADER.format(tier=plan.strategy.value))
    for entry in flagged:
        reasons = []
        if entry.widens_constraint:
            reasons.append(f"widens {entry.version_defined or '(none)'}")
        if entry.carries_known_break:
            reasons.append("known break")
        typer.echo(
            f"  {entry.display_name}  {entry.version_defined or '(none)'} -> {entry.recommended_version}"
            f"  [{'direct' if entry.is_direct else 'transitive'}]  ({', '.join(reasons)})"
        )
    return typer.confirm("Proceed with these updates?", default=False)


def command_apply(ctx: typer.Context, options: PlanOptions, yes: bool = False) -> None:
    """Show the plan, confirm, then run updates in-process with rollback on failure."""
    result = prepare_plan(ctx, options)
    if result is None:
        return

    sources, plan = result
    renderer = get_renderer(Command.PLAN, UserInterfaceType.CONSOLE, ctx.obj)
    renderer.render(data=plan, script="")

    if not plan.all_entries and not plan.unneeded_overrides:
        return

    if not yes:
        n = len(plan.all_entries)
        passes = f" in {plan.pass_count} passes" if plan.pass_count > 1 else ""
        question = (
            f"Proceed with {n} update{'s' if n != 1 else ''}{passes}?"
            if n
            else f"Remove the overrides OSS IQ wrote that no installed copy needs ({len(plan.unneeded_overrides)})?"
        )
        confirmed = typer.confirm(question, default=False)
        if not confirmed:
            raise typer.Exit(0)
        if not confirm_acknowledged(plan):
            raise typer.Exit(0)

    sources.packages_manager.execute_update(
        plan, on_pass=lambda number, total: typer.echo(HELP_APPLY_PASS.format(number=number, total=total))
    )
    typer.echo("Update complete.")
    typer.echo(HELP_APPLY_RERUN_HINT)
