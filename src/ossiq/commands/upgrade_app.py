"""The `ossiq upgrade` subcommands."""

from collections.abc import Callable
from typing import Annotated, Literal

import typer

from ossiq.commands.shared import (
    AllowPartialOption,
    AllowPrereleaseOption,
    AllowPrereleasePackageOption,
    IgnoreOption,
    OverrideOption,
    PinAllOption,
    ProductionOption,
    RaiseCapsToOption,
    RegistryTypeOption,
    RewriteVersionsOption,
    StrategyOverrideOption,
    UpdateStrategyOption,
    error_boundary,
    plan_options,
)
from ossiq.commands.upgrade import (
    command_upgrade,
    command_upgrade_all,
    command_upgrade_changelog,
    command_upgrade_plan,
    command_upgrade_start,
)
from ossiq.messages import (
    ERROR_UPGRADE_HOLD_NEEDS_REASON,
    ERROR_UPGRADE_TO_PACKAGE,
    HELP_UPGRADE_ALL,
    HELP_UPGRADE_ALL_YES,
    HELP_UPGRADE_APP,
    HELP_UPGRADE_CHANGELOG_WEB,
    HELP_UPGRADE_FORMAT,
    HELP_UPGRADE_INTERACTIVE,
    HELP_UPGRADE_LIMIT,
    HELP_UPGRADE_PACKAGE,
    HELP_UPGRADE_SHOW_PROGRESS,
    HELP_UPGRADE_SKIP_HOLD,
    HELP_UPGRADE_SKIP_REASON,
    HELP_UPGRADE_TEST_COMMAND,
    HELP_UPGRADE_TO,
    HELP_UPGRADE_VERBOSE,
)
from ossiq.service.upgrade import engine as upgrade_engine
from ossiq.service.upgrade.view import UpgradeView

upgrade_app = typer.Typer(name="upgrade", help=HELP_UPGRADE_APP, no_args_is_help=True)

UpgradeFormatOption = Annotated[Literal["console", "agent"], typer.Option("--format", "-f", help=HELP_UPGRADE_FORMAT)]
UpgradeInteractiveOption = Annotated[bool, typer.Option("--interactive", help=HELP_UPGRADE_INTERACTIVE)]
UpgradeToOption = Annotated[str | None, typer.Option("--to", help=HELP_UPGRADE_TO)]
UpgradeShowProgressOption = Annotated[bool, typer.Option("--show-progress", help=HELP_UPGRADE_SHOW_PROGRESS)]
UpgradeVerboseOption = Annotated[bool, typer.Option("--verbose", "-v", help=HELP_UPGRADE_VERBOSE)]


def set_upgrade_verbose(context: typer.Context, verbose: bool) -> None:
    """Turn verbose on for this run; the global `--verbose` already did when it was given."""
    if verbose:
        context.obj = context.obj.model_copy(update={"verbose": True})


def set_upgrade_progress(context: typer.Context, show_progress: bool) -> None:
    """Make `upgrade` scan behind one spinner line, as every step scans again, unless asked for the step list."""
    context.obj = context.obj.model_copy(update={"silent": not show_progress})


def check_interactive(interactive: bool, output_format: str) -> None:
    """A menu is for a person; an agent drives the subcommands."""
    if interactive and output_format != "console":
        raise typer.BadParameter("--interactive only works with --format console")


@upgrade_app.command("plan")
def upgrade_plan(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: RegistryTypeOption = None,
    allow_prerelease: AllowPrereleaseOption = False,
    allow_prerelease_package: AllowPrereleasePackageOption = None,
    production: ProductionOption = False,
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    ignore: IgnoreOption = None,
    pin_all: PinAllOption = False,
    rewrite_versions: RewriteVersionsOption = False,
    override: OverrideOption = None,
    allow_partial: AllowPartialOption = False,
    raise_caps_to: RaiseCapsToOption = None,
    package: Annotated[str | None, typer.Option("--package", help=HELP_UPGRADE_PACKAGE)] = None,
    to: UpgradeToOption = None,
    output_format: UpgradeFormatOption = "console",
    show_progress: UpgradeShowProgressOption = False,
):
    """Show the steps an upgrade would take and what is held back. Changes and saves nothing."""
    if to and package:
        raise typer.BadParameter(ERROR_UPGRADE_TO_PACKAGE)
    set_upgrade_progress(context, show_progress)
    options = plan_options(
        project_path,
        registry_type,
        allow_prerelease,
        allow_prerelease_package,
        production,
        update_strategy,
        strategy_override,
        ignore,
        pin_all,
        rewrite_versions,
        override,
        allow_partial,
        raise_caps_to,
    )
    with error_boundary(context.obj):
        command_upgrade_plan(context, options, output_format, to, package)


@upgrade_app.command("start")
def upgrade_start(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: RegistryTypeOption = None,
    allow_prerelease: AllowPrereleaseOption = False,
    allow_prerelease_package: AllowPrereleasePackageOption = None,
    production: ProductionOption = False,
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    ignore: IgnoreOption = None,
    pin_all: PinAllOption = False,
    rewrite_versions: RewriteVersionsOption = False,
    override: OverrideOption = None,
    allow_partial: AllowPartialOption = False,
    raise_caps_to: RaiseCapsToOption = None,
    package: Annotated[str | None, typer.Option("--package", help=HELP_UPGRADE_PACKAGE)] = None,
    limit: Annotated[int | None, typer.Option("--limit", min=1, help=HELP_UPGRADE_LIMIT)] = None,
    test_command: Annotated[str | None, typer.Option("--test-command", help=HELP_UPGRADE_TEST_COMMAND)] = None,
    to: UpgradeToOption = None,
    output_format: UpgradeFormatOption = "console",
    interactive: UpgradeInteractiveOption = False,
    show_progress: UpgradeShowProgressOption = False,
    verbose: UpgradeVerboseOption = False,
):
    """Queue the project's updates as steps, test the project, and show the first step."""
    if to and package:
        raise typer.BadParameter(ERROR_UPGRADE_TO_PACKAGE)
    set_upgrade_progress(context, show_progress)
    set_upgrade_verbose(context, verbose)
    check_interactive(interactive, output_format)
    options = plan_options(
        project_path,
        registry_type,
        allow_prerelease,
        allow_prerelease_package,
        production,
        update_strategy,
        strategy_override,
        ignore,
        pin_all,
        rewrite_versions,
        override,
        allow_partial,
        raise_caps_to,
    )
    with error_boundary(context.obj):
        command_upgrade_start(
            context,
            options,
            package=package,
            limit=limit,
            test_command=test_command,
            output_format=output_format,
            interactive=interactive,
            to=to,
        )


@upgrade_app.command("all", help=HELP_UPGRADE_ALL)
def upgrade_all(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: RegistryTypeOption = None,
    allow_prerelease: AllowPrereleaseOption = False,
    allow_prerelease_package: AllowPrereleasePackageOption = None,
    production: ProductionOption = False,
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    ignore: IgnoreOption = None,
    pin_all: PinAllOption = False,
    rewrite_versions: RewriteVersionsOption = False,
    override: OverrideOption = None,
    allow_partial: AllowPartialOption = False,
    raise_caps_to: RaiseCapsToOption = None,
    package: Annotated[str | None, typer.Option("--package", help=HELP_UPGRADE_PACKAGE)] = None,
    limit: Annotated[int | None, typer.Option("--limit", min=1, help=HELP_UPGRADE_LIMIT)] = None,
    test_command: Annotated[str | None, typer.Option("--test-command", help=HELP_UPGRADE_TEST_COMMAND)] = None,
    to: UpgradeToOption = None,
    yes: Annotated[bool, typer.Option("--yes", "-y", help=HELP_UPGRADE_ALL_YES)] = False,
    output_format: UpgradeFormatOption = "console",
    show_progress: UpgradeShowProgressOption = False,
    verbose: UpgradeVerboseOption = False,
):
    """Upgrade every step in turn: install it, test it, keep it or put it back."""
    if to and package:
        raise typer.BadParameter(ERROR_UPGRADE_TO_PACKAGE)
    set_upgrade_progress(context, show_progress)
    set_upgrade_verbose(context, verbose)
    options = plan_options(
        project_path,
        registry_type,
        allow_prerelease,
        allow_prerelease_package,
        production,
        update_strategy,
        strategy_override,
        ignore,
        pin_all,
        rewrite_versions,
        override,
        allow_partial,
        raise_caps_to,
    )
    with error_boundary(context.obj):
        command_upgrade_all(
            context,
            options,
            package=package,
            limit=limit,
            test_command=test_command,
            output_format=output_format,
            yes=yes,
            to=to,
        )


@upgrade_app.command("changelog")
def upgrade_changelog(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    web: Annotated[bool, typer.Option("--web", help=HELP_UPGRADE_CHANGELOG_WEB)] = False,
    output_format: UpgradeFormatOption = "console",
):
    """Read the current step's changelog from changelog IQ, whole."""
    with error_boundary(context.obj):
        command_upgrade_changelog(context, project_path, web, output_format)


@upgrade_app.command("skip")
def upgrade_skip(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    reason: Annotated[str | None, typer.Option("--reason", help=HELP_UPGRADE_SKIP_REASON)] = None,
    hold: Annotated[bool, typer.Option("--hold", help=HELP_UPGRADE_SKIP_HOLD)] = False,
    output_format: UpgradeFormatOption = "console",
    show_progress: UpgradeShowProgressOption = False,
    verbose: UpgradeVerboseOption = False,
):
    """Leave this step out, rolling it back first if it was applied, and show the next one."""
    if hold and not reason:
        raise typer.BadParameter(ERROR_UPGRADE_HOLD_NEEDS_REASON)
    set_upgrade_progress(context, show_progress)
    set_upgrade_verbose(context, verbose)
    with error_boundary(context.obj):
        command_upgrade(
            context,
            lambda env, path: upgrade_engine.skip(env, path, reason, hold=hold),
            project_path,
            output_format,
        )


@upgrade_app.command("status")
def upgrade_status(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    output_format: UpgradeFormatOption = "console",
    interactive: UpgradeInteractiveOption = False,
    show_progress: UpgradeShowProgressOption = False,
    verbose: UpgradeVerboseOption = False,
):
    """Show the current step, and with --interactive carry on from there."""
    set_upgrade_progress(context, show_progress)
    set_upgrade_verbose(context, verbose)
    check_interactive(interactive, output_format)
    with error_boundary(context.obj):
        command_upgrade(context, upgrade_engine.status, project_path, output_format, interactive=interactive)


@upgrade_app.command("continue")
def upgrade_continue(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    output_format: UpgradeFormatOption = "console",
    interactive: UpgradeInteractiveOption = False,
    show_progress: UpgradeShowProgressOption = False,
    verbose: UpgradeVerboseOption = False,
):
    """Keep the applied step and show the next one, or show the pending one; --interactive carries on from there."""
    set_upgrade_progress(context, show_progress)
    set_upgrade_verbose(context, verbose)
    check_interactive(interactive, output_format)
    with error_boundary(context.obj):
        command_upgrade(context, upgrade_engine.accept, project_path, output_format, interactive=interactive)


def add_session_command(name: str, run: Callable[..., UpgradeView], summary: str, *, scans: bool) -> None:
    """Register an `upgrade` subcommand that takes the project path and the output format.

    Args:
        name: The subcommand.
        run: The engine function it calls.
        summary: Its help text.
        scans: Whether it plans the project, and so takes `--show-progress`.
    """

    def command(
        context: typer.Context,
        project_path: Annotated[str, typer.Argument()] = ".",
        output_format: UpgradeFormatOption = "console",
        verbose: UpgradeVerboseOption = False,
    ) -> None:
        set_upgrade_verbose(context, verbose)
        with error_boundary(context.obj):
            command_upgrade(context, run, project_path, output_format)

    def scanning_command(
        context: typer.Context,
        project_path: Annotated[str, typer.Argument()] = ".",
        output_format: UpgradeFormatOption = "console",
        show_progress: UpgradeShowProgressOption = False,
        verbose: UpgradeVerboseOption = False,
    ) -> None:
        set_upgrade_progress(context, show_progress)
        command(context, project_path, output_format, verbose)

    handler = scanning_command if scans else command
    handler.__doc__ = summary
    upgrade_app.command(name)(handler)


add_session_command("apply", upgrade_engine.apply, "Install the current step, then run the test command.", scans=True)
add_session_command("test", upgrade_engine.run_tests, "Run the test command again on the applied step.", scans=False)
add_session_command(
    "rollback",
    upgrade_engine.rollback,
    "Undo the applied step and show it again, to choose once more.",
    scans=True,
)
add_session_command("finish", upgrade_engine.finish, "Stop here and keep what is installed.", scans=False)
add_session_command(
    "abort", upgrade_engine.abort, "Put the project files back as they were at start, and end the session.", scans=False
)
