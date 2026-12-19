"""`ossiq upgrade`: step through the updates `plan` lists, one at a time."""

from __future__ import annotations

import dataclasses
import os
import sys
import webbrowser
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Literal

import typer

from ossiq.commands.plan import check_plan_overrides
from ossiq.domain.common import Command, UserInterfaceType
from ossiq.domain.exceptions import ApplicationError
from ossiq.messages import HELP_UPGRADE_CUTOFF_HELD_FIX_PROMPT
from ossiq.service.update.models import PlanOptions
from ossiq.service.update.plan import plan_from_scan, plan_project
from ossiq.service.upgrade import engine
from ossiq.service.upgrade.engine import Planned, UpgradeEnv
from ossiq.service.upgrade.preview import changelog_fetcher, release_history_fetcher
from ossiq.service.upgrade.target import plan_target
from ossiq.service.upgrade.view import UpgradeView
from ossiq.settings import Settings
from ossiq.ui.registry import get_renderer
from ossiq.ui.renderers.impact_utils import format_cutoff
from ossiq.ui.system import is_interactive, show_error, show_scan_progress

NEEDS_ATTENTION_EXIT = 3
WEB_KEY, QUIT_KEY = "w", "q"
MENU_KEYS = {
    "changelog": "c",
    "apply": "a",
    "test": "t",
    "rollback": "r",
    "skip": "s",
    "continue": "n",
    "finish": "f",
    "abort": "x",
}
MENU_LABELS = {"continue": "next step"}
ENGINE_CALLS: dict[str, Callable[[UpgradeEnv, str], UpgradeView]] = {
    "changelog": engine.changelog,
    "apply": engine.apply,
    "test": engine.run_tests,
    "rollback": engine.rollback,
    "continue": engine.accept,
    "finish": engine.finish,
    "abort": engine.abort,
}


@contextmanager
def stdout_to_stderr() -> Generator[None, None, None]:
    """Send everything written to stdout, including by child processes, to stderr for a while.

    An agent reads JSON from stdout, and npm, uv and the test command write to the same file
    descriptor; redirecting only Python's `sys.stdout` would leave them free to corrupt it.
    """
    sys.stdout.flush()
    saved = os.dup(1)
    os.dup2(2, 1)
    try:
        yield
    finally:
        sys.stdout.flush()
        os.dup2(saved, 1)
        os.close(saved)


def make_env(settings: Settings, output_format: Literal["console", "agent"]) -> UpgradeEnv:
    # On stderr in both formats: it is progress, and an agent reads stdout.
    fetch_changelog = (
        release_history_fetcher()
        if settings.disable_ossiq_api
        else changelog_fetcher(
            settings.http_pool_size,
            on_wait=lambda text: typer.echo(f"  changelog IQ: {text}", err=True),
            base_url=settings.changelogiq_api_url,
        )
    )
    if output_format == "agent":
        return UpgradeEnv(
            settings=settings, plan=lambda options: plan_project(settings, options), fetch_changelog=fetch_changelog
        )

    def plan(options: PlanOptions) -> Planned:
        with show_scan_progress(settings) as progress:
            return plan_project(settings, options, progress)

    return UpgradeEnv(
        settings=settings, plan=plan, on_line=lambda line: typer.echo(f"    {line}"), fetch_changelog=fetch_changelog
    )


def emit(ctx: typer.Context, view: UpgradeView, output_format: Literal["console", "agent"]) -> None:
    """Render the view; exit 3 when the step needs the user, so a script or an agent can branch on it."""
    get_renderer(Command.UPGRADE, UserInterfaceType(output_format), ctx.obj).render(data=view)
    if view.attention:
        raise typer.Exit(NEEDS_ATTENTION_EXIT)


def run_engine(
    ctx: typer.Context,
    output_format: Literal["console", "agent"],
    call: Callable[[UpgradeEnv], UpgradeView],
    interactive_path: str | None = None,
) -> None:
    """Run one engine call and show its view; with *interactive_path*, carry on as a menu in that project."""
    env = make_env(ctx.obj, output_format)
    with stdout_to_stderr() if output_format == "agent" else nullcontext():
        view = call(env)
    if interactive_path is not None:
        run_interactive(ctx, env, view, interactive_path)
    else:
        emit(ctx, view, output_format)


def menu_keys(commands: tuple[str, ...]) -> dict[str, str]:
    """Key → action for what the view offers; `web` comes with `changelog`."""
    by_key = {MENU_KEYS[c]: c for c in commands if c in MENU_KEYS}
    if "changelog" in commands:
        by_key[WEB_KEY] = "web"
    return by_key


def menu_line(commands: tuple[str, ...]) -> str:
    entries = [*menu_keys(commands).items(), (QUIT_KEY, "quit")]
    return "  " + "   ".join(f"{key} {MENU_LABELS.get(name, name)}" for key, name in entries)


def run_interactive(ctx: typer.Context, env: UpgradeEnv, view: UpgradeView, project_path: str) -> None:
    """Show the step, ask what to do with it, and repeat until the session ends or the user quits.

    Each choice calls the engine function its subcommand calls, so the menu holds no logic of its own.
    Quitting leaves the session as it is; `continue --interactive` picks it up again.
    """
    renderer = get_renderer(Command.UPGRADE, UserInterfaceType.CONSOLE, ctx.obj)
    while True:
        renderer.render(data=dataclasses.replace(view, commands=()))
        if not view.commands:
            return
        by_key = menu_keys(view.commands)
        typer.echo(menu_line(view.commands))
        key = ask_key([*by_key, QUIT_KEY])
        if key == QUIT_KEY:
            typer.echo("Session kept. Resume it with `ossiq upgrade continue --interactive`.")
            return
        try:
            view = choose(env, by_key[key], project_path, view)
        except ApplicationError as exc:
            show_error(str(exc), title=exc.title, hint=exc.hint)


def ask_key(allowed: list[str]) -> str:
    while True:
        key = typer.prompt("Choose").strip().lower()
        if key in allowed:
            return key
        typer.echo(f"  Pick one of: {', '.join(allowed)}")


def choose(env: UpgradeEnv, command: str, project_path: str, view: UpgradeView) -> UpgradeView:
    """Do what the menu entry says; return the view to show next."""
    if command == "web":
        open_web(project_path, env.settings)
        return view
    if command == "skip":
        reason = typer.prompt("Why (optional)", default="", show_default=False).strip()
        return engine.skip(env, project_path, reason or None)
    if command == "abort" and not typer.confirm("Put the project files back as they were and end the session?"):
        return view
    return ENGINE_CALLS[command](env, project_path)


def open_web(project_path: str, settings: Settings) -> None:
    for package, url in engine.web_links(settings, project_path, use_api=not settings.disable_ossiq_api):
        typer.echo(f"{package.name}: {url}")
        webbrowser.open(url)


def first_plan(env: UpgradeEnv, options: PlanOptions) -> Planned:
    """Plan the project once and check the user's overrides against that plan.

    The engine takes the result as `planned=`, so the checks run on the first plan only and nothing
    scans twice.
    """
    planned = env.plan(options)
    check_plan_overrides(*planned, options)
    return planned


def offer_cve_fix_exemptions(planned: Planned, options: PlanOptions) -> tuple[Planned, PlanOptions]:
    """Ask, per CVE fix the release cutoff refuses, whether to exempt that one release; re-plan with each yes.

    A yes becomes an `--override`, the same consent a user can type, so the session keeps it when it
    re-plans and the package manager writes the exception on install. The scan is reused, not repeated.

    Args:
        planned: The first plan and the scan it came from.
        options: The options it was planned with.

    Returns:
        The plan and options to start the session with; unchanged when every answer is no.
    """
    sources, scan_result, plan = planned
    accepted: list[tuple[str, str]] = []
    for fix in plan.held_cve_fixes:
        question = HELP_UPGRADE_CUTOFF_HELD_FIX_PROMPT.format(
            package=fix.package_name,
            installed=fix.installed_version,
            fixes=", ".join(fix.fixes),
            version=fix.version,
            setting=fix.enforced_by,
            cutoff=format_cutoff(fix.cutoff) if fix.cutoff is not None else "—",
            exception_setting=fix.exception_setting,
        )
        if typer.confirm(question, default=False, err=True):
            accepted.append((fix.package_name, fix.version))
    if not accepted:
        return planned, options
    options = dataclasses.replace(options, overrides=(*options.overrides, *accepted))
    return plan_from_scan(sources, scan_result, options), options


def aim(
    env: UpgradeEnv, options: PlanOptions, to: str | None
) -> tuple[Planned, PlanOptions, Mapping[str, str] | None] | UpgradeView:
    """Plan the project, and with `--to` re-plan toward that target.

    Returns:
        The plan, the options to keep, and the packages to queue (None for all); or the view that says
        why the target cannot be reached.
    """
    planned = first_plan(env, options)
    if to is None:
        return planned, options, None
    return plan_target(planned, options, to)


def command_upgrade_plan(
    ctx: typer.Context, options: PlanOptions, output_format: Literal["console", "agent"], to: str | None = None
) -> None:
    """Show the steps and the holds, and save nothing."""

    def show(env: UpgradeEnv) -> UpgradeView:
        aimed = aim(env, options, to)
        if isinstance(aimed, UpgradeView):
            return aimed
        planned, plan_options, moves = aimed
        return engine.plan(env, plan_options, planned=planned, moves=moves)

    run_engine(ctx, output_format, show)


def command_upgrade_start(
    ctx: typer.Context,
    options: PlanOptions,
    *,
    package: str | None,
    limit: int | None,
    test_command: str | None,
    output_format: Literal["console", "agent"],
    interactive: bool = False,
    to: str | None = None,
) -> None:

    def start(env: UpgradeEnv) -> UpgradeView:
        # Refuse before the scan, not after it: a session in the way makes the scan wasted work.
        engine.require_no_session(Path(options.project_path))
        aimed = aim(env, options, to)
        if isinstance(aimed, UpgradeView):
            return aimed
        planned, start_options, moves = aimed
        # Only a person at a console can consent; an agent or a pipe gets the command in the output instead.
        # A target queues its own moves only, so an exempted CVE fix would not be queued with them.
        if to is None and output_format == "console" and is_interactive():
            planned, start_options = offer_cve_fix_exemptions(planned, options)
        return engine.start(
            env,
            start_options,
            package=package,
            moves=moves,
            limit=limit,
            test_command=test_command,
            planned=planned,
        )

    run_engine(ctx, output_format, start, options.project_path if interactive else None)


def command_upgrade(
    ctx: typer.Context,
    run: Callable[[UpgradeEnv, str], UpgradeView],
    project_path: str,
    output_format: Literal["console", "agent"],
    interactive: bool = False,
) -> None:
    run_engine(ctx, output_format, lambda env: run(env, project_path), project_path if interactive else None)


def command_upgrade_changelog(
    ctx: typer.Context, project_path: str, web: bool, output_format: Literal["console", "agent"]
) -> None:
    """Show the current step's changelogs, or with *web* open them in the browser instead."""
    if web:
        open_web(project_path, ctx.obj)
        return
    command_upgrade(ctx, engine.changelog, project_path, output_format)
