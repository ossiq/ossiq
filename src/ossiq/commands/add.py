"""Gated package add command."""

from contextlib import nullcontext
from dataclasses import dataclass
from typing import Literal

import typer

from ossiq.commands.upgrade import NEEDS_ATTENTION_EXIT, stdout_to_stderr
from ossiq.domain.common import Command, ProjectPackagesRegistry, UserInterfaceType
from ossiq.service.agent import build_check_decide
from ossiq.service.package import PackageDetailResult, fetch_prospective_detail
from ossiq.settings import Settings
from ossiq.sources import project_sources
from ossiq.ui.registry import get_renderer
from ossiq.ui.system import show_error, show_operation_progress


@dataclass(frozen=True)
class CommandAddOptions:
    project_path: str
    package_name: str
    registry_type: Literal["npm", "pypi"] | None
    version: str | None = None
    version_range: str | None = None
    force: bool = False
    yes: bool = False
    output_format: Literal["console", "agent"] = "console"


def command_add(ctx: typer.Context, options: CommandAddOptions) -> None:
    """Gated package add: shows health insights and warnings before installing.

    Exits with `NEEDS_ATTENTION_EXIT` when the gate blocks the package and `--force` is not given. With
    `--format agent` stdout carries one JSON object (the check verdict plus what was installed) and the
    package manager's own output goes to stderr.
    """
    settings: Settings = ctx.obj
    is_agent = options.output_format == "agent"
    sources = project_sources.ProjectSources(
        settings=settings,
        project_path=options.project_path,
        production=False,
        narrow_package_registry={"npm": ProjectPackagesRegistry.NPM, "pypi": ProjectPackagesRegistry.PYPI}.get(
            options.registry_type or ""
        ),
    )

    def fetch() -> PackageDetailResult:
        with sources:
            return fetch_prospective_detail(
                options.package_name,
                sources,
                sources.settings,
                requested_version=options.version,
                version_range=options.version_range,
            )

    installed: str | None = None
    with stdout_to_stderr() if is_agent else nullcontext():
        if is_agent:
            detail = fetch()
        else:
            with show_operation_progress(settings, f"Fetching package info for {options.package_name}...") as progress:
                with progress():
                    detail = fetch()
        decision = build_check_decide(detail, "add")
        blocked = decision["verdict"] == "block" and not options.force
        if not is_agent:
            get_renderer(Command.ADD, UserInterfaceType.CONSOLE, settings).render(data=detail)

        if not blocked:
            # None when the gate had no pick: the package manager then chooses, and `installed` stays null.
            version = options.version or (detail.insight.recommended_version if detail.insight else None)
            display_spec = f"{options.package_name}=={version}" if version else options.package_name
            if not options.yes and not typer.confirm(f"\nAdd {display_spec} to your project?"):
                raise typer.Abort()

            # uv/npm/pnpm/pip raise PackageManagerExecutionError (title+hint via error_boundary) and restore the
            # manifest on failure; this fallback only fires for adapters that still just return a code.
            result = sources.packages_manager.install_package(options.package_name, version)
            if result != 0:
                raise typer.Exit(result)
            installed = version

    if is_agent:
        get_renderer(Command.ADD, UserInterfaceType.AGENT, settings).render(data={**decision, "installed": installed})
    if blocked:
        if not is_agent:
            show_error(
                f"Package '{options.package_name}' has critical warnings. Use --force to proceed anyway.",
                title="Blocked",
            )
        raise typer.Exit(NEEDS_ATTENTION_EXIT)
