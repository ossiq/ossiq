"""`ossiq check`: the install gate's verdict for one package, without scanning the project."""

from dataclasses import dataclass
from typing import Literal

import typer

from ossiq.commands.upgrade import NEEDS_ATTENTION_EXIT
from ossiq.domain.common import Command, ProjectPackagesRegistry, UserInterfaceType
from ossiq.service.agent import build_check_decide
from ossiq.service.package import PackageDetailResult, fetch_prospective_detail, parse_package_spec
from ossiq.settings import Settings
from ossiq.sources import project_sources
from ossiq.ui.registry import get_renderer
from ossiq.ui.system import show_operation_progress


@dataclass(frozen=True)
class CommandCheckOptions:
    spec: str
    project_path: str
    registry_type: Literal["npm", "pypi"] | None
    output_format: Literal["console", "agent"] = "console"


def command_check(ctx: typer.Context, options: CommandCheckOptions) -> None:
    """Judge one package before it is installed; exits with `NEEDS_ATTENTION_EXIT` when the verdict is `block`."""
    settings: Settings = ctx.obj
    name, version_range = parse_package_spec(options.spec)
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
            return fetch_prospective_detail(name, sources, sources.settings, version_range=version_range)

    if is_agent:
        detail = fetch()  # stdout carries only the JSON, so no progress
    else:
        with show_operation_progress(settings, f"Checking {options.spec}...") as progress, progress():
            detail = fetch()

    decision = build_check_decide(detail)
    renderer = get_renderer(
        command=Command.CHECK, user_interface_type=UserInterfaceType(options.output_format), settings=settings
    )
    renderer.render(data=decision if is_agent else detail)
    if decision["verdict"] == "block":
        raise typer.Exit(NEEDS_ATTENTION_EXIT)
