"""`ossiq check`: the install gate's verdict for one package, without scanning the project."""

from dataclasses import dataclass
from typing import Literal

import typer

from ossiq.commands.upgrade import NEEDS_ATTENTION_EXIT
from ossiq.domain.common import Command, UserInterfaceType
from ossiq.service.agent.install import build_check_decide
from ossiq.service.package.models import PackageDetailResult
from ossiq.service.package.prospective import check_detail
from ossiq.settings import Settings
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
    is_agent = options.output_format == "agent"

    def fetch() -> PackageDetailResult:
        return check_detail(settings, options.spec, options.project_path, options.registry_type)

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
