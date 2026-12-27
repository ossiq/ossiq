"""Options and error handling shared by the CLI commands."""

from collections.abc import Generator
from contextlib import contextmanager
from typing import Annotated, Literal

import typer

from ossiq.commands.plan import (
    check_override_ignore_conflict,
    check_strategy_override_ignore_conflict,
    parse_override_specs,
)
from ossiq.domain.common import CapReach
from ossiq.domain.exceptions import ApplicationError
from ossiq.messages import (
    HELP_ALLOW_PARTIAL,
    HELP_IGNORE_PACKAGE,
    HELP_OVERRIDE_PACKAGE,
    HELP_PIN_ALL,
    HELP_PRODUCTION_ONLY,
    HELP_RAISE_CAPS_TO,
    HELP_REGISTRY_TYPE,
    HELP_REWRITE_VERSIONS,
    HELP_STRATEGY_OVERRIDE,
    HELP_UPDATE_STRATEGY,
)
from ossiq.service.update.models import PlanOptions
from ossiq.settings import Settings
from ossiq.strategy.overrides import parse_overrides, parse_strategy
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.ui.system import show_error

# Declared once and reused by all six commands that accept a strategy. Hand-copied option
# declarations were the reason a seventh command would have been easy to get subtly wrong.
UpdateStrategyOption = Annotated[str, typer.Option("--update-strategy", help=HELP_UPDATE_STRATEGY)]
StrategyOverrideOption = Annotated[list[str] | None, typer.Option("--strategy-override", help=HELP_STRATEGY_OVERRIDE)]
RegistryTypeOption = Annotated[
    Literal["npm", "pypi"] | None, typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE)
]
AllowPrereleaseOption = Annotated[
    bool, typer.Option("--allow-prerelease", help="Include pre-release versions in drift calculations")
]
AllowPrereleasePackageOption = Annotated[
    list[str] | None,
    typer.Option("--allow-prerelease-package", help="Allow pre-release for a specific package (repeatable)"),
]
ProductionOption = Annotated[bool, typer.Option("--production", help=HELP_PRODUCTION_ONLY)]
IgnoreOption = Annotated[list[str] | None, typer.Option("--ignore", "-i", help=HELP_IGNORE_PACKAGE)]
PinAllOption = Annotated[bool, typer.Option("--pin-all", help=HELP_PIN_ALL)]
RewriteVersionsOption = Annotated[bool, typer.Option("--rewrite-versions", help=HELP_REWRITE_VERSIONS)]
RaiseCapsToOption = Annotated[CapReach | None, typer.Option("--raise-caps-to", help=HELP_RAISE_CAPS_TO)]
OverrideOption = Annotated[list[str] | None, typer.Option("--override", help=HELP_OVERRIDE_PACKAGE)]
AllowPartialOption = Annotated[bool, typer.Option("--allow-partial", help=HELP_ALLOW_PARTIAL)]


def resolve_strategy(
    update_strategy: str,
    strategy_override: list[str] | None,
    ignore: list[str] | None,
) -> tuple[UpdateStrategy, tuple[tuple[str, UpdateStrategy], ...]]:
    """Parse and validate a command's strategy options together.

    The CLI boundary for `strategy/`'s pure parsers: turns their ValueError into
    typer.BadParameter, and rejects a package that is both overridden and ignored.

    Args:
        update_strategy: Raw `--update-strategy` value.
        strategy_override: Raw repeated `--strategy-override` values, or None.
        ignore: Raw repeated `--ignore` values, or None.

    Returns:
        (run default tier, per-package override pairs).

    Raises:
        typer.BadParameter: On an unknown tier, a malformed override, or an override/ignore clash.
    """
    try:
        default = parse_strategy(update_strategy)
        overrides = parse_overrides(strategy_override)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    check_strategy_override_ignore_conflict(overrides, tuple(ignore or []))
    return default, overrides


def plan_options(
    project_path: str,
    registry_type: Literal["npm", "pypi"] | None,
    allow_prerelease: bool,
    allow_prerelease_package: list[str] | None,
    production: bool,
    update_strategy: str,
    strategy_override: list[str] | None,
    ignore: list[str] | None,
    pin_all: bool,
    rewrite_versions: bool,
    override: list[str] | None,
    allow_partial: bool,
    raise_caps_to: CapReach | None,
) -> PlanOptions:
    """Validate the flags every planning command shares and build the options they plan with.

    Raises:
        typer.BadParameter: On an unknown registry or tier, a malformed `--override` or
            `--strategy-override`, or a package that is both overridden and ignored.
    """
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")
    overrides = parse_override_specs(override)
    check_override_ignore_conflict(overrides, tuple(ignore or []))
    default_strategy, strategy_overrides = resolve_strategy(update_strategy, strategy_override, ignore)
    return PlanOptions(
        project_path=project_path,
        registry_type=registry_type,
        allow_prerelease=allow_prerelease,
        allow_prerelease_packages=tuple(allow_prerelease_package or []),
        production=production,
        update_strategy=default_strategy,
        strategy_overrides=strategy_overrides,
        ignore_packages=tuple(ignore or []),
        pin_all=pin_all,
        rewrite_versions=rewrite_versions,
        overrides=overrides,
        allow_partial=allow_partial,
        raise_caps_to=raise_caps_to,
    )


@contextmanager
def error_boundary(settings: Settings) -> Generator[None, None, None]:
    """Catch domain and unexpected errors and show a Rich panel."""
    try:
        yield
    except (typer.Exit, typer.Abort):
        raise
    except ApplicationError as exc:
        if settings.traceback:
            raise
        # ApplicationError declares both as class attributes, so they're always present; the
        # panel renders them as three parts where mcp/server.py uses exc.render()'s plain text.
        show_error(str(exc), title=exc.title, hint=exc.hint)
        raise typer.Exit(1) from None
    except Exception as exc:
        if settings.traceback:
            raise
        show_error(
            f"{type(exc).__name__}: {exc}\n\n"
            "ossiq hit an error it did not expect — this is likely a bug in ossiq, "
            "not a problem with your project.",
            title="Unexpected Error",
            hint=(
                "Re-run with --traceback to see where it failed, and please report it at "
                "https://github.com/ossiq/ossiq/issues so it can be fixed."
            ),
        )
        raise typer.Exit(1) from None
