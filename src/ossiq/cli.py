"""Console script for ossiq."""

import functools
import importlib.metadata
import logging
import os
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Literal, cast

import typer
from rich.console import Console

# A module import beside the name import below: tests redirect LEGACY_CONFIG_PATH at runtime.
import ossiq.settings as settings_module
from ossiq.clients import install_requests_cache, remove_legacy_cache
from ossiq.commands.add import CommandAddOptions, command_add
from ossiq.commands.auth import (
    CommandAuthLoginOptions,
    command_auth_login,
    command_auth_logout,
    command_auth_status,
    resolve_github_login,
)
from ossiq.commands.check import CommandCheckOptions, command_check
from ossiq.commands.export import CommandExportOptions, command_export
from ossiq.commands.html import CommandHtmlOptions, command_html
from ossiq.commands.info import CommandInfoOptions, command_info
from ossiq.commands.install import install_app
from ossiq.commands.plan import (
    check_override_ignore_conflict,
    check_strategy_override_ignore_conflict,
    command_apply,
    command_plan,
    parse_override_specs,
)
from ossiq.commands.status import CommandStatusOptions, command_status
from ossiq.commands.update_context import CommandUpdateContextOptions, command_update_context
from ossiq.commands.upgrade import (
    command_upgrade,
    command_upgrade_changelog,
    command_upgrade_plan,
    command_upgrade_start,
)
from ossiq.domain.exceptions import ApplicationError, InvalidConfiguration
from ossiq.hook import main as hook_main
from ossiq.mcp.server import serve as serve_mcp
from ossiq.messages import (
    ARGS_HELP_CACHE_DESTINATION,
    ARGS_HELP_CACHE_TTL,
    ARGS_HELP_CONFIG,
    ARGS_HELP_COOLDOWN_PERIOD,
    ARGS_HELP_CUTOFF_DATE,
    ARGS_HELP_DEBUG,
    ARGS_HELP_DISABLE_OSSIQ_API,
    ARGS_HELP_ENGINE,
    ARGS_HELP_GITHUB_TOKEN,
    ARGS_HELP_HTTP_POOL_SIZE,
    ARGS_HELP_OUTPUT,
    ARGS_HELP_PROBE_RUNTIME,
    ARGS_HELP_SILENT,
    ARGS_HELP_STABILITY,
    ARGS_HELP_STABILITY_CACHE_TTL,
    ARGS_HELP_STABILITY_RESPONSIVENESS,
    ERROR_UPGRADE_HOLD_NEEDS_REASON,
    ERROR_UPGRADE_TO_PACKAGE,
    HELP_ADD_FORCE,
    HELP_ADD_FORMAT,
    HELP_ADD_PACKAGE_NAME,
    HELP_ADD_VERSION,
    HELP_ADD_YES,
    HELP_ALLOW_PARTIAL,
    HELP_CHECK_FORMAT,
    HELP_CHECK_SPEC,
    HELP_EXPORT_FULL,
    HELP_HOOK_AGENT,
    HELP_IGNORE_PACKAGE,
    HELP_LAG_THRESHOULD,
    HELP_OVERRIDE_PACKAGE,
    HELP_PACKAGE_NAME,
    HELP_PIN_ALL,
    HELP_PRODUCTION_ONLY,
    HELP_REGISTRY_TYPE,
    HELP_REWRITE_VERSIONS,
    HELP_SCHEMA_VERSION,
    HELP_STATUS_FULL,
    HELP_STRATEGY_OVERRIDE,
    HELP_TEXT,
    HELP_UPDATE_CONTEXT_TO,
    HELP_UPDATE_STRATEGY,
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
)
from ossiq.service.github_auth import find_token_source
from ossiq.service.package import parse_package_spec
from ossiq.service.update.models import PlanOptions
from ossiq.service.upgrade import engine as upgrade_engine
from ossiq.service.upgrade.view import UpgradeView
from ossiq.settings import Settings
from ossiq.strategy.overrides import parse_overrides, parse_strategy
from ossiq.strategy.pyramid import UpdateStrategy
from ossiq.timeutil import cutoff_datetime_from_iso_date
from ossiq.ui.system import show_error, show_settings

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
    )


app = typer.Typer()
console = Console()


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


def requires_github_login[**P, R](command: Callable[P, R]) -> Callable[P, R]:
    """Resolve the GitHub token before a scan command's body runs, logging in first when needed.

    Runs once typer has parsed the arguments, so `--help` or a mistyped flag never starts a login.
    The command must take its context as a parameter named `context`, as every command here does.
    """

    @functools.wraps(command)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        # Not an isinstance check: typer hands commands its base Context, not the `typer.Context` subclass.
        context = cast(typer.Context, kwargs["context"])
        with error_boundary(context.obj):
            resolve_github_login(context)
        return command(*args, **kwargs)

    return wrapper


app.add_typer(install_app, name="install")

auth_app = typer.Typer(name="auth", help="Log in to GitHub to raise the API rate limit.")
app.add_typer(auth_app, name="auth")


@auth_app.command("login")
def auth_login(
    context: typer.Context,
    no_wait: Annotated[
        bool,
        typer.Option("--no-wait", help="Print the code and exit (status 75) instead of waiting for the approval."),
    ] = False,
    resume: Annotated[
        bool,
        typer.Option("--resume", help="Finish a login that was started earlier, e.g. by a command with no terminal."),
    ] = False,
):
    """Log in to GitHub with a one-time code: raises the API limit from 60 to 5,000 requests/hour.

    Exits with status 75 when the code still has to be approved and this command is not waiting for it.
    """
    with error_boundary(context.obj):
        command_auth_login(ctx=context, options=CommandAuthLoginOptions(no_wait=no_wait, resume=resume))


@auth_app.command("status")
def auth_status(context: typer.Context):
    """Show which GitHub token is in use, where it came from and who it belongs to."""
    with error_boundary(context.obj):
        command_auth_status(ctx=context)


@auth_app.command("logout")
def auth_logout(context: typer.Context):
    """Remove the stored GitHub login from this machine (it stays listed on GitHub until revoked there)."""
    with error_boundary(context.obj):
        command_auth_logout(ctx=context)


def version_callback(value: bool):
    """
    Extract package version from metadata
    """

    if value:
        version = importlib.metadata.version("ossiq")
        print(f"ossiq version: {version}")
        raise typer.Exit()


def parse_engine_options(values: list[str]) -> dict[str, str]:
    """Turn repeated `--engine node=20.11.0` options into `{"node": "20.11.0"}`.

    Raises:
        typer.BadParameter: A value that isn't ENGINE=VERSION.
    """
    versions: dict[str, str] = {}
    for value in values:
        engine_key, separator, version = value.partition("=")
        if not separator or not engine_key.strip() or not version.strip():
            raise typer.BadParameter(f"expected ENGINE=VERSION, got {value!r}", param_hint="--engine")
        versions[engine_key.strip()] = version.strip()
    return versions


@app.callback(invoke_without_command=True)
def main(
    context: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option("--config", help=ARGS_HELP_CONFIG),
    ] = None,
    github_token: Annotated[
        str | None,
        typer.Option("--github-token", "-T", envvar=f"{Settings.ENV_PREFIX}GITHUB_TOKEN", help=ARGS_HELP_GITHUB_TOKEN),
    ] = None,
    verbose: Annotated[
        bool | None,
        typer.Option(
            "--verbose",
            "-v",
            envvar=f"{Settings.ENV_PREFIX}VERBOSE",
            help=f"Enable verbose output. Overrides {Settings.ENV_PREFIX}VERBOSE env var.",
        ),
    ] = None,
    silent: Annotated[
        bool | None,
        typer.Option("--silent", envvar=f"{Settings.ENV_PREFIX}SILENT", help=ARGS_HELP_SILENT),
    ] = None,
    debug: Annotated[
        bool | None,
        typer.Option(
            "--debug",
            "-d",
            envvar=f"{Settings.ENV_PREFIX}DEBUG",
            help=ARGS_HELP_DEBUG,
        ),
    ] = None,
    traceback_flag: Annotated[
        bool | None,
        typer.Option(
            "--traceback",
            help="Print full traceback on error instead of the summary panel.",
        ),
    ] = None,
    cache_destination: Annotated[
        str | None,
        typer.Option(
            "--cache-destination", envvar=f"{Settings.ENV_PREFIX}CACHE_DESTINATION", help=ARGS_HELP_CACHE_DESTINATION
        ),
    ] = None,
    cache_ttl: Annotated[
        int | None,
        typer.Option("--cache-ttl", envvar=f"{Settings.ENV_PREFIX}CACHE_TTL", help=ARGS_HELP_CACHE_TTL),
    ] = None,
    stability_cache_ttl: Annotated[
        int | None,
        typer.Option(
            "--stability-cache-ttl",
            envvar=f"{Settings.ENV_PREFIX}STABILITY_CACHE_TTL",
            help=ARGS_HELP_STABILITY_CACHE_TTL,
        ),
    ] = None,
    no_cache: Annotated[
        bool,
        typer.Option("--no-cache", help="Disable persistent HTTP cache for this run."),
    ] = False,
    http_pool_size: Annotated[
        int | None,
        typer.Option(
            "--http-pool-size", min=1, envvar=f"{Settings.ENV_PREFIX}HTTP_POOL_SIZE", help=ARGS_HELP_HTTP_POOL_SIZE
        ),
    ] = None,
    cutoff_date: Annotated[
        str | None,
        typer.Option(
            "--cutoff-date",
            "-C",
            envvar=f"{Settings.ENV_PREFIX}CUTOFF_DATE",
            help=ARGS_HELP_CUTOFF_DATE,
        ),
    ] = None,
    cooldown_period: Annotated[
        int | None,
        typer.Option(
            "--cooldown-period",
            envvar=f"{Settings.ENV_PREFIX}COOLDOWN_PERIOD",
            help=ARGS_HELP_COOLDOWN_PERIOD,
        ),
    ] = None,
    disable_ossiq_api: Annotated[
        bool | None,
        typer.Option(
            "--disable-ossiq-api",
            envvar=f"{Settings.ENV_PREFIX}DISABLE_OSSIQ_API",
            help=ARGS_HELP_DISABLE_OSSIQ_API,
        ),
    ] = None,
    stability: Annotated[
        bool | None,
        typer.Option(
            "--stability/--no-stability",
            envvar=f"{Settings.ENV_PREFIX}STABILITY",
            help=ARGS_HELP_STABILITY,
        ),
    ] = None,
    stability_responsiveness: Annotated[
        bool | None,
        typer.Option(
            "--stability-responsiveness/--no-stability-responsiveness",
            envvar=f"{Settings.ENV_PREFIX}STABILITY_RESPONSIVENESS",
            help=ARGS_HELP_STABILITY_RESPONSIVENESS,
        ),
    ] = None,
    probe_runtime: Annotated[
        bool | None,
        typer.Option(
            "--probe-runtime/--no-probe-runtime",
            envvar=f"{Settings.ENV_PREFIX}PROBE_RUNTIME",
            help=ARGS_HELP_PROBE_RUNTIME,
        ),
    ] = None,
    engine: Annotated[
        list[str] | None,
        typer.Option("--engine", metavar="ENGINE=VERSION", help=ARGS_HELP_ENGINE),
    ] = None,
    version: Annotated[  # pylint: disable=unused-argument
        bool,
        typer.Option(
            "--version",
            callback=version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = False,
):
    """
    Main callback. Loads the configuration and stores it in the context.
    """
    if config is not None and not config.exists():
        raise typer.BadParameter(f"Config file not found: {config}", param_hint="--config")

    # 1. Load settings from the config file; env vars override file values (pydantic-settings)
    try:
        settings = Settings.load(config)
    except InvalidConfiguration as exc:
        # Before any settings exist, so error_boundary (which reads --traceback from them) cannot run yet.
        show_error(str(exc), title=exc.title, hint=exc.hint)
        raise typer.Exit(1) from None

    # 2. Collect CLI arguments that will override env vars
    cli_overrides = {
        "github_token": github_token,
        "verbose": verbose,
        "silent": silent,
        "debug": debug,
        "traceback": traceback_flag,
        "cache_destination": cache_destination,
        "cache_ttl": cache_ttl,
        "stability_cache_ttl": stability_cache_ttl,
        "http_pool_size": http_pool_size,
        "cutoff_date": cutoff_datetime_from_iso_date(cutoff_date) if cutoff_date else None,
        "cooldown_period": cooldown_period,
        "disable_ossiq_api": disable_ossiq_api,
        "stability": stability,
        "stability_responsiveness": stability_responsiveness,
        "probe_runtime": probe_runtime,
        "engine_versions": parse_engine_options(engine) if engine else None,
    }
    # Filter out None values so we only override with explicitly provided options
    update_data = {k: v for k, v in cli_overrides.items() if v is not None}

    # 3. Create a new, immutable settings object with the overrides
    settings = settings.model_copy(update=update_data)
    context.obj = settings

    if settings.debug:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s [%(levelname)s] %(filename)s (%(funcName)s) %(name)s: %(message)s",
        )

    if settings.verbose:
        show_settings(context, "Settings", settings.model_dump(), token_source=find_token_source(settings, os.environ))

    if not no_cache:
        cache_file = install_requests_cache(
            settings.cache_destination, settings.cache_ttl, settings.stability_cache_ttl, settings.github_api_url
        )
        legacy_cache = settings_module.LEGACY_CONFIG_PATH.parent / "cache.sqlite3"
        freed = remove_legacy_cache(legacy_cache, cache_file)
        if freed:
            # stderr: stdout carries the MCP protocol and the agent/JSON output.
            typer.echo(
                f"Removed the old HTTP cache {legacy_cache} ({freed / 1_000_000:,.0f} MB); "
                f"ossiq now caches in {cache_file}.",
                err=True,
            )

    if context.invoked_subcommand is None:
        with error_boundary(settings):
            resolve_github_login(context)
        command_status(ctx=context, options=CommandStatusOptions(project_path="."))


@app.command()
def help():  # pylint: disable=redefined-builtin
    """Console script for ossiq."""
    console.print(HELP_TEXT)


@app.command()
def mcp(context: typer.Context):
    """Run a local stdio MCP server exposing OSS IQ decisions to AI agents."""
    serve_mcp(context.obj)


@app.command()
def hook(
    agent: Annotated[Literal["claude", "copilot", "codex"], typer.Option("--agent", help=HELP_HOOK_AGENT)] = "claude",
):
    """Agent pre-tool hook: read a tool call on stdin, deny raw package-manager changes."""
    # `ossiq.__main__` runs this without loading the CLI; the command here is what `--help` lists.
    raise typer.Exit(hook_main(["--agent", agent]))


@app.command()
@requires_github_login
def status(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    lag_threshold_days: Annotated[str, typer.Option("--lag-threshold-delta", "-l", help=HELP_LAG_THRESHOULD)] = "1y",
    production: Annotated[bool, typer.Option("--production", help=HELP_PRODUCTION_ONLY)] = False,
    allow_prerelease: Annotated[
        bool, typer.Option("--allow-prerelease", help="Include pre-release versions in drift calculations")
    ] = False,
    allow_prerelease_package: Annotated[
        list[str] | None,
        typer.Option("--allow-prerelease-package", help="Allow pre-release for a specific package (repeatable)"),
    ] = None,
    registry_type: Annotated[
        Literal["npm", "pypi"] | None,
        typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE),
    ] = None,
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    full: Annotated[bool, typer.Option("--full", help=HELP_STATUS_FULL)] = False,
    ignore: Annotated[
        list[str] | None,
        typer.Option("--ignore", "-i", help=HELP_IGNORE_PACKAGE),
    ] = None,
    output_format: Annotated[
        Literal["console", "agent"],
        typer.Option("--format", "-f", help="Output format: console (human) or agent (compact JSON decision)"),
    ] = "console",
    allow_partial: Annotated[bool, typer.Option("--allow-partial", help=HELP_ALLOW_PARTIAL)] = False,
):
    """
    Show dependency health: drift, CVEs, and solver recommendations.
    """
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")

    default_strategy, strategy_overrides = resolve_strategy(update_strategy, strategy_override, ignore)

    with error_boundary(context.obj):
        command_status(
            ctx=context,
            options=CommandStatusOptions(
                project_path=project_path,
                lag_threshold_days=lag_threshold_days,
                production=production,
                allow_prerelease=allow_prerelease,
                allow_prerelease_packages=tuple(allow_prerelease_package or []),
                registry_type=registry_type,
                update_strategy=default_strategy,
                strategy_overrides=strategy_overrides,
                ignore_packages=tuple(ignore or []),
                output_format=output_format,
                full=full,
                allow_partial=allow_partial,
            ),
        )


@app.command()
@requires_github_login
def html(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    lag_threshold_days: Annotated[str, typer.Option("--lag-threshold-delta", "-l", help=HELP_LAG_THRESHOULD)] = "1y",
    production: Annotated[bool, typer.Option("--production", help=HELP_PRODUCTION_ONLY)] = False,
    allow_prerelease: Annotated[
        bool, typer.Option("--allow-prerelease", help="Include pre-release versions in drift calculations")
    ] = False,
    allow_prerelease_package: Annotated[
        list[str] | None,
        typer.Option("--allow-prerelease-package", help="Allow pre-release for a specific package (repeatable)"),
    ] = None,
    registry_type: Annotated[
        Literal["npm", "pypi"] | None,
        typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE),
    ] = None,
    output: Annotated[
        str,
        typer.Option("--output", "-o", envvar=f"{Settings.ENV_PREFIX}OUTPUT", help=ARGS_HELP_OUTPUT),
    ] = "./ossiq_scan_report_{project_name}.html",
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    ignore: Annotated[
        list[str] | None,
        typer.Option("--ignore", "-i", help=HELP_IGNORE_PACKAGE),
    ] = None,
):
    """
    Generate an HTML dependency health report.
    """
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")

    default_strategy, strategy_overrides = resolve_strategy(update_strategy, strategy_override, ignore)

    with error_boundary(context.obj):
        command_html(
            ctx=context,
            options=CommandHtmlOptions(
                project_path=project_path,
                lag_threshold_days=lag_threshold_days,
                production=production,
                allow_prerelease=allow_prerelease,
                allow_prerelease_packages=tuple(allow_prerelease_package or []),
                registry_type=registry_type,
                output_destination=output,
                update_strategy=default_strategy,
                strategy_overrides=strategy_overrides,
                ignore_packages=tuple(ignore or []),
            ),
        )


@app.command()
@requires_github_login
def export(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: Annotated[
        Literal["npm", "pypi"] | None, typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE)
    ] = None,
    allow_prerelease: Annotated[
        bool, typer.Option("--allow-prerelease", help="Include pre-release versions in drift calculations")
    ] = False,
    allow_prerelease_package: Annotated[
        list[str] | None,
        typer.Option("--allow-prerelease-package", help="Allow pre-release for a specific package (repeatable)"),
    ] = None,
    output: Annotated[
        str, typer.Option("--output", "-o", envvar=f"{Settings.ENV_PREFIX}OUTPUT", help=ARGS_HELP_OUTPUT)
    ] = "./ossiq_export_report_{project_name}.json",
    production: Annotated[bool, typer.Option("--production", help=HELP_PRODUCTION_ONLY)] = False,
    schema_version: Annotated[
        Literal["1.5", "1.6", "1.7", "1.8"] | None,
        typer.Option("--schema-version", "-s", envvar=f"{Settings.ENV_PREFIX}SCHEMA_VERSION", help=HELP_SCHEMA_VERSION),
    ] = None,
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    ignore: Annotated[
        list[str] | None,
        typer.Option("--ignore", "-i", help=HELP_IGNORE_PACKAGE),
    ] = None,
    allow_partial: Annotated[bool, typer.Option("--allow-partial", help=HELP_ALLOW_PARTIAL)] = False,
    full: Annotated[bool, typer.Option("--full", help=HELP_EXPORT_FULL)] = False,
):
    """
    Export project metrics to a file
    """
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")

    default_strategy, strategy_overrides = resolve_strategy(update_strategy, strategy_override, ignore)

    with error_boundary(context.obj):
        command_export(
            ctx=context,
            options=CommandExportOptions(
                project_path=project_path,
                registry_type=registry_type,
                production=production,
                output_destination=output,
                schema_version=schema_version,
                allow_partial=allow_partial,
                allow_prerelease=allow_prerelease,
                allow_prerelease_packages=tuple(allow_prerelease_package or []),
                update_strategy=default_strategy,
                strategy_overrides=strategy_overrides,
                ignore_packages=tuple(ignore or []),
                full=full,
            ),
        )


@app.command()
@requires_github_login
def info(
    context: typer.Context,
    package_name: Annotated[str, typer.Argument(help=HELP_PACKAGE_NAME)],
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: Annotated[
        Literal["npm", "pypi"] | None,
        typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE),
    ] = None,
    allow_prerelease: Annotated[
        bool, typer.Option("--allow-prerelease", help="Include pre-release versions in drift calculations")
    ] = False,
    allow_prerelease_package: Annotated[
        list[str] | None,
        typer.Option("--allow-prerelease-package", help="Allow pre-release for a specific package (repeatable)"),
    ] = None,
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    ignore: Annotated[
        list[str] | None,
        typer.Option("--ignore", "-i", help=HELP_IGNORE_PACKAGE),
    ] = None,
    output_format: Annotated[
        Literal["console", "agent"],
        typer.Option("--format", "-f", help="Output format: console (human) or agent (compact JSON decision)"),
    ] = "console",
):
    """
    Deep-dive into a single package: drift status, CVEs, and transitive vulnerabilities.
    """
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")

    default_strategy, strategy_overrides = resolve_strategy(update_strategy, strategy_override, ignore)

    with error_boundary(context.obj):
        command_info(
            ctx=context,
            options=CommandInfoOptions(
                project_path=project_path,
                package_name=package_name,
                registry_type=registry_type,
                allow_prerelease=allow_prerelease,
                allow_prerelease_packages=tuple(allow_prerelease_package or []),
                update_strategy=default_strategy,
                strategy_overrides=strategy_overrides,
                ignore_packages=tuple(ignore or []),
                output_format=output_format,
            ),
        )


@app.command()
def check(
    context: typer.Context,
    spec: Annotated[str, typer.Argument(help=HELP_CHECK_SPEC)],
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: Annotated[
        Literal["npm", "pypi"] | None,
        typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE),
    ] = None,
    output_format: Annotated[
        Literal["console", "agent"],
        typer.Option("--format", "-f", help=HELP_CHECK_FORMAT),
    ] = "console",
):
    """
    Judge one package before installing it: allow, warn or block.

    Reads the registry, advisories, maintenance verdict and `.ossiq.yaml` for the package alone, without
    scanning the project, and never waits on a GitHub login. Exits with status 3 when the verdict is block.
    """
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")

    with error_boundary(context.obj):
        command_check(
            ctx=context,
            options=CommandCheckOptions(
                spec=spec, project_path=project_path, registry_type=registry_type, output_format=output_format
            ),
        )


@app.command()
def add(
    context: typer.Context,
    package_name: Annotated[str, typer.Argument(help=HELP_ADD_PACKAGE_NAME)],
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: Annotated[
        Literal["npm", "pypi"] | None,
        typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE),
    ] = None,
    version: Annotated[
        str | None,
        typer.Option("--version", "-v", help=HELP_ADD_VERSION),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help=HELP_ADD_FORCE),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help=HELP_ADD_YES),
    ] = False,
    output_format: Annotated[
        Literal["console", "agent"],
        typer.Option("--format", "-f", help=HELP_ADD_FORMAT),
    ] = "console",
):
    """
    Preview package health metrics and add it to your project after confirmation.

    Fetches CVEs, download counts, maintainer info, and health warnings before
    prompting. Blocks on critical warnings unless --force is passed, with exit status 3.
    """
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")
    name, version_range = parse_package_spec(package_name)
    if version_range and version:
        raise typer.BadParameter("Give a range in the package (name@range) or --version, not both")
    if output_format == "agent" and not yes:
        raise typer.BadParameter("--format agent needs --yes: nobody can answer the confirmation")

    with error_boundary(context.obj):
        command_add(
            ctx=context,
            options=CommandAddOptions(
                project_path=project_path,
                package_name=name,
                registry_type=registry_type,
                version=version,
                version_range=version_range,
                force=force,
                yes=yes,
                output_format=output_format,
            ),
        )


@app.command(name="update-context")
@requires_github_login
def update_context(
    context: typer.Context,
    package_name: Annotated[str, typer.Argument(help=HELP_PACKAGE_NAME)],
    project_path: Annotated[str, typer.Argument()] = ".",
    to_version: Annotated[
        str | None,
        typer.Option("--to", help=HELP_UPDATE_CONTEXT_TO),
    ] = None,
    registry_type: Annotated[
        Literal["npm", "pypi"] | None,
        typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE),
    ] = None,
    allow_prerelease: Annotated[
        bool, typer.Option("--allow-prerelease", help="Include pre-release versions in drift calculations")
    ] = False,
):
    """
    Diff a package's installed version against an arbitrary target: module-system breaks, engine
    compatibility, and rejections along the way.
    """
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")

    with error_boundary(context.obj):
        command_update_context(
            ctx=context,
            options=CommandUpdateContextOptions(
                project_path=project_path,
                package_name=package_name,
                to_version=to_version,
                registry_type=registry_type,
                allow_prerelease=allow_prerelease,
            ),
        )


@app.command()
@requires_github_login
def plan(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: Annotated[
        Literal["npm", "pypi"] | None,
        typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE),
    ] = None,
    allow_prerelease: Annotated[
        bool, typer.Option("--allow-prerelease", help="Include pre-release versions in drift calculations")
    ] = False,
    allow_prerelease_package: Annotated[
        list[str] | None,
        typer.Option("--allow-prerelease-package", help="Allow pre-release for a specific package (repeatable)"),
    ] = None,
    production: Annotated[bool, typer.Option("--production", help=HELP_PRODUCTION_ONLY)] = False,
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    ignore: Annotated[list[str] | None, typer.Option("--ignore", "-i", help=HELP_IGNORE_PACKAGE)] = None,
    pin_all: Annotated[
        bool,
        typer.Option("--pin-all", help=HELP_PIN_ALL),
    ] = False,
    rewrite_versions: Annotated[
        bool,
        typer.Option("--rewrite-versions", help=HELP_REWRITE_VERSIONS),
    ] = False,
    override: Annotated[
        list[str] | None,
        typer.Option("--override", help=HELP_OVERRIDE_PACKAGE),
    ] = None,
    allow_partial: Annotated[bool, typer.Option("--allow-partial", help=HELP_ALLOW_PARTIAL)] = False,
):
    """Show what would change."""
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")

    overrides = parse_override_specs(override)
    check_override_ignore_conflict(overrides, tuple(ignore or []))
    default_strategy, strategy_overrides = resolve_strategy(update_strategy, strategy_override, ignore)

    with error_boundary(context.obj):
        command_plan(
            ctx=context,
            options=PlanOptions(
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
            ),
        )


@app.command()
@requires_github_login
def apply(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    registry_type: Annotated[
        Literal["npm", "pypi"] | None,
        typer.Option("--registry-type", "-r", help=HELP_REGISTRY_TYPE),
    ] = None,
    allow_prerelease: Annotated[
        bool, typer.Option("--allow-prerelease", help="Include pre-release versions in drift calculations")
    ] = False,
    allow_prerelease_package: Annotated[
        list[str] | None,
        typer.Option("--allow-prerelease-package", help="Allow pre-release for a specific package (repeatable)"),
    ] = None,
    production: Annotated[bool, typer.Option("--production", help=HELP_PRODUCTION_ONLY)] = False,
    update_strategy: UpdateStrategyOption = "standard",
    strategy_override: StrategyOverrideOption = None,
    ignore: Annotated[list[str] | None, typer.Option("--ignore", "-i", help=HELP_IGNORE_PACKAGE)] = None,
    pin_all: Annotated[
        bool,
        typer.Option("--pin-all", help=HELP_PIN_ALL),
    ] = False,
    rewrite_versions: Annotated[
        bool,
        typer.Option("--rewrite-versions", help=HELP_REWRITE_VERSIONS),
    ] = False,
    override: Annotated[
        list[str] | None,
        typer.Option("--override", help=HELP_OVERRIDE_PACKAGE),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option("--yes", "-y", help="Skip confirmation prompt (for CI)"),
    ] = False,
):
    """Apply solver-recommended updates; shows the plan first, then confirms before executing."""
    if registry_type and registry_type.lower() not in ["npm", "pypi"]:
        raise typer.BadParameter("Only `npm` and `pypi` allowed")

    overrides = parse_override_specs(override)
    check_override_ignore_conflict(overrides, tuple(ignore or []))
    default_strategy, strategy_overrides = resolve_strategy(update_strategy, strategy_override, ignore)

    with error_boundary(context.obj):
        command_apply(
            ctx=context,
            options=PlanOptions(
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
            ),
            yes=yes,
        )


upgrade_app = typer.Typer(name="upgrade", help=HELP_UPGRADE_APP, no_args_is_help=True)
app.add_typer(upgrade_app, name="upgrade")

UpgradeFormatOption = Annotated[Literal["console", "agent"], typer.Option("--format", "-f", help=HELP_UPGRADE_FORMAT)]
UpgradeInteractiveOption = Annotated[bool, typer.Option("--interactive", help=HELP_UPGRADE_INTERACTIVE)]
UpgradeToOption = Annotated[str | None, typer.Option("--to", help=HELP_UPGRADE_TO)]
UpgradeShowProgressOption = Annotated[bool, typer.Option("--show-progress", help=HELP_UPGRADE_SHOW_PROGRESS)]


def set_upgrade_progress(context: typer.Context, show_progress: bool) -> None:
    """Make `upgrade` scan behind one spinner line, as every step scans again, unless asked for the step list."""
    context.obj = context.obj.model_copy(update={"silent": not show_progress})


def check_interactive(interactive: bool, output_format: str) -> None:
    """A menu is for a person; an agent drives the subcommands."""
    if interactive and output_format != "console":
        raise typer.BadParameter("--interactive only works with --format console")


@upgrade_app.command("plan")
@requires_github_login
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
    to: UpgradeToOption = None,
    output_format: UpgradeFormatOption = "console",
    show_progress: UpgradeShowProgressOption = False,
):
    """Show the steps an upgrade would take and what is held back. Changes and saves nothing."""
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
    )
    with error_boundary(context.obj):
        command_upgrade_plan(context, options, output_format, to)


@upgrade_app.command("start")
@requires_github_login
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
    package: Annotated[str | None, typer.Option("--package", help=HELP_UPGRADE_PACKAGE)] = None,
    limit: Annotated[int | None, typer.Option("--limit", min=1, help=HELP_UPGRADE_LIMIT)] = None,
    test_command: Annotated[str | None, typer.Option("--test-command", help=HELP_UPGRADE_TEST_COMMAND)] = None,
    to: UpgradeToOption = None,
    output_format: UpgradeFormatOption = "console",
    interactive: UpgradeInteractiveOption = False,
    show_progress: UpgradeShowProgressOption = False,
):
    """Queue the project's updates as steps, test the project, and show the first step."""
    if to and package:
        raise typer.BadParameter(ERROR_UPGRADE_TO_PACKAGE)
    set_upgrade_progress(context, show_progress)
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


@upgrade_app.command("changelog")
def upgrade_changelog(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    web: Annotated[bool, typer.Option("--web", help=HELP_UPGRADE_CHANGELOG_WEB)] = False,
    output_format: UpgradeFormatOption = "console",
):
    """Read the current step's changelog from changelog IQ, whole; with --disable-ossiq-api, point to the registry."""
    with error_boundary(context.obj):
        command_upgrade_changelog(context, project_path, web, output_format)


@upgrade_app.command("skip")
@requires_github_login
def upgrade_skip(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    reason: Annotated[str | None, typer.Option("--reason", help=HELP_UPGRADE_SKIP_REASON)] = None,
    hold: Annotated[bool, typer.Option("--hold", help=HELP_UPGRADE_SKIP_HOLD)] = False,
    output_format: UpgradeFormatOption = "console",
    show_progress: UpgradeShowProgressOption = False,
):
    """Leave this step out, rolling it back first if it was applied, and show the next one."""
    if hold and not reason:
        raise typer.BadParameter(ERROR_UPGRADE_HOLD_NEEDS_REASON)
    set_upgrade_progress(context, show_progress)
    with error_boundary(context.obj):
        command_upgrade(
            context,
            lambda env, path: upgrade_engine.skip(env, path, reason, hold=hold),
            project_path,
            output_format,
        )


@upgrade_app.command("status")
@requires_github_login
def upgrade_status(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    output_format: UpgradeFormatOption = "console",
    interactive: UpgradeInteractiveOption = False,
    show_progress: UpgradeShowProgressOption = False,
):
    """Show the current step, and with --interactive carry on from there."""
    set_upgrade_progress(context, show_progress)
    check_interactive(interactive, output_format)
    with error_boundary(context.obj):
        command_upgrade(context, upgrade_engine.status, project_path, output_format, interactive=interactive)


@upgrade_app.command("continue")
@requires_github_login
def upgrade_continue(
    context: typer.Context,
    project_path: Annotated[str, typer.Argument()] = ".",
    output_format: UpgradeFormatOption = "console",
    interactive: UpgradeInteractiveOption = False,
    show_progress: UpgradeShowProgressOption = False,
):
    """Keep the applied step and show the next one, or show the pending one; --interactive carries on from there."""
    set_upgrade_progress(context, show_progress)
    check_interactive(interactive, output_format)
    with error_boundary(context.obj):
        command_upgrade(context, upgrade_engine.accept, project_path, output_format, interactive=interactive)


def add_session_command(name: str, run: Callable[..., UpgradeView], summary: str, *, scans: bool) -> None:
    """Register an `upgrade` subcommand that takes the project path and the output format.

    Args:
        name: The subcommand.
        run: The engine function it calls.
        summary: Its help text.
        scans: Whether it plans the project. A scan needs the GitHub login and takes `--show-progress`.
    """

    def command(
        context: typer.Context,
        project_path: Annotated[str, typer.Argument()] = ".",
        output_format: UpgradeFormatOption = "console",
    ) -> None:
        with error_boundary(context.obj):
            command_upgrade(context, run, project_path, output_format)

    def scanning_command(
        context: typer.Context,
        project_path: Annotated[str, typer.Argument()] = ".",
        output_format: UpgradeFormatOption = "console",
        show_progress: UpgradeShowProgressOption = False,
    ) -> None:
        set_upgrade_progress(context, show_progress)
        command(context, project_path, output_format)

    handler = scanning_command if scans else command
    handler.__doc__ = summary
    upgrade_app.command(name)(requires_github_login(handler) if scans else handler)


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


if __name__ == "__main__":
    app()
