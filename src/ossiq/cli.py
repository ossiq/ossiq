"""Console script for ossiq."""

import functools
import importlib.metadata
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, Any, Literal

import typer
from rich.console import Console

import ossiq.settings as settings_module
from ossiq.clients import install_requests_cache, remove_legacy_cache
from ossiq.commands.add import CommandAddOptions, command_add
from ossiq.commands.check import CommandCheckOptions, command_check
from ossiq.commands.export import CommandExportOptions, command_export
from ossiq.commands.html import CommandHtmlOptions, command_html
from ossiq.commands.info import CommandInfoOptions, command_info
from ossiq.commands.install import install_app, uninstall_app
from ossiq.commands.shared import StrategyOverrideOption, UpdateStrategyOption, error_boundary, resolve_strategy
from ossiq.commands.status import CommandStatusOptions, command_status
from ossiq.commands.update_context import CommandUpdateContextOptions, command_update_context
from ossiq.commands.upgrade_app import upgrade_all, upgrade_app, upgrade_plan
from ossiq.domain.exceptions import InvalidConfiguration
from ossiq.hook import main as hook_main
from ossiq.mcp.server import serve as serve_mcp
from ossiq.messages import (
    ARGS_HELP_CACHE_DESTINATION,
    ARGS_HELP_CACHE_TTL,
    ARGS_HELP_CONFIG,
    ARGS_HELP_COOLDOWN_PERIOD,
    ARGS_HELP_CUTOFF_DATE,
    ARGS_HELP_DEBUG,
    ARGS_HELP_ENGINE,
    ARGS_HELP_HTTP_POOL_SIZE,
    ARGS_HELP_OUTPUT,
    ARGS_HELP_PROBE_RUNTIME,
    ARGS_HELP_SILENT,
    ARGS_HELP_STABILITY,
    HELP_ADD_FORCE,
    HELP_ADD_FORMAT,
    HELP_ADD_PACKAGE_NAME,
    HELP_ADD_VERSION,
    HELP_ADD_YES,
    HELP_ALLOW_PARTIAL,
    HELP_CHECK_FORMAT,
    HELP_CHECK_SPEC,
    HELP_DEPRECATED_ALIAS,
    HELP_EXPORT_FULL,
    HELP_HOOK_AGENT,
    HELP_IGNORE_PACKAGE,
    HELP_LAG_THRESHOULD,
    HELP_PACKAGE_NAME,
    HELP_PRODUCTION_ONLY,
    HELP_REGISTRY_TYPE,
    HELP_SCHEMA_VERSION,
    HELP_STATUS_FULL,
    HELP_TEXT,
    HELP_UPDATE_CONTEXT_TO,
)
from ossiq.service.package.prospective import parse_package_spec
from ossiq.settings import Settings
from ossiq.timeutil import cutoff_datetime_from_iso_date
from ossiq.ui.system import show_error, show_settings

app = typer.Typer()
console = Console()


app.add_typer(install_app, name="install")
app.add_typer(uninstall_app, name="uninstall")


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
    stability: Annotated[
        bool | None,
        typer.Option(
            "--stability/--no-stability",
            envvar=f"{Settings.ENV_PREFIX}STABILITY",
            help=ARGS_HELP_STABILITY,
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
        "verbose": verbose,
        "silent": silent,
        "debug": debug,
        "traceback": traceback_flag,
        "cache_destination": cache_destination,
        "cache_ttl": cache_ttl,
        "http_pool_size": http_pool_size,
        "cutoff_date": cutoff_datetime_from_iso_date(cutoff_date) if cutoff_date else None,
        "cooldown_period": cooldown_period,
        "stability": stability,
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
        show_settings(context, "Settings", settings.model_dump())

    if not no_cache:
        cache_file = install_requests_cache(settings.cache_destination, settings.cache_ttl)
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
    scanning the project. Exits with status 3 when the verdict is block.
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


app.add_typer(upgrade_app, name="upgrade")


def deprecated_alias(old: str, new: str, run: Callable[..., None]) -> Callable[..., None]:
    """Make *run* the command `ossiq <old>`, which says on stderr, before it runs, that `ossiq <new>` replaces it.

    The notice goes to stderr so stdout stays clean for `--format agent`. The alias takes *run*'s
    signature, so it takes every option *new* does.
    """

    @functools.wraps(run)
    def alias(*args: Any, **kwargs: Any) -> None:
        typer.echo(HELP_DEPRECATED_ALIAS.format(old=f"ossiq {old}", new=f"ossiq {new}"), err=True)
        run(*args, **kwargs)

    alias.__doc__ = f"Deprecated: use `ossiq {new}`. {(run.__doc__ or '').strip()}"
    return alias


app.command("plan")(deprecated_alias("plan", "upgrade plan", upgrade_plan))
app.command("apply")(deprecated_alias("apply", "upgrade all", upgrade_all))


if __name__ == "__main__":
    app()
