# config.py

import os
from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import ClassVar

from pydantic import AliasChoices, Field, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from ossiq.domain.exceptions import InvalidConfiguration
from ossiq.messages import (
    ARGS_HELP_CACHE_DESTINATION,
    ARGS_HELP_CACHE_TTL,
    ARGS_HELP_COOLDOWN_PERIOD,
    ARGS_HELP_CUTOFF_DATE,
    ARGS_HELP_DEBUG,
    ARGS_HELP_DISABLE_OSSIQ_API,
    ARGS_HELP_ENGINE,
    ARGS_HELP_GITHUB_AUTH,
    ARGS_HELP_GITHUB_CLIENT_ID,
    ARGS_HELP_GITHUB_TOKEN,
    ARGS_HELP_HTTP_POOL_SIZE,
    ARGS_HELP_PROBE_RUNTIME,
    ARGS_HELP_SILENT,
    ARGS_HELP_STABILITY,
    ARGS_HELP_STABILITY_CACHE_TTL,
    ARGS_HELP_STABILITY_RESPONSIVENESS,
)
from ossiq.timeutil import cutoff_datetime_from_iso_date

ENV_PREFIX = "OSSIQ_"

GITHUB_CLIENT_ID = "Ov23liL4Ccg4fDTQwUTw"
"""Client ID of the "OSS IQ" OAuth app (device flow, no scope). Public by design: the device flow
needs no client secret, so shipping this value exposes nothing."""


class GithubAuthMode(StrEnum):
    """Whether a scan may offer the GitHub device-flow login."""

    AUTO = "auto"
    OFF = "off"


def default_config_dir(environ: Mapping[str, str], home: Path) -> Path:
    """Directory that holds the config file and the HTTP cache.

    Args:
        environ: Process environment; only `XDG_CONFIG_HOME` is read.
        home: The user's home directory, used when `XDG_CONFIG_HOME` is unset, empty or relative.

    Returns:
        `$XDG_CONFIG_HOME/ossiq`, else `<home>/.config/ossiq`.
    """
    # The XDG spec says an empty or relative XDG_CONFIG_HOME must be ignored, not resolved.
    xdg = environ.get("XDG_CONFIG_HOME", "")
    base = Path(xdg) if xdg and Path(xdg).is_absolute() else home / ".config"
    return base / "ossiq"


CONFIG_DIR = default_config_dir(os.environ, Path.home())
CONFIG_PATH = CONFIG_DIR / "config"
LEGACY_CONFIG_PATH = Path.home() / ".ossiq" / "config"
"""Where the config file lived before it moved to CONFIG_DIR. Read, never written or created."""


class Settings(BaseSettings):
    """
    The immutable configuration object for the CLI tool.

    pydantic-settings loads values from OSSIQ_-prefixed environment variables;
    Settings.load() additionally reads the config files (dotenv format).
    No env_file is set in model_config so that bare Settings() never touches
    the user's real config files (important for tests).
    """

    model_config = SettingsConfigDict(
        frozen=True,
        env_prefix=ENV_PREFIX,
        extra="ignore",
    )

    # Configuration Fields
    # An explicit alias replaces the env prefix, so both names are spelled out: OSSIQ_GITHUB_TOKEN first,
    # then the bare GITHUB_TOKEN CI convention. Env names match case-insensitively, so the field name
    # `github_token` doubles as that bare name and keeps `Settings(github_token=...)` working.
    # Left out of `repr`, so a Settings value in a log line, a traceback or a containing object's `repr`
    # cannot leak the token.
    github_token: str | None = Field(
        default=None,
        validation_alias=AliasChoices("OSSIQ_GITHUB_TOKEN", "github_token"),
        description=ARGS_HELP_GITHUB_TOKEN,
        repr=False,
    )
    github_auth: GithubAuthMode = Field(default=GithubAuthMode.AUTO, description=ARGS_HELP_GITHUB_AUTH)
    github_client_id: str = Field(default=GITHUB_CLIENT_ID, description=ARGS_HELP_GITHUB_CLIENT_ID)

    # A factory, not a value: CONFIG_PATH is read at construction, so tests can redirect it.
    cache_destination: str = Field(
        default_factory=lambda: str(CONFIG_PATH.parent / "cache.sqlite3"), description=ARGS_HELP_CACHE_DESTINATION
    )
    cache_ttl: int = Field(default=24, description=ARGS_HELP_CACHE_TTL)
    stability_cache_ttl: int = Field(default=168, description=ARGS_HELP_STABILITY_CACHE_TTL)
    # Must cover the most workers any one batch strategy runs (tests/clients/test_common.py checks it).
    http_pool_size: int = Field(default=16, ge=1, description=ARGS_HELP_HTTP_POOL_SIZE)
    verbose: bool = Field(default=False, description="Enable verbose output")
    silent: bool = Field(default=False, description=ARGS_HELP_SILENT)
    debug: bool = Field(default=False, description=ARGS_HELP_DEBUG)
    traceback: bool = Field(default=False, description="Show full traceback on error instead of logging to file")

    # Endpoints, so a scan can run against a mirror or a mock. Defaults are the public services; the
    # clients' own defaults match (tests/test_settings.py checks it), so a bare strategy still works.
    npm_registry_url: str = Field(default="https://registry.npmjs.org", description="npm registry base URL")
    # Never holds a credential: the package manager adapter strips userinfo and hands it over apart.
    npm_scoped_registries: dict[str, str] = Field(
        default_factory=dict, description='npm registry base URL for each scope, as JSON: {"@acme": "https://..."}'
    )
    # None when the index has no JSON API: a project's index that is not under `/simple` is followed without it.
    pypi_json_url: str | None = Field(default="https://pypi.org/pypi", description="PyPI JSON API base URL")
    pypi_simple_url: str = Field(default="https://pypi.org/simple", description="PyPI Simple API base URL")
    # Like the npm scopes, these never hold a credential: the adapter strips userinfo and hands it over apart.
    pypi_package_indexes: dict[str, str] = Field(
        default_factory=dict,
        description='PyPI Simple API URL of each package the project pins to an index, as JSON: {"acme-lib": "https://..."}',
    )
    pypi_extra_index_urls: list[str] = Field(
        default_factory=list,
        description="PyPI Simple API URLs asked for every package before the default one, in order, as JSON",
    )
    osv_api_url: str = Field(default="https://api.osv.dev/v1", description="OSV API base URL")
    epss_api_url: str = Field(default="https://api.first.org/data/v1/epss", description="EPSS API URL")
    github_api_url: str = Field(default="https://api.github.com", description="GitHub API base URL")
    changelogiq_api_url: str = Field(default="https://api.changelogiq.dev", description="changelog IQ API base URL")
    pypistats_api_url: str = Field(default="https://pypistats.org/api", description="pypistats API base URL")
    npm_downloads_api_url: str = Field(default="https://api.npmjs.org/downloads", description="npm downloads API URL")

    skip_pypi_enrichment: bool = Field(
        default=False,
        description="Disable PyPI metadata fetching for transitive constraint enrichment",
    )

    cutoff_date: datetime | None = Field(default=None, description=ARGS_HELP_CUTOFF_DATE)
    cooldown_period: int = Field(default=7, description=ARGS_HELP_COOLDOWN_PERIOD)
    disable_ossiq_api: bool = Field(default=False, description=ARGS_HELP_DISABLE_OSSIQ_API)
    stability: bool = Field(default=True, description=ARGS_HELP_STABILITY)
    stability_responsiveness: bool | None = Field(default=None, description=ARGS_HELP_STABILITY_RESPONSIVENESS)
    probe_runtime: bool = Field(default=True, description=ARGS_HELP_PROBE_RUNTIME)
    engine_versions: dict[str, str] = Field(default_factory=dict, description=ARGS_HELP_ENGINE)
    runtime_unknown: bool = Field(
        default=False, description="Treat the runtime as unknown: no probe, no provided version, floor only"
    )

    # Store the environment prefix for reference (not a setting itself)
    ENV_PREFIX: ClassVar[str] = ENV_PREFIX

    @field_validator("cutoff_date", mode="before")
    @classmethod
    def parse_cutoff_date(cls, v: object) -> datetime | None:
        """Accept an ISO date string (YYYY-MM-DD) or a datetime; convert to end-of-day UTC."""
        if v is None or isinstance(v, datetime):
            return v
        if isinstance(v, str):
            return cutoff_datetime_from_iso_date(v)
        raise ValueError(f"cutoff_date must be an ISO date string or datetime, got {type(v)}")

    @field_validator("github_auth", mode="before")
    @classmethod
    def normalize_github_auth(cls, v: object) -> object:
        """Accept any casing of the mode ('OFF' from a shell profile is as good as 'off')."""
        return v.strip().lower() if isinstance(v, str) else v

    @classmethod
    def load(cls, config_file: Path | None = None) -> "Settings":
        """Load settings from the config files; env vars override file values.

        Args:
            config_file: Explicit config file. It replaces the defaults, so neither CONFIG_PATH nor
                LEGACY_CONFIG_PATH is read.

        Returns:
            Settings built from LEGACY_CONFIG_PATH, then CONFIG_PATH (a key in the new file wins),
            then the environment. Only the new config directory is ever created.

        Raises:
            InvalidConfiguration: A setting holds a value it cannot take. The message names each one
                by its environment variable, without echoing the value.
        """
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        env_files = [config_file] if config_file is not None else [LEGACY_CONFIG_PATH, CONFIG_PATH]
        try:
            # Later files override earlier ones; a file that does not exist is skipped.
            return cls(_env_file=env_files)
        except ValidationError as error:
            # The value is left out on purpose: a setting that holds a secret must not be echoed back.
            problems = "; ".join(
                f"{ENV_PREFIX}{'_'.join(str(part) for part in problem['loc']).upper()}: {problem['msg']}"
                for problem in error.errors()
            )
            raise InvalidConfiguration(problems) from None

    def measures_locally(self) -> bool:
        """Whether maintenance is measured on this machine instead of read from changelog IQ.

        A `--cutoff-date` scan always is: the server holds only the current week's measurement.
        """
        return self.disable_ossiq_api or self.cutoff_date is not None

    def responsiveness_enabled(self) -> bool:
        """Whether to run the GraphQL issue/PR/engagement stability channels.

        Explicit --stability-responsiveness / --no-stability-responsiveness wins; otherwise auto:
        on when a GitHub token is available (GraphQL 401s unauthenticated), off without one. Always
        off when --no-stability disables the whole index.
        """
        if not self.stability:
            return False
        if self.stability_responsiveness is not None:
            return self.stability_responsiveness
        return bool(self.github_token)
