"""uv's settings, read the way uv reads them: config layers, indexes and the `exclude-newer` cutoff."""

from __future__ import annotations

import logging
import os
import re
import tomllib
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from ossiq.adapters.package_managers.utils import (
    parse_exclude_newer,
)
from ossiq.domain.common import PypiIndex
from ossiq.domain.exceptions import PackageManagerLockfileParsingError
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.release_cutoff import ReleaseCutoff

logger = logging.getLogger(__name__)

UV_EXCLUDE_NEWER_ENV = "UV_EXCLUDE_NEWER"
UV_CONFIG_FILE_ENV = "UV_CONFIG_FILE"
UV_NO_CONFIG_ENV = "UV_NO_CONFIG"
UV_DEFAULT_INDEX_ENV = "UV_DEFAULT_INDEX"
UV_INDEX_URL_ENV = "UV_INDEX_URL"
UV_DEFAULT_INDEX_VARS = (UV_DEFAULT_INDEX_ENV, UV_INDEX_URL_ENV)
# Space-separated lists of extra indexes, each `url` or `name=url`.
UV_INDEX_LIST_VARS = ("UV_INDEX", "UV_EXTRA_INDEX_URL")
UV_EXCLUDE_NEWER_SOURCE = "uv exclude-newer"
UV_EXCLUDE_NEWER_EXCEPTION_SETTING = "[tool.uv] exclude-newer-package"


def read_toml_settings(path: Path) -> dict[str, Any]:
    """Read one TOML config file uv would read, failing the way uv does on a malformed one."""
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise PackageManagerLockfileParsingError(f"Failed to read uv settings from {path}") from e


def project_uv_settings(project_path: Path) -> dict[str, Any] | None:
    """Return the project-level uv settings for `project_path`, or None when no directory sets any.

    uv takes the nearest directory, walking up from the project, holding a `uv.toml` or a
    `pyproject.toml` with a `[tool.uv]` table. A `uv.toml` beats `[tool.uv]` in the same
    directory, and a `pyproject.toml` without `[tool.uv]` does not stop the walk.
    """
    for directory in (project_path, *project_path.parents):
        uv_toml = directory / "uv.toml"
        if uv_toml.is_file():
            return read_toml_settings(uv_toml)
        pyproject = directory / "pyproject.toml"
        if pyproject.is_file() and (tool_uv := read_toml_settings(pyproject).get("tool", {}).get("uv")) is not None:
            return tool_uv
    return None


def user_uv_config_path(environ: Mapping[str, str]) -> Path:
    """Return where uv looks for the user-level `uv.toml`."""
    if os.name == "nt":
        return Path(environ.get("APPDATA") or Path.home() / "AppData" / "Roaming") / "uv" / "uv.toml"
    return Path(environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "uv" / "uv.toml"


def system_uv_config_paths(environ: Mapping[str, str]) -> list[Path]:
    """Return where uv looks for the system-level `uv.toml`, in order; the first that exists wins."""
    if os.name == "nt":
        return [Path(environ.get("PROGRAMDATA") or r"C:\ProgramData") / "uv" / "uv.toml"]
    xdg_dirs = [d for d in (environ.get("XDG_CONFIG_DIRS") or "/etc/xdg").split(":") if d]
    return [Path(d) / "uv" / "uv.toml" for d in xdg_dirs] + [Path("/etc/uv/uv.toml")]


def is_env_flag_set(value: str | None) -> bool:
    """Read a boolean environment variable the way uv does."""
    return value is not None and value.strip().lower() in {"1", "true", "t", "yes", "y", "on"}


def uv_settings_layers(project_path: Path, environ: Mapping[str, str]) -> list[dict[str, Any]]:
    """Return the settings tables `uv lock` reads for this project, highest precedence first.

    Mirrors uv's discovery: `UV_CONFIG_FILE` replaces it outright and `UV_NO_CONFIG` switches it
    off. Otherwise uv reads the project-level settings, then the user's `uv.toml`, then the
    system's.
    """
    if config_file := environ.get(UV_CONFIG_FILE_ENV):
        return [read_toml_settings(Path(config_file))]
    if is_env_flag_set(environ.get(UV_NO_CONFIG_ENV)):
        return []
    layers: list[dict[str, Any]] = []
    if (project := project_uv_settings(project_path)) is not None:
        layers.append(project)
    if (user := user_uv_config_path(environ)).is_file():
        layers.append(read_toml_settings(user))
    if (system := next((p for p in system_uv_config_paths(environ) if p.is_file()), None)) is not None:
        layers.append(read_toml_settings(system))
    return layers


def project_owns_uv_settings(project_path: Path, environ: Mapping[str, str]) -> bool:
    """Whether uv reads `[tool.uv]` from this project's own pyproject.toml, so an entry written there applies.

    It does not when `UV_CONFIG_FILE` or `UV_NO_CONFIG` take project settings away, when a `uv.toml` beside
    it wins, or when the nearest settings sit in a parent directory: a `[tool.uv]` added then hides them.
    """
    if environ.get(UV_CONFIG_FILE_ENV) or is_env_flag_set(environ.get(UV_NO_CONFIG_ENV)):
        return False
    if (project_path / "uv.toml").is_file():
        return False
    pyproject = project_path / "pyproject.toml"
    if pyproject.is_file() and "uv" in read_toml_settings(pyproject).get("tool", {}):
        return True
    return project_uv_settings(project_path) is None


def merge_uv_settings(layers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Combine uv settings layers, highest precedence first, as uv does for the `exclude-newer` keys.

    `exclude-newer` comes from the first layer that sets it, `false` included, so a project can
    switch off a user-level cutoff. `exclude-newer-package` tables merge package by package, the
    higher layer winning a clash.
    """
    merged: dict[str, Any] = {}
    if (owner := next((layer for layer in layers if "exclude-newer" in layer), None)) is not None:
        merged["exclude-newer"] = owner["exclude-newer"]
    per_package: dict[str, Any] = {}
    for layer in reversed(layers):
        per_package.update({normalize_dist_name(k): v for k, v in layer.get("exclude-newer-package", {}).items()})
    if per_package:
        merged["exclude-newer-package"] = per_package
    return merged


def uv_default_index(layers: Sequence[Mapping[str, Any]], environ: Mapping[str, str]) -> str | None:
    """Return the index uv resolves from by default, or None when nothing names one (uv then uses PyPI).

    The order is uv's: `UV_DEFAULT_INDEX`, then the deprecated `UV_INDEX_URL`, then each settings
    layer's `[[tool.uv.index]]` entry with `default = true`, then its legacy `index-url`.

    Args:
        layers: The settings tables, highest precedence first (see `uv_settings_layers`).
        environ: The environment uv will run with.
    """
    for variable in (UV_DEFAULT_INDEX_ENV, UV_INDEX_URL_ENV):
        if environ.get(variable):
            return environ[variable]
    for layer in layers:
        for index in layer.get("index", []):
            if index.get("default") is True and index.get("url"):
                return index["url"]
        if layer.get("index-url"):
            return layer["index-url"]
    return None


def uv_indexes(layers: Sequence[Mapping[str, Any]], environ: Mapping[str, str]) -> list[PypiIndex]:
    """Return every index uv is told about: the environment's first, then each settings layer's.

    Each carries the setting that names it, its uv name if it has one (uv finds a login by it), and
    whether it can be the default or is asked only for the packages pinned to it.

    Args:
        layers: The settings tables, highest precedence first (see `uv_settings_layers`).
        environ: The environment uv will run with.
    """
    found = [
        PypiIndex(environ[variable], f"`{variable}`", default=True)
        for variable in UV_DEFAULT_INDEX_VARS
        if environ.get(variable)
    ]
    for variable in UV_INDEX_LIST_VARS:
        for entry in environ.get(variable, "").split():
            name, equals, url = entry.partition("=")
            named = bool(equals) and re.fullmatch(r"[\w-]+", name) is not None
            found.append(PypiIndex(url if named else entry, f"`{variable}`", name if named else None))
    for layer in layers:
        for index in layer.get("index", []):
            if not index.get("url"):
                continue
            name = index.get("name")
            source = f"the `{name}` index in your uv settings" if name else "`[[tool.uv.index]]` in your uv settings"
            default, explicit = index.get("default") is True, index.get("explicit") is True
            found.append(PypiIndex(index["url"], source, name, default=default, explicit=explicit))
        if layer.get("index-url"):
            found.append(PypiIndex(layer["index-url"], "`index-url` in your uv settings", default=True))
        found += [PypiIndex(url, "`extra-index-url` in your uv settings") for url in layer.get("extra-index-url", [])]
    return found


def uv_lock_registries(lockfile: Path) -> dict[str, str]:
    """Return the index uv.lock records for each package that comes from one, by canonical name.

    Empty when the lockfile cannot be read.
    """
    try:
        packages = tomllib.loads(lockfile.read_text(encoding="utf-8")).get("package", [])
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    return {
        normalize_dist_name(package["name"]): source["registry"]
        for package in packages
        if isinstance(source := package.get("source"), dict) and isinstance(source.get("registry"), str)
    }


def uv_index_sources(pyproject: Mapping[str, Any]) -> dict[str, str]:
    """Return the index name each `[tool.uv.sources]` entry pins a package to, by canonical name.

    shortcut: a source given as a list (one per environment marker) is read through its first entry
    that names an index; pins that differ by marker are not told apart.
    """
    pins: dict[str, str] = {}
    for name, source in (pyproject.get("tool", {}).get("uv", {}).get("sources", {}) or {}).items():
        entries = source if isinstance(source, list) else [source]
        named = (entry["index"] for entry in entries if isinstance(entry, dict) and isinstance(entry.get("index"), str))
        if index := next(named, None):
            pins[normalize_dist_name(name)] = index
    return pins


def locked_uv_settings(lock_options: Mapping[str, Any]) -> dict[str, Any]:
    """Read the `exclude-newer` settings uv recorded in `uv.lock`, in the shape uv settings take.

    For a span, uv writes a placeholder `exclude-newer = "0001-01-01T00:00:00Z"` beside the span
    itself (and a `{ timestamp, span }` table per package), so the span is what carries meaning.
    """
    locked: dict[str, Any] = {}
    if "exclude-newer-span" in lock_options:
        locked["exclude-newer"] = lock_options["exclude-newer-span"]
    elif "exclude-newer" in lock_options:
        locked["exclude-newer"] = lock_options["exclude-newer"]
    per_package = {
        name: value.get("span", value.get("timestamp")) if isinstance(value, dict) else value
        for name, value in lock_options.get("exclude-newer-package", {}).items()
    }
    if per_package:
        locked["exclude-newer-package"] = per_package
    return locked


def resolve_exclude_newer(raw: object, *, now: datetime) -> datetime | None:
    """Resolve one `exclude-newer` value, logging a value uv would reject rather than failing."""
    cutoff = parse_exclude_newer(raw, now=now)
    if cutoff is None and raw is not False:
        logger.debug("Ignoring uv exclude-newer value %r: not an instant, date or span uv accepts", raw)
    return cutoff


def release_cutoff_from_uv_settings(
    uv_settings: Mapping[str, Any],
    lock_options: Mapping[str, Any],
    *,
    env_exclude_newer: str | None,
    now: datetime,
    exception_setting: str | None = UV_EXCLUDE_NEWER_EXCEPTION_SETTING,
) -> ReleaseCutoff | None:
    """Build the cutoff `uv lock` will apply from the project's merged uv settings.

    A key the settings never mention falls back to the lockfile's `[options]`. Those record what
    uv applied last time, wherever it read it from, including config OSS IQ cannot see, such as a
    `--config-file` flag. A stale cutoff there only holds back a release `uv lock` would now
    accept, never the reverse.

    Args:
        uv_settings: The merged settings layers (see `merge_uv_settings`).
        lock_options: The `[options]` table of `uv.lock`.
        env_exclude_newer: `UV_EXCLUDE_NEWER`, which overrides every settings layer.
        now: The instant relative spans count back from.
        exception_setting: Where an exception for one release goes; None when OSS IQ cannot write one
            that uv would read (see `project_owns_uv_settings`).

    Returns:
        The cutoff, or None when uv applies none.
    """
    locked = locked_uv_settings(lock_options)
    if env_exclude_newer is not None:
        raw_default: object = env_exclude_newer
    else:
        raw_default = uv_settings["exclude-newer"] if "exclude-newer" in uv_settings else locked.get("exclude-newer")
    default = resolve_exclude_newer(raw_default, now=now) if raw_default is not None else None

    raw_per_package = (
        uv_settings["exclude-newer-package"]
        if "exclude-newer-package" in uv_settings
        else locked.get("exclude-newer-package", {})
    )
    per_package: dict[str, datetime | None] = {}
    for name, raw in raw_per_package.items():
        key = normalize_dist_name(name)
        if raw is False:
            per_package[key] = None
        elif (cutoff := resolve_exclude_newer(raw, now=now)) is not None:
            per_package[key] = cutoff

    if default is None and not any(per_package.values()):
        return None
    return ReleaseCutoff(
        source=UV_EXCLUDE_NEWER_SOURCE,
        default=default,
        per_package=per_package,
        exception_setting=exception_setting,
        # uv drops a file whose index sends no upload time, however old the release is.
        admits_undated=False,
    )
