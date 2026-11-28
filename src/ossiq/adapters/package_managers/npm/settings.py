"""
npm's own limit on how recent a release it will install: `min-release-age` or `before`, less the
packages `min-release-age-exclude` names.
"""

import logging
import subprocess
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

from ossiq.domain.common import normalize_dist_name
from ossiq.domain.release_cutoff import ReleaseCutoff

logger = logging.getLogger(__name__)

MIN_RELEASE_AGE_SOURCE = "npm min-release-age"
BEFORE_SOURCE = "npm before"
MIN_RELEASE_AGE_KEY = "min-release-age"
BEFORE_KEY = "before"
EXCLUDE_KEY = "min-release-age-exclude"
GLOBALCONFIG_KEY = "globalconfig"
REGISTRY_KEY = "registry"
AUTH_KEY_SUFFIXES = (":_authToken", ":_auth", ":_password")
ENV_PREFIX = "npm_config_"
# Only ever passed to the install OSS IQ runs: npm keeps a locked version its cutoff would refuse,
# so nothing needs writing to an `.npmrc`, and nothing is left to clean up.
MIN_RELEASE_AGE_EXCEPTION_SETTING = "--min-release-age-exclude on npm install"
PROBE_TIMEOUT = 5

NpmrcValue = str | list[str]


def read_npmrc(path: Path) -> dict[str, NpmrcValue]:
    """Return the settings of an `.npmrc`, or {} when there is none.

    `key[]=value` lines collect into a list, as npm's ini parser does.

    shortcut: `${VAR}` references and `[section]` headers are taken literally; npm config files
    rarely use them for these settings.
    """
    if not path.is_file():
        return {}
    pairs: dict[str, NpmrcValue] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip("\"'")
        if key.endswith("[]"):
            previous = pairs.get(key[:-2])
            pairs[key[:-2]] = [*(previous if isinstance(previous, list) else []), value]
        else:
            pairs[key] = value
    return pairs


def npm_config_layers(project_path: Path, environ: Mapping[str, str]) -> list[dict[str, NpmrcValue]]:
    """Return the config layers npm reads, highest precedence first.

    The layers are the environment, the project `.npmrc`, the user `.npmrc` and the global `npmrc`.

    shortcut: npm's builtin `npmrc`, inside its own install, is not read; it rarely sets more than
    `prefix`. Add it if users hit a refused install.

    Args:
        project_path: The project root, where the project `.npmrc` lives.
        environ: The environment npm will run with.
    """
    # npm reads `npm_config_*` case-insensitively, with `_` standing for `-`.
    lowered = {name.lower(): value for name, value in environ.items()}
    env: dict[str, NpmrcValue] = {
        name.removeprefix(ENV_PREFIX).replace("_", "-"): value
        for name, value in lowered.items()
        if name.startswith(ENV_PREFIX) and value
    }
    user_config = lowered.get("npm_config_userconfig")
    user = Path(user_config) if user_config else Path.home() / ".npmrc"
    layers = [env, read_npmrc(project_path / ".npmrc"), read_npmrc(user)]
    global_path = global_npmrc(layers, project_path)
    return [*layers, read_npmrc(global_path) if global_path else {}]


def global_npmrc(layers: Sequence[Mapping[str, NpmrcValue]], project_path: Path) -> Path | None:
    """Return npm's global `npmrc`: where a layer's `globalconfig` points, otherwise where npm says it is.

    npm derives the default from its prefix. Its builtin `npmrc` (Homebrew's sets `prefix`),
    `PREFIX`, `DESTDIR` or the node binary's location decide the prefix, so OSS IQ asks npm
    instead of working the path out again.

    Args:
        layers: The layers above the global one, highest precedence first.
        project_path: The directory npm is asked from.

    Returns:
        The path, or None when no layer sets one and npm cannot be asked.
    """
    for layer in layers:
        if isinstance(value := layer.get(GLOBALCONFIG_KEY), str) and value:
            return Path(value).expanduser()
    # shortcut: npm refuses to print a value it would redact, such as a path holding a UUID, and
    # then no global layer is read; work the path out from `PREFIX` and npm's builtin `npmrc` if users hit it.
    asked = npm_config_get(project_path, GLOBALCONFIG_KEY)
    return Path(asked) if asked else None


def npm_days(raw: NpmrcValue | None) -> float | None:
    """Parse a `min-release-age` value in days, or None when it is unset or not a number, which npm drops."""
    if not isinstance(raw, str):
        return None
    try:
        return float(raw)
    except ValueError:
        logger.debug("Ignoring npm min-release-age value %r: not a number of days", raw)
        return None


def npm_date(raw: NpmrcValue | None) -> datetime | None:
    """Parse a `before` value as npm's `new Date()` reads it, or None when it is unset or not a date.

    shortcut: only ISO 8601 forms are read, though npm also takes forms such as "Jan 1 2025".
    """
    if not isinstance(raw, str) or not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        logger.debug("Ignoring npm before value %r: not an ISO 8601 date", raw)
        return None
    if parsed.tzinfo is not None:
        return parsed
    # JavaScript reads a bare date as UTC midnight, and a date with a time as local time.
    return parsed.replace(tzinfo=UTC) if len(raw) == len("2025-01-01") else parsed.astimezone()


def effective_exclude(layers: Sequence[Mapping[str, NpmrcValue]]) -> list[str]:
    """Return `min-release-age-exclude` as npm resolves it: the highest layer's list, split on commas.

    npm merges no list across layers, so a project's list hides the user's.
    """
    raw = next((layer[EXCLUDE_KEY] for layer in layers if EXCLUDE_KEY in layer), [])
    values = raw if isinstance(raw, list) else [raw]
    return list(dict.fromkeys(name.strip() for value in values for name in value.split(",") if name.strip()))


def release_cutoff_from_npm_layers(
    layers: Sequence[Mapping[str, NpmrcValue]], *, now: datetime, exception_setting: str | None = None
) -> ReleaseCutoff | None:
    """Build the cutoff `npm install` enforces from its config layers, the way npm flattens them.

    npm walks the layers lowest first. A layer's `before` sets the cutoff, otherwise its
    `min-release-age` does, and an age of 0 clears what a lower layer set. So `before` wins within
    a layer, and the higher layer wins across them.

    Args:
        layers: Config layers, highest precedence first (see `npm_config_layers`).
        now: The instant an age counts back from.
        exception_setting: Where an exception for one release goes; None when this npm has none.

    Returns:
        The cutoff, or None when npm applies none.
    """
    default: datetime | None = None
    source = MIN_RELEASE_AGE_SOURCE
    for layer in reversed(layers):
        if (before := npm_date(layer.get(BEFORE_KEY))) is not None:
            default, source = before, BEFORE_SOURCE
        elif (days := npm_days(layer.get(MIN_RELEASE_AGE_KEY))) is not None:
            default, source = (now - timedelta(days=days) if days > 0 else None), MIN_RELEASE_AGE_SOURCE
    if default is None:
        return None
    # Globs stay raw: normalize_dist_name("react-*") would cut it to "react".
    excluded = {name.lower() if "*" in name else normalize_dist_name(name): None for name in effective_exclude(layers)}
    return ReleaseCutoff(source, default=default, per_package=excluded, exception_setting=exception_setting)


def registry_from_npm_layers(layers: Sequence[Mapping[str, NpmrcValue]]) -> str | None:
    """Return the `registry` npm installs from, or None when no layer sets one or it needs credentials.

    OSS IQ asks a registry anonymously, so one with an `_authToken`, `_auth` or `_password` set for
    its host is left alone rather than followed into 401s.

    shortcut: `@scope:registry` lines are not read; a scoped package still goes to the default registry.

    Args:
        layers: Config layers, highest precedence first (see `npm_config_layers`).
    """
    url = next((value for layer in layers if isinstance(value := layer.get(REGISTRY_KEY), str) and value), None)
    if url is None:
        return None
    host_prefix = f"//{urlparse(url).netloc}/"
    if any(key.startswith(host_prefix) and key.endswith(AUTH_KEY_SUFFIXES) for layer in layers for key in layer):
        logger.debug("npm registry %s needs credentials; not following it", urlparse(url).hostname)
        return None
    return url


def npm_config_get(project_path: Path, key: str) -> str | None:
    """Return `key` as the npm on PATH resolves it, or None when npm is missing or does not know the key.

    `npm config get` prints `undefined` for a key that npm does not know.
    """
    try:
        result = subprocess.run(
            ["npm", "config", "get", key],
            cwd=project_path,
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("npm config probe failed: %s", exc)
        return None
    value = result.stdout.strip()
    return value if result.returncode == 0 and value != "undefined" else None


def npm_supports_release_age_exclude(project_path: Path) -> bool:
    """Return whether the npm on PATH knows `min-release-age-exclude`."""
    return npm_config_get(project_path, EXCLUDE_KEY) is not None


def release_age_exclude_args(layers: Sequence[Mapping[str, NpmrcValue]], names: Collection[str]) -> list[str]:
    """Return the `npm install` flags that exempt `names` from the cutoff on top of the list npm applies.

    The flag replaces that list for the run instead of adding to it, so the list is repeated.
    """
    if not names:
        return []
    return [f"--{EXCLUDE_KEY}={name}" for name in dict.fromkeys([*effective_exclude(layers), *names])]
