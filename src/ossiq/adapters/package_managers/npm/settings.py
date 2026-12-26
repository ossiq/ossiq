"""
npm's own limit on how recent a release it will install: `min-release-age` or `before`, less the
packages `min-release-age-exclude` names; and the registry it installs from, with the credential it
sends there.
"""

import base64
import binascii
import functools
import logging
import re
import subprocess
from collections.abc import Collection, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import unquote, urlsplit

from ossiq.clients.common import nerf_dart
from ossiq.domain.common import RegistryCredential
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.release_cutoff import ReleaseCutoff

logger = logging.getLogger(__name__)

MIN_RELEASE_AGE_SOURCE = "npm min-release-age"
BEFORE_SOURCE = "npm before"
MIN_RELEASE_AGE_KEY = "min-release-age"
BEFORE_KEY = "before"
EXCLUDE_KEY = "min-release-age-exclude"
GLOBALCONFIG_KEY = "globalconfig"
REGISTRY_KEY = "registry"
SCOPE_KEY = re.compile(r"^(@[^:/]+):registry$")  # @scope:registry
ENV_PREFIX = "npm_config_"
# The layers `npm_config_layers` returns, in its order, for naming where a credential was set.
LAYER_NAMES = ("environment", "project .npmrc", "user .npmrc", "global npmrc")
PROJECT_LAYER = LAYER_NAMES.index("project .npmrc")
CREDENTIAL_KEY = re.compile(r"^(//.+?):(_authToken|_auth|_password|username)$")  # //host[:port]/path/:setting
# npm's own pattern for `${VAR}`, with `\` escapes and `${VAR?}` for "empty when unset".
ENV_REFERENCE = re.compile(r"(?<!\\)(\\*)\$\{([^}]+?)(\?)?\}")
# Only ever passed to the install OSS IQ runs: npm keeps a locked version its cutoff would refuse,
# so nothing needs writing to an `.npmrc`, and nothing is left to clean up.
MIN_RELEASE_AGE_EXCEPTION_SETTING = "--min-release-age-exclude on npm install"
PROBE_TIMEOUT = 5

NpmrcValue = str | list[str]


def read_npmrc(path: Path) -> dict[str, NpmrcValue]:
    """Return the settings of an `.npmrc`, or {} when there is none.

    `key[]=value` lines collect into a list, as npm's ini parser does.

    shortcut: `[section]` headers are taken literally; npm config files rarely use them for these
    settings. `${VAR}` stays literal here too: `npm_config_layers` expands it, with the environment.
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
    layers = [env, *(expand_layer(read_npmrc(path), environ) for path in (project_path / ".npmrc", user))]
    global_path = global_npmrc(layers, project_path)
    return [*layers, expand_layer(read_npmrc(global_path), environ) if global_path else {}]


def expand_npm_env(text: str, environ: Mapping[str, str]) -> str:
    """Replace `${VAR}` the way npm does in a config file.

    An unset variable stays as written, so a caller can tell it was never replaced; `${VAR?}` is empty
    when unset. A `$` behind an odd number of backslashes is literal.

    Args:
        text: A config key or value.
        environ: The environment npm will run with.
    """

    def replace(match: re.Match[str]) -> str:
        escapes, name, optional = match.groups()
        if len(escapes) % 2:
            return match.group(0)[(len(escapes) + 1) // 2 :]
        value = environ.get(name)
        if value is None:
            return "" if optional else match.group(0)
        return escapes[len(escapes) // 2 :] + value

    return ENV_REFERENCE.sub(replace, text)


def expand_layer(layer: dict[str, NpmrcValue], environ: Mapping[str, str]) -> dict[str, NpmrcValue]:
    """Expand `${VAR}` in a config file's keys and values, as npm does when it reads the file."""
    return {
        expand_npm_env(key, environ): (
            [expand_npm_env(item, environ) for item in value]
            if isinstance(value, list)
            else expand_npm_env(value, environ)
        )
        for key, value in layer.items()
    }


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
    """Return the `registry` npm installs from, or None when no layer sets one.

    The URL may carry userinfo (`https://user:pass@host/`); `npm_credentials` turns that into a
    credential and the caller drops it from the URL.

    Args:
        layers: Config layers, highest precedence first (see `npm_config_layers`).
    """
    return next((value for layer in layers if isinstance(value := layer.get(REGISTRY_KEY), str) and value), None)


def npm_scoped_registries(layers: Sequence[Mapping[str, NpmrcValue]]) -> dict[str, str]:
    """Return the registry each `@scope:registry` line routes a scope to, the highest layer winning.

    Like `registry_from_npm_layers`, the URLs may carry userinfo.

    Args:
        layers: Config layers, highest precedence first (see `npm_config_layers`).

    Returns:
        scope (`@acme`) -> registry URL.
    """
    scopes: dict[str, str] = {}
    for layer in reversed(layers):
        for key, value in layer.items():
            if (match := SCOPE_KEY.match(key)) and isinstance(value, str) and value:
                scopes[match.group(1)] = value
    return scopes


def unset_variable(value: str) -> str | None:
    """The first `${VAR}` still in *value* after expansion, which is one that was not set."""
    match = ENV_REFERENCE.search(value)
    return match.group(2) if match else None


def credential_for_prefix(prefix: str, found: Mapping[str, tuple[str, str]]) -> RegistryCredential | None:
    """The credential npm-registry-fetch builds from the settings one `//host/path/` prefix has.

    Order of preference: `_authToken` (Bearer), `_auth` (Basic, already encoded), then `username` with
    a base64 `_password` (Basic). A setting that still names an unset variable gives a credential with
    no header, which says which variable to set.

    Args:
        prefix: The `//host[:port]/path/` the settings are keyed by.
        found: Setting name -> (layer name, value), the highest layer's value for each.
    """

    def source(setting: str) -> str:
        return f"`{prefix}:{setting}` in the {found[setting][0]}"

    for setting in ("_authToken", "_auth"):
        if setting in found:
            value = found[setting][1]
            if (variable := unset_variable(value)) is not None:
                return RegistryCredential(source(setting), missing_variable=variable)
            return RegistryCredential(source(setting), f"{'Bearer' if setting == '_authToken' else 'Basic'} {value}")
    if "username" in found and "_password" in found:
        name, password = found["username"][1], found["_password"][1]
        if (variable := unset_variable(name) or unset_variable(password)) is not None:
            return RegistryCredential(source("_password"), missing_variable=variable)
        try:
            decoded = base64.b64decode(password, validate=True).decode()
        except (binascii.Error, UnicodeDecodeError):
            logger.debug("Ignoring npm _password for %s: not base64 text", prefix)
            return None
        return RegistryCredential(
            source("_password"), "Basic " + base64.b64encode(f"{name}:{decoded}".encode()).decode()
        )
    return None


def npm_credentials(layers: Sequence[Mapping[str, NpmrcValue]]) -> dict[str, RegistryCredential]:
    """Return the credentials npm would send, by the `//host[:port]/path/` prefix each is scoped to.

    The highest layer that sets a setting wins, setting by setting. Userinfo in the effective
    `registry` URL, or in a `@scope:registry` one, is a Basic credential for that URL's prefix, unless a
    line already scopes one there.

    shortcut: unscoped `_authToken` and `_auth` lines are not read (npm 9 and later refuse them too),
    and `certfile`, `keyfile` and `always-auth` are ignored.

    Args:
        layers: Config layers, highest precedence first (see `npm_config_layers`).
    """
    settings: dict[str, dict[str, tuple[str, str]]] = {}
    for index, layer in reversed(list(enumerate(layers))):
        name = LAYER_NAMES[index] if index < len(LAYER_NAMES) else "npm config"
        for key, value in layer.items():
            if isinstance(value, str) and (match := CREDENTIAL_KEY.match(key)):
                settings.setdefault(match.group(1), {})[match.group(2)] = (name, value)
    credentials = {
        prefix: credential for prefix, found in settings.items() if (credential := credential_for_prefix(prefix, found))
    }
    urls = {
        REGISTRY_KEY: registry_from_npm_layers(layers),
        **{f"{scope}:registry": url for scope, url in npm_scoped_registries(layers).items()},
    }
    for setting, url in urls.items():
        if url and (parts := urlsplit(url)).username is not None:
            credentials.setdefault(
                f"{nerf_dart(url)}/",
                RegistryCredential(
                    f"the userinfo of `{setting}`",
                    "Basic "
                    + base64.b64encode(f"{unquote(parts.username)}:{unquote(parts.password or '')}".encode()).decode(),
                ),
            )
    return credentials


@functools.cache
def npm_config_get(project_path: Path, key: str) -> str | None:
    """Return `key` as the npm on PATH resolves it, or None when npm is missing or does not know the key.

    `npm config get` prints `undefined` for a key that npm does not know. Cached until the next scan
    starts (`create_package_managers` clears it): each probe starts npm (70-150 ms), and a scan reads
    the config layers several times.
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
