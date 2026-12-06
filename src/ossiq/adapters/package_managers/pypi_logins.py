"""
The logins a Python package manager keeps outside the project's config: uv's credentials store and a keyring.

OSS IQ reads them only where the package manager would. uv looks in its store for every index and in a keyring
only when `keyring-provider = "subprocess"`, and only with a username. pip's `keyring-provider` defaults to
`auto`, which uses a keyring unless `no-input` is set. The `keyring` command is what both of them run for a
subprocess provider, so it is what is asked here.
"""

import functools
import logging
import os
import shutil
import subprocess
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ossiq.adapters.package_managers.api_pypi import LoginLookup, basic_credential
from ossiq.adapters.package_managers.pip.settings import pip_config_list, pip_config_value
from ossiq.domain.common import RegistryCredential

logger = logging.getLogger(__name__)

KEYRING_TIMEOUT = 30
"""Seconds one `keyring get` may run; a keyring behind a dialog nobody answers must not stall a scan."""
UV_CREDENTIALS_DIR_ENV = "UV_CREDENTIALS_DIR"
UV_KEYRING_PROVIDER_ENV = "UV_KEYRING_PROVIDER"
PROBE_TIMEOUT = 10
DEFAULT_PORTS = {"http": 80, "https": 443}
TRUE_VALUES = {"1", "true", "yes", "on"}


def clear_login_caches() -> None:
    """Forget what the last scan learned, so a long-running process sees a login that was added since."""
    keyring_credential.cache_clear()
    uv_credentials_dir.cache_clear()


@functools.cache
def keyring_credential(url: str, username: str | None) -> RegistryCredential | None:
    """Ask the `keyring` command for the login of an index, as uv and pip do with a subprocess provider.

    It is run with no input and a timeout, and asked for the URL without its userinfo and then for its host. With
    a username it answers a password; without one, `--mode creds` answers the username and password together.

    Args:
        url: The index URL, as the config writes it.
        username: The username the URL or settings name; None to ask the keyring for one.

    Returns:
        The login, or None when the keyring has none, the command is missing or it did not answer in time.
    """
    parts = urlsplit(url)
    host = parts.netloc.rpartition("@")[2]
    for service in dict.fromkeys((urlunsplit(parts._replace(netloc=host)), host)):
        command = ["keyring", "get", service, *([username] if username else ["--mode", "creds"])]
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=KEYRING_TIMEOUT,
                stdin=subprocess.DEVNULL,
                env={**os.environ, "ARTIFACTS_KEYRING_NONINTERACTIVE_MODE": "true"},
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.debug("keyring lookup for %s failed: %s", service, exc)
            return None
        lines = result.stdout.splitlines()
        if result.returncode != 0 or not lines:
            continue
        name, secret = (username, lines[0]) if username else (lines[0], lines[1] if len(lines) > 1 else "")
        if name and secret:
            return basic_credential(f"your keyring (`keyring get {service}`)", name, secret)
    return None


@functools.cache
def uv_credentials_dir() -> Path | None:
    """The directory of uv's credentials store: `UV_CREDENTIALS_DIR`, else what `uv auth dir` prints."""
    if env := os.environ.get(UV_CREDENTIALS_DIR_ENV):
        return Path(env)
    try:
        result = subprocess.run(
            ["uv", "auth", "dir"], capture_output=True, text=True, timeout=PROBE_TIMEOUT, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("uv auth dir probe failed: %s", exc)
        return None
    return Path(result.stdout.strip()) if result.returncode == 0 and result.stdout.strip() else None


def service_path(service: str, url: str) -> int | None:
    """The length of *service*'s path when it covers *url* (same origin, path prefix), else None."""
    wanted, asked = urlsplit(service), urlsplit(url)
    if (wanted.scheme, wanted.hostname, wanted.port or DEFAULT_PORTS.get(wanted.scheme)) != (
        asked.scheme,
        asked.hostname,
        asked.port or DEFAULT_PORTS.get(asked.scheme),
    ):
        return None
    prefix, path = wanted.path.rstrip("/"), asked.path.rstrip("/")
    return len(prefix) if path == prefix or path.startswith(f"{prefix}/") else None


def uv_stored_credential(url: str, username: str | None) -> RegistryCredential | None:
    """The login `uv auth login` stored for an index: the plaintext `credentials.toml` of uv's state directory.

    The entry whose service covers the index URL with the longest path wins, and the username must match
    when one is known. uv's native store (the `native-auth` preview) lives in the system keyring and is not read.

    Args:
        url: The index URL.
        username: The username the URL or settings name, or None to take whichever entry covers it.

    Returns:
        A Basic login, or a Bearer one for a token entry; None when the store has nothing for the index.
    """
    if (directory := uv_credentials_dir()) is None:
        return None
    try:
        entries: list[dict[str, Any]] = tomllib.loads((directory / "credentials.toml").read_text()).get(
            "credential", []
        )
    except (OSError, tomllib.TOMLDecodeError) as exc:
        logger.debug("uv credentials store not read: %s", exc)
        return None
    covering = sorted(
        (
            (length, entry)
            for entry in entries
            if isinstance(entry.get("service"), str)
            and (length := service_path(entry["service"], url)) is not None
            and (username is None or entry.get("username") == username)
        ),
        key=lambda found: -found[0],
    )
    if not covering:
        return None
    entry = covering[0][1]
    source = "the uv credentials store (`uv auth login`)"
    if entry.get("scheme") == "bearer" and isinstance(entry.get("token"), str):
        return RegistryCredential(source, f"Bearer {entry['token']}")
    if isinstance(entry.get("username"), str) and isinstance(entry.get("password"), str):
        return basic_credential(source, entry["username"], entry["password"])
    return None


def keyring_with_username(url: str, username: str | None) -> RegistryCredential | None:
    """The keyring's login for an index that names a username; uv asks the keyring for nothing else."""
    return keyring_credential(url, username) if username else None


def uv_keyring_lookup(layers: Sequence[Mapping[str, Any]], environ: Mapping[str, str]) -> LoginLookup | None:
    """The keyring lookup uv would make, or None when its `keyring-provider` is not `subprocess`.

    `UV_KEYRING_PROVIDER` beats the settings, which the highest layer that sets it decides.
    """
    provider = environ.get(UV_KEYRING_PROVIDER_ENV) or next(
        (layer["keyring-provider"] for layer in layers if "keyring-provider" in layer), None
    )
    return keyring_with_username if provider == "subprocess" and shutil.which("keyring") else None


def pip_keyring_lookup(project_path: str) -> LoginLookup | None:
    """The keyring lookup pip would make, or None when its `keyring-provider` rules a keyring out.

    `auto`, which is the default, tries a keyring unless `no-input` is set; a name that is not `disabled`
    asks for one. pip's `import` provider reads a keyring library in pip's own environment, which OSS IQ
    cannot see, so it is read through the `keyring` command like `subprocess`.
    """
    config = pip_config_list(project_path)
    provider = (pip_config_value(config, "keyring-provider") or "auto").lower()
    no_input = (pip_config_value(config, "no-input") or "").lower() in TRUE_VALUES
    if provider == "disabled" or (provider == "auto" and no_input) or not shutil.which("keyring"):
        return None
    return keyring_credential
