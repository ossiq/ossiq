"""
What the Python package manager adapters share: the logins their config sends to an index, and the
PyPI-based constraint enrichment of their parsers.
"""

import base64
import logging
import re
from collections.abc import Callable, Iterable, Mapping
from urllib.parse import unquote, urlsplit

import requests
from requests.utils import get_netrc_auth

from ossiq.adapters.package_managers.npm.settings import unset_variable
from ossiq.clients.batch import BatchClient, BatchStrategy
from ossiq.clients.client_pypi import PYPI_REGISTRY, PYPI_SIMPLE, PypiVersionBatchStrategy
from ossiq.clients.common import nerf_dart
from ossiq.domain.common import ConstraintType, PypiIndex, RegistryCredential
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.project import ConstraintSource, Dependency
from ossiq.domain.version import classify_pypi_specifier
from ossiq.solver.pep508 import applicable_requirements
from ossiq.tree.builder import NodeKey

logger = logging.getLogger(__name__)

LoginLookup = Callable[[str, str | None], RegistryCredential | None]
"""Finds the login for an index URL and the username it names, or None when there is none to give."""


def json_api_root(simple_url: str) -> str | None:
    """The JSON API root an index URL implies: `<prefix>/pypi` for `<prefix>/simple`, and none for any other URL.

    It is a guess that holds for pypi.org, Artifactory and devpi's mirrors. Never falling back to pypi.org's own
    keeps a private index from being asked about, or answered with, a public project of the same name.
    """
    base = simple_url.rstrip("/")
    return f"{base.removesuffix('/simple')}/pypi" if base.endswith("/simple") else None


def basic_credential(source: str, username: str, password: str) -> RegistryCredential:
    """A Basic login, which is all a package index takes: an API token goes in as the password."""
    return RegistryCredential(source, "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode())


def uv_env_login(name: str, environ: Mapping[str, str]) -> tuple[str | None, RegistryCredential | None]:
    """Return the username a named uv index's `UV_INDEX_<NAME>_*` variables set, and their login.

    The login names the unset variable when only one of the pair is set, and is None when neither is.
    """
    stem = f"UV_INDEX_{re.sub('[^A-Za-z0-9]', '_', name).upper()}"
    username, password = environ.get(f"{stem}_USERNAME"), environ.get(f"{stem}_PASSWORD")
    if username is not None and password is not None:
        return username, basic_credential(f"`{stem}_USERNAME` and `{stem}_PASSWORD`", username, password)
    if username is None and password is None:
        return None, None
    missing = f"{stem}_PASSWORD" if password is None else f"{stem}_USERNAME"
    return username, RegistryCredential(f"your uv settings for the `{name}` index", missing_variable=missing)


def index_credential(
    index: PypiIndex,
    environ: Mapping[str, str],
    netrc: Callable[[str], tuple[str, str] | None],
    stored: LoginLookup | None = None,
    keyring: LoginLookup | None = None,
) -> RegistryCredential | None:
    """Return the login one index's package manager would send it, from the first place that has one.

    The order is uv's (pip skips the second): URL userinfo, `UV_INDEX_<NAME>_*`, `~/.netrc`, uv's store, a
    keyring. A username alone narrows the last three; if they have nothing, it goes with an empty password, and
    a half-set variable pair names the missing variable.

    Args:
        index: The index and the setting that names it.
        environ: The environment the package manager will run with.
        netrc: Looks up the `~/.netrc` entry for a URL.
        stored: Looks up uv's credentials store; None for a package manager without one.
        keyring: Looks up a keyring; None when the package manager would not use one.
    """
    userinfo = f"the userinfo of {index.source}"
    if (variable := unset_variable(index.url)) is not None:
        return RegistryCredential(userinfo, missing_variable=variable)
    parts = urlsplit(index.url)
    username: str | None = None
    fallback: RegistryCredential | None = None
    if parts.username is not None:
        username = unquote(parts.username)
        if parts.password is not None:
            return basic_credential(userinfo, username, unquote(parts.password))
        fallback = basic_credential(userinfo, username, "")
    elif index.name:
        username, env_login = uv_env_login(index.name, environ)
        if env_login is not None and env_login.missing_variable is None:
            return env_login
        fallback = env_login
    if (found := netrc(index.url)) is not None and username in (None, found[0]):
        return basic_credential(f"the `~/.netrc` entry for `{parts.hostname}`", *found)
    # pypi.org never asks for a login, and a lookup there would start a keyring for nothing.
    if parts.hostname != urlsplit(PYPI_SIMPLE).hostname:
        for lookup in (stored, keyring):
            if lookup is not None and (login := lookup(index.url, username)) is not None:
                return login
    return fallback


def pypi_credentials(
    indexes: Iterable[PypiIndex],
    environ: Mapping[str, str],
    netrc: Callable[[str], tuple[str, str] | None] = get_netrc_auth,
    stored: LoginLookup | None = None,
    keyring: LoginLookup | None = None,
) -> dict[str, RegistryCredential]:
    """Return each index's login, keyed by its path and its host.

    Package files often sit beside the index rather than under it, as on Artifactory.

    Args:
        indexes: What the project's config names (see `uv_indexes` and `pip_indexes`).
        environ: The environment the package manager will run with.
        netrc: Looks up the `~/.netrc` entry for a URL.
        stored: Looks up uv's credentials store, for the managers that have one.
        keyring: Looks up a keyring, for the managers that would use one (see `pypi_logins`).

    Returns:
        The first login found for each index, under its path without a trailing `simple` and under its host.
    """
    credentials: dict[str, RegistryCredential] = {}
    for index in indexes:
        if (credential := index_credential(index, environ, netrc, stored, keyring)) is None:
            continue
        credentials.setdefault(re.sub(r"/\+?simple$", "", nerf_dart(index.url)), credential)
        credentials.setdefault(f"//{urlsplit(index.url).netloc.rpartition('@')[2]}", credential)
    return credentials


def run_info_batch(strategy: BatchStrategy, items: list) -> dict[tuple[str, str], dict]:
    """Run *items* through *strategy*, which answers `{(name, version): info}`; a failed item is left out."""
    return {pair: info for chunk in BatchClient(strategy).run_batch(items) for pair, info in chunk.items()}


def batch_fetch_info(
    packages: list[tuple[str, str]],
    session: requests.Session,
    base_url: str | None = PYPI_REGISTRY,
) -> dict[tuple[str, str], dict]:
    """Batch-fetch the JSON API's `info` for a list of (name, version) pairs, from the API at *base_url*.

    Args:
        packages: The releases to look up.
        session: The session to ask with, which carries any login.
        base_url: The JSON API root, or None for an index that has none: nothing is asked then.

    Returns:
        `info` per pair that answered.
    """
    if base_url is None:
        return {}
    items = [(name, version, f"{base_url}/{name}/{version}/json") for name, version in packages]
    return run_info_batch(PypiVersionBatchStrategy(session), items)


def enrich_registry_constraints(
    registry: dict[NodeKey, Dependency],
    requires_dist: Callable[[list[tuple[str, str]]], Mapping[tuple[str, str], list[str]]],
    *,
    python_floor: str | None = None,
    root: Dependency | None = None,
) -> None:
    """Walk all registry nodes and record what each one's PyPI metadata asks of its children.

    A lockfile says which version was picked, not what each parent asked of it, so every parent's
    requires_dist is fetched at its pinned version. Each parent's specifier for a child is appended
    to the child's `parent_constraints` (the solver's multi-parent L1), and the first one seen also
    fills a missing `version_defined`. Requirements gated on an extra count only when the parent
    enables that extra, and those gated on an environment marker only when some environment at or
    above *python_floor* reaches them.

    The project's own *root* node is never fetched: its dependencies come from the manifest, and
    PyPI may hold an unrelated package of the same name.

    Safe to call when PyPI is unreachable — enrichment is silently skipped.
    ADDITIVE and OVERRIDE constraint types are never downgraded.
    """
    parents = [
        node for node in registry.values() if node is not root and {**node.dependencies, **node.optional_dependencies}
    ]
    if not parents:
        return

    requires_dist_map = requires_dist([(node.canonical_name, node.version_installed) for node in parents])

    for node in parents:
        raw = requires_dist_map.get((node.canonical_name, node.version_installed))
        if not raw:
            continue
        spec_map = applicable_requirements(raw, node.extras or (), python_floor)
        for child in {**node.dependencies, **node.optional_dependencies}.values():
            specifier = spec_map.get(normalize_dist_name(child.canonical_name))
            if specifier is None:
                continue
            # One entry per parent, duplicates kept: update_impact removes a single occurrence
            # when it replaces the spec that one parent imposed.
            if specifier:
                child.parent_constraints.append(specifier)
            if child.version_defined is not None:
                continue
            child.version_defined = specifier or None
            if child.constraint_info.type not in (ConstraintType.ADDITIVE, ConstraintType.OVERRIDE):
                child.constraint_info = ConstraintSource(
                    type=classify_pypi_specifier(specifier or None),
                    source_file=child.constraint_info.source_file,
                )
