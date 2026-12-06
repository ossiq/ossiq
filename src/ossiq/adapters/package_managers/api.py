"""
Go over all available package managers APIs and
figure out which is appropriate for the project.

Note, that there could be multiple for mixed projects.
"""

import logging
from collections.abc import Iterable, Mapping, Sequence
from typing import Any
from urllib.parse import urlparse

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.package_managers.api_npm import PackageManagerJsNpm
from ossiq.adapters.package_managers.api_pep621 import PackageManagerPythonPep621
from ossiq.adapters.package_managers.api_pip import PackageManagerPythonPip
from ossiq.adapters.package_managers.api_pip_classic import PackageManagerPythonPipClassic
from ossiq.adapters.package_managers.api_pnpm import PackageManagerJsPnpm
from ossiq.adapters.package_managers.api_uv import PackageManagerPythonUv
from ossiq.adapters.package_managers.npm.settings import REGISTRY_KEY, npm_config_get, unset_variable
from ossiq.adapters.package_managers.pip.settings import pip_config_list
from ossiq.adapters.package_managers.pypi_logins import clear_login_caches
from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.exceptions import UnusableRegistryUrl
from ossiq.settings import Settings

logger = logging.getLogger(__name__)

# Precedence order, highest-featured adapter per registry first: create_package_managers yields at
# most one adapter per registry and this tuple is what decides which. A lockfile-backed adapter must
# come before a manifest-only one for the same registry (uv/pylock before pep621, pep621 before
# pip-classic), so a project with a real lockfile gets the fuller-featured driver. pnpm comes before
# npm because npm accepts any package.json while pnpm needs a pnpm signal.
PACKAGE_MANAGERS = (
    PackageManagerPythonUv,
    PackageManagerPythonPip,
    PackageManagerPythonPep621,
    PackageManagerPythonPipClassic,
    PackageManagerJsPnpm,
    PackageManagerJsNpm,
)


def plain_registry_url(url: str) -> str | None:
    """Return *url* without userinfo or a trailing `/`, or None when OSS IQ cannot follow it.

    A URL that is not plain http(s) is not followed. The userinfo is dropped here and sent as a login
    instead, so no secret reaches `Settings` or a log line.
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        logger.debug("Not following project registry %s: not a plain http(s) URL", parsed.hostname)
        return None
    return parsed._replace(netloc=parsed.netloc.rpartition("@")[2]).geturl().rstrip("/")


def registry_base(setting: str, url: str) -> str:
    """Return *url* as `plain_registry_url` gives it, or raise when the package manager could not ask it either.

    Only the address must be usable: a login that names an unset variable is sent as it stands, so the
    error for the refused registry names the variable.

    Args:
        setting: The config key that names *url*, such as `registry`, `@acme:registry` or `index-url`.
        url: The URL after `${VAR}` expansion.

    Raises:
        UnusableRegistryUrl: *url* is not plain http(s), or its address still names a variable that is not set.
    """
    parsed = urlparse(url)
    shown = parsed._replace(netloc=parsed.netloc.rpartition("@")[2]).geturl()
    base = plain_registry_url(url)
    variable = unset_variable(shown)
    if base is None or variable is not None:
        raise UnusableRegistryUrl(f"{setting}={shown}", variable)
    return base


def with_project_registry(
    settings: Settings,
    registry: ProjectPackagesRegistry,
    url: str | None,
    scopes: Mapping[str, str] | None = None,
    extras: Sequence[str] = (),
) -> Settings:
    """Point *settings* at the registry the project's own config names, when OSS IQ can follow it.

    A URL the user set explicitly (a flag, an `OSSIQ_*` variable or the config file) wins over the
    project's. A URL that is in play and not plain http(s), or whose address names an unset variable,
    stops the scan: falling back to the public registry would send it names that may be private.

    A URL's userinfo is dropped here: the credential travels apart from the URL (see
    `AbstractPackageManagerApi.registry_credentials`), so no secret reaches `Settings` or a log line.

    Args:
        settings: The run settings.
        registry: The ecosystem *url* belongs to.
        url: What the package manager's config names, or None.
        scopes: The registry each npm package scope, or each PyPI package, is routed to.
        extras: PyPI only: the extra indexes, asked before *url*.

    Returns:
        *settings*, or a copy with the registry URL fields adopted from the project.

    Raises:
        UnusableRegistryUrl: A registry, scope or index URL is not plain http(s), or names an unset variable.
    """
    adopted: dict[str, Any] = {}
    # Only a URL that is in play can stop the scan: an explicit setting replaces the project's.
    if registry == ProjectPackagesRegistry.NPM:
        if url is not None and "npm_registry_url" not in settings.model_fields_set:
            adopted["npm_registry_url"] = registry_base(REGISTRY_KEY, url)
        if scopes and "npm_scoped_registries" not in settings.model_fields_set:
            adopted["npm_scoped_registries"] = {
                scope: registry_base(f"{scope}:registry", scoped_url) for scope, scoped_url in scopes.items()
            }
    else:
        if url is not None and "pypi_simple_url" not in settings.model_fields_set:
            adopted["pypi_simple_url"] = registry_base("index-url", url)
        if scopes and "pypi_package_indexes" not in settings.model_fields_set:
            adopted["pypi_package_indexes"] = {
                name: registry_base(f"{name} index", raw) for name, raw in scopes.items()
            }
        if extras and "pypi_extra_index_urls" not in settings.model_fields_set:
            adopted["pypi_extra_index_urls"] = [registry_base("extra-index-url", raw) for raw in extras]
    return settings.model_copy(update=adopted) if adopted else settings


def create_package_managers(project_path: str, settings: Settings) -> Iterable[AbstractPackageManagerApi]:
    """Detect the package managers used in a project directory, at most one per registry.

    Adapters for the same registry regularly match the same tree - a uv project also has a
    `pyproject.toml` a PEP 621 adapter recognises, and may have a `requirements.txt` too. Yielding
    every match made those ties the adapters' own problem to break (api_pep621 used to call its two
    siblings' `has_package_manager` directly) and made `ProjectSources` warn about "multiple
    registry types" when both matches were the same registry. Precedence is the registry's job:
    first match per registry wins, in PACKAGE_MANAGERS order.

    Args:
        project_path: The project directory to probe.
        settings: Run settings, handed to each adapter constructed, with the registry URLs the
            project's own config names (see `with_project_registry`).

    Returns:
        One adapter instance per registry found, so more than one result means genuinely more than
        one ecosystem in the tree.
    """
    # One scan shares the `npm config get` probes; the next one asks the npm on PATH as it is then, so a
    # long-running `ossiq mcp` neither keeps an upgraded npm's old answers nor a timed-out probe's None.
    npm_config_get.cache_clear()
    pip_config_list.cache_clear()
    clear_login_caches()
    claimed: set[ProjectPackagesRegistry] = set()
    for managerType in PACKAGE_MANAGERS:
        registry = managerType.package_manager_type.package_registry
        if registry in claimed:
            continue
        if managerType.has_package_manager(project_path):
            claimed.add(registry)
            scoped = with_project_registry(
                settings,
                registry,
                managerType.registry_url(project_path),
                managerType.registry_scopes(project_path),
                managerType.extra_index_urls(project_path),
            )
            yield managerType(project_path, scoped)


def inspected_manifests() -> tuple[str, ...]:
    """The manifest filenames the registered adapters look for, in precedence order.

    So `UnknownProjectPackageManager`'s hint can name what was actually inspected instead of
    `sources/` keeping its own hardcoded copy of adapter knowledge - which would go stale the
    moment an adapter is added.
    """
    return tuple(dict.fromkeys(m.package_manager_type.primary_manifest.name for m in PACKAGE_MANAGERS))
