"""
Go over all available package managers APIs and
figure out which is appropriate for the project.

Note, that there could be multiple for mixed projects.
"""

import logging
from collections.abc import Iterable, Mapping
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


def plain_registry_url(url: str, registry: ProjectPackagesRegistry) -> str | None:
    """Return *url* without userinfo or a trailing `/`, or None when OSS IQ cannot follow it.

    A URL that is not plain http(s) is not followed. For PyPI, one that carries credentials is not
    followed either, until OSS IQ sends a login to a PyPI index.
    """
    parsed = urlparse(url)
    has_userinfo = bool(parsed.username or parsed.password)
    if parsed.scheme not in ("http", "https") or (has_userinfo and registry != ProjectPackagesRegistry.NPM):
        logger.debug(
            "Not following project registry %s: not a plain http(s) URL, or it carries credentials", parsed.hostname
        )
        return None
    return parsed._replace(netloc=parsed.netloc.rpartition("@")[2]).geturl().rstrip("/")


def npm_registry_base(setting: str, url: str) -> str:
    """Return npm *url* as `plain_registry_url` gives it, or raise when npm could not ask it either.

    Args:
        setting: The config key that names *url*, such as `registry` or `@acme:registry`.
        url: The URL after `${VAR}` expansion.

    Raises:
        UnusableRegistryUrl: *url* is not plain http(s), or still names a variable that is not set.
    """
    base = plain_registry_url(url, ProjectPackagesRegistry.NPM)
    variable = unset_variable(url)
    if base is None or variable is not None:
        parsed = urlparse(url)
        shown = parsed._replace(netloc=parsed.netloc.rpartition("@")[2]).geturl()
        raise UnusableRegistryUrl(f"{setting}={shown}", variable)
    return base


def with_project_registry(
    settings: Settings, registry: ProjectPackagesRegistry, url: str | None, scopes: Mapping[str, str] | None = None
) -> Settings:
    """Point *settings* at the registry the project's own config names, when OSS IQ can follow it.

    A URL the user set explicitly (a flag, an `OSSIQ_*` variable or the config file) wins over the
    project's. A PyPI index is left alone when its URL is not plain http(s), carries credentials or
    its JSON API root cannot be derived: the Simple URL must end in `/simple`, which gives
    `<prefix>/pypi`. Each would turn a scan that works today into one that fails. An npm URL that is
    not plain http(s) stops the scan instead, as it stops npm.

    An npm URL's userinfo is dropped here: the credential travels apart from the URL (see
    `AbstractPackageManagerApi.registry_credentials`), so no secret reaches `Settings` or a log line.

    Args:
        settings: The run settings.
        registry: The ecosystem *url* belongs to.
        url: What the package manager's config names, or None.
        scopes: npm only: the registry each package scope is routed to.

    Returns:
        *settings*, or a copy with the registry URL fields adopted from the project.

    Raises:
        UnusableRegistryUrl: An npm registry or scope URL is not plain http(s), or names an unset variable.
    """
    adopted: dict[str, Any] = {}
    if registry == ProjectPackagesRegistry.NPM:
        # Only a URL that is in play can stop the scan: an explicit setting replaces the project's.
        if url is not None and "npm_registry_url" not in settings.model_fields_set:
            adopted["npm_registry_url"] = npm_registry_base(REGISTRY_KEY, url)
        if scopes and "npm_scoped_registries" not in settings.model_fields_set:
            adopted["npm_scoped_registries"] = {
                scope: npm_registry_base(f"{scope}:registry", scoped_url) for scope, scoped_url in scopes.items()
            }
    elif url is not None and (base := plain_registry_url(url, registry)) is not None:
        if base.endswith("/simple"):
            adopted = {"pypi_simple_url": base, "pypi_json_url": f"{base.removesuffix('/simple')}/pypi"}
        else:
            logger.debug("Not following project index %s: its JSON API root cannot be derived", base)
    adopted = {field: value for field, value in adopted.items() if field not in settings.model_fields_set}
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
    claimed: set[ProjectPackagesRegistry] = set()
    for managerType in PACKAGE_MANAGERS:
        registry = managerType.package_manager_type.package_registry
        if registry in claimed:
            continue
        if managerType.has_package_manager(project_path):
            claimed.add(registry)
            scoped = with_project_registry(
                settings, registry, managerType.registry_url(project_path), managerType.registry_scopes(project_path)
            )
            yield managerType(project_path, scoped)


def inspected_manifests() -> tuple[str, ...]:
    """The manifest filenames the registered adapters look for, in precedence order.

    So `UnknownProjectPackageManager`'s hint can name what was actually inspected instead of
    `sources/` keeping its own hardcoded copy of adapter knowledge - which would go stale the
    moment an adapter is added.
    """
    return tuple(dict.fromkeys(m.package_manager_type.primary_manifest.name for m in PACKAGE_MANAGERS))
