"""
Factory to instantiate API clients
"""

from collections.abc import Mapping

from ossiq.adapters.api_epss import EpssApiFirstOrg
from ossiq.adapters.api_npm import PackageRegistryApiNpm
from ossiq.adapters.api_osv import CveApiOsv
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.domain.common import ProjectPackagesRegistry, RegistryCredential, RepositoryProvider
from ossiq.settings import Settings

from .api_github import SourceCodeProviderApiGithub
from .api_interfaces import AbstractPackageRegistryApi, AbstractSourceCodeProviderApi


def create_source_code_provider(provider_type: RepositoryProvider, settings: Settings) -> AbstractSourceCodeProviderApi:
    """
    Return source code provider (like Github) using factory and respective type
    """
    if provider_type == RepositoryProvider.PROVIDER_GITHUB:
        return SourceCodeProviderApiGithub(settings)
    else:
        raise ValueError(f"Unknown source code provider type: {provider_type}")


def create_package_registry_api(
    package_registry: ProjectPackagesRegistry,
    settings: Settings,
    credentials: Mapping[str, RegistryCredential] | None = None,
) -> AbstractPackageRegistryApi:
    """
    Create instance of a specific ecosystem's package registry API

    Args:
        package_registry: The ecosystem.
        settings: Run settings.
        credentials: What the package manager's config sends to a registry, by URL prefix. Only npm
            takes them so far.
    """

    if package_registry == ProjectPackagesRegistry.NPM:
        return PackageRegistryApiNpm(settings, credentials)
    elif package_registry == ProjectPackagesRegistry.PYPI:
        return PackageRegistryApiPypi(settings)
    else:
        raise ValueError(f"Unknown package registry: {package_registry}")


def create_cve_database(settings: Settings) -> CveApiOsv:
    """Return CVE database client (osv.dev)."""
    return CveApiOsv(settings)


def create_epss_score_database(settings: Settings) -> EpssApiFirstOrg:
    """Return EPSS first.org API client (api.first.org)"""
    return EpssApiFirstOrg(settings)
