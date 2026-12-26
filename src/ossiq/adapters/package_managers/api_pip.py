"""
Support of pylock.toml package manager (PEP 751)
"""

import os
import tomllib
from collections import namedtuple
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from ossiq.adapters.api_interfaces import AbstractPackageManagerApi
from ossiq.adapters.api_pypi import PackageRegistryApiPypi
from ossiq.adapters.package_managers.api_pypi import enrich_registry_constraints, pypi_credentials
from ossiq.adapters.package_managers.pip.settings import pip_index_url, pip_indexes, pip_release_cutoff
from ossiq.adapters.package_managers.pypi_logins import pip_keyring_lookup
from ossiq.adapters.package_managers.utils import extract_min_python_version, find_lockfile_parser
from ossiq.clients.client_pypi import PYPI_SIMPLE
from ossiq.domain.common import ConstraintType, RegistryCredential
from ossiq.domain.exceptions import PackageManagerLockfileParsingError
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.packages_manager import PIP, PackageManagerType
from ossiq.domain.project import ConstraintSource, Dependency, Project
from ossiq.domain.release_cutoff import ReleaseCutoff
from ossiq.domain.version import classify_pypi_specifier
from ossiq.settings import Settings
from ossiq.tree.builder import LockfileTreeBuilder

PylockProject = namedtuple("PylockProject", ["manifest", "lockfile"])


class PyLockTreeBuilder(LockfileTreeBuilder):
    """
    Concrete tree builder for pylock.toml (PEP 751) lockfiles.

    Handles the [[packages]] list format where dependencies are
    provided as a list of name/version maps.
    """

    def get_all_packages(self) -> Iterable[dict]:
        """Returns the list of packages defined under the [[packages]] header.

        Filters out directory/editable packages (e.g., the project itself)
        which lack a version field. These are represented by the synthetic
        root entry injected from pyproject.toml instead.
        """
        return [pkg for pkg in self.raw_data.get("packages", []) if "version" in pkg]

    def classify_constraint(self, spec: str | None) -> ConstraintType:
        return classify_pypi_specifier(spec)

    def build_initial_dependency(
        self,
        name: str,
        canonical_name: str,
        version_installed: str,
        source: str | None,
        required_engine: str | None,
        version_defined: str | None,
    ):
        return Dependency(
            name=name,
            canonical_name=canonical_name,
            version_installed=version_installed,
            source=source,
            required_engine=required_engine,
            version_defined=version_defined,
            constraint_info=ConstraintSource(
                type=classify_pypi_specifier(version_defined),
                source_file="pyproject.toml",
            ),
        )

    def extract_package_identity(self, pkg_data: dict) -> tuple[str, str]:
        """Extracts name and the specific installed version."""
        return pkg_data["name"], pkg_data["version"]

    def extract_package_metadata(self, pkg_data: dict[str, Any]) -> tuple[str | None, str | None, str | None]:
        """
        Extracts source details, environment markers, and the nominal requirement.
        """
        # Source can be a string or a dict like { registry = "..." } or { git = "..." }
        source_val = pkg_data.get("source")
        source = None
        if isinstance(source_val, dict):
            # Extract the first available value from the source dict
            source = cast(str | None, next(iter(source_val.values()), None))
        elif isinstance(source_val, str):
            source = source_val
        elif isinstance(pkg_data.get("index"), str):
            # PEP 751: a package from an index names it, as uv.lock's `registry` does.
            source = pkg_data["index"]

        marker = pkg_data.get("marker")

        # Pulling version_defined from the metadata block if present
        v_def = pkg_data.get("metadata", {}).get("version_spec")

        return source, marker, v_def

    def get_raw_dependencies(self, pkg_data: dict) -> Iterable[tuple[str | None, Iterable[dict]]]:
        """Returns the list of dependency objects, including optional-dependencies."""
        if pkg_data.get("optional-dependencies", {}):
            yield from pkg_data.get("optional-dependencies", {}).items()

        yield None, pkg_data.get("dependencies", [])

    def extract_dependency_identity(self, dep_data: dict) -> tuple[str, str | None]:
        """
        In pylock, a dependency entry is usually: { name = "requests" }
        Sometimes it includes a version: { name = "requests", version = "2.31.0" }
        """
        return dep_data["name"], dep_data.get("version")


class PackageManagerPythonPip(AbstractPackageManagerApi):
    """
    Package Manager adapter for pylock.toml (PEP 751) lockfile format.

    Cross-references pyproject.toml to identify direct dependencies since
    pylock.toml does not include a project package entry.
    """

    settings: Settings
    package_manager_type: PackageManagerType = PIP
    project_path: str

    # Dynamic mapping between pylock lockfile versions
    # Note: lock-version is a string "1.0" in pylock.toml, unlike UV's integers
    supported_versions = {'lock_version == "1.0"': "parse_lockfile_v1_0"}

    @staticmethod
    def project_files(project_path: str) -> PylockProject:
        return PylockProject(
            os.path.join(project_path, PIP.primary_manifest.name),
            # NOTE: we know for sure that for PYLOCK lockfile is never None,
            # hence [possibly-missing-attribute] warning is False Positive here
            os.path.join(project_path, PIP.lockfile.name),  # type: ignore
        )

    @staticmethod
    def has_package_manager(project_path: str) -> bool:
        """
        Detect that pylock package manager is used in a project_path.
        Requires both pyproject.toml and pylock.toml.
        """
        project_files = PackageManagerPythonPip.project_files(project_path)

        if os.path.exists(project_files.manifest) and os.path.exists(project_files.lockfile):
            return True

        return False

    @staticmethod
    def registry_url(project_path: str) -> str | None:
        return pip_index_url(project_path)

    @staticmethod
    def registry_scopes(project_path: str) -> Mapping[str, str]:
        """Return each package pylock.toml records at an index other than the one pip installs from by default."""
        try:
            lock = tomllib.loads(Path(PackageManagerPythonPip.project_files(project_path).lockfile).read_text("utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            return {}
        default = (pip_index_url(project_path) or PYPI_SIMPLE).rstrip("/")
        return {
            normalize_dist_name(package["name"]): package["index"]
            for package in lock.get("packages", [])
            if isinstance(package.get("index"), str) and package["index"].rstrip("/") != default
        }

    @staticmethod
    def extra_index_urls(project_path: str) -> list[str]:
        return [index.url for index in pip_indexes(project_path) if not index.default]

    def registry_credentials(self) -> Mapping[str, RegistryCredential]:
        return pypi_credentials(
            pip_indexes(self.project_path), os.environ, keyring=pip_keyring_lookup(self.project_path)
        )

    def __init__(self, project_path: str, settings: Settings):
        super().__init__()
        self.settings = settings
        self.project_path = project_path

        # Validate that there's handler for pylock version
        for version_condition, version_handler in self.supported_versions.items():
            if not getattr(self, version_handler, None):
                raise TypeError(
                    f"There's no handler for {version_handler} for the version condition: {version_condition}"
                )

    def release_cutoff(self) -> ReleaseCutoff | None:
        """Return the `uploaded-prior-to` cutoff pip will enforce, so OSS IQ never recommends a release pip refuses."""
        return pip_release_cutoff(self.project_path, now=datetime.now(UTC))

    def parse_lockfile_v1_0(self, project_package_name: str, pylock_data: dict) -> tuple[Dependency, dict]:
        """
        Lockfile parser for pylock.toml lock-version "1.0"
        """
        builder = PyLockTreeBuilder(pylock_data)
        root_node = builder.build_graph(project_package_name)
        if not root_node:
            raise PackageManagerLockfileParsingError("Cannot parse pylock lockfile")

        return root_node, builder.registry

    def get_lockfile_parser(self, lock_version: str | None) -> Callable[..., tuple[Dependency, dict]]:
        """
        Find and return lockfile parser instance based on lock-version field.
        """

        context = {"lock_version": lock_version}

        handler_name = find_lockfile_parser(self.supported_versions, context)
        if not handler_name or not hasattr(self, handler_name):
            raise PackageManagerLockfileParsingError(f"There's no parser for pylock.toml lock-version `{lock_version}`")

        return getattr(self, handler_name)

    def load_pyproject_data(self):
        """
        Read and parse project-related data from both pyproject.toml and pylock.toml
        """
        project_files = PackageManagerPythonPip.project_files(self.project_path)

        try:
            with open(project_files.manifest, "rb") as f:
                pyproject_data = tomllib.load(f)
            with open(project_files.lockfile, "rb") as f:
                pylock_data = tomllib.load(f)
        except (FileNotFoundError, tomllib.TOMLDecodeError) as e:
            raise PackageManagerLockfileParsingError("Failed to read pylock project files") from e

        return pyproject_data, pylock_data

    def extract_pyproject_dependencies(self, pyproject_data: dict) -> tuple[set[str], dict[str, list[str]]]:
        """
        Extract direct and optional dependencies from pyproject.toml.

        Returns:
            Tuple of (direct_dependencies_set, optional_dependencies_map)
            where optional_dependencies_map is {category: [normalized_package_names]}
        """

        project_section = pyproject_data.get("project", {})

        # Extract direct dependencies
        direct_deps_raw = project_section.get("dependencies", [])
        direct_dependencies = {normalize_dist_name(dep) for dep in direct_deps_raw}

        # Extract optional dependencies by category
        optional_deps_raw = project_section.get("optional-dependencies", {})
        optional_dependencies_map = {}

        for category, deps_list in optional_deps_raw.items():
            normalized_deps = [normalize_dist_name(dep) for dep in deps_list]
            optional_dependencies_map[category] = normalized_deps

        return direct_dependencies, optional_dependencies_map

    def _build_enriched_pylock_data(
        self,
        project_package_name: str,
        project_version: str,
        direct_dependencies: set[str],
        optional_dependencies_map: dict[str, list[str]],
        pylock_data: dict,
    ) -> dict:
        """
        Build enriched pylock data by injecting a synthetic root package entry.

        pylock.toml (PEP 751) does not include the project itself as a package.
        We synthesize a root entry from pyproject.toml data so the builder
        can build a proper dependency graph with the project as root.
        """
        root_entry = {
            "name": project_package_name,
            "version": project_version,
            "dependencies": [{"name": dep} for dep in direct_dependencies],
            "optional-dependencies": {
                category: [{"name": dep} for dep in deps] for category, deps in optional_dependencies_map.items()
            },
        }

        # Create a copy with the root entry prepended
        enriched = dict(pylock_data)
        enriched["packages"] = [root_entry] + list(pylock_data.get("packages", []))

        return enriched

    def project_info(self) -> Project:
        """
        Extract project dependencies by cross-referencing pyproject.toml
        with pylock.toml to identify direct vs transitive dependencies.
        """

        pyproject_data, pylock_data = self.load_pyproject_data()

        project_section = pyproject_data.get("project", {})
        project_package_name = project_section.get("name", os.path.basename(self.project_path))
        project_version = project_section.get("version", "0.0.0")

        # Extract direct and optional dependencies from pyproject.toml
        direct_dependencies, optional_dependencies_map = self.extract_pyproject_dependencies(pyproject_data)

        # Enrich pylock data with synthetic root from pyproject.toml
        enriched_pylock_data = self._build_enriched_pylock_data(
            project_package_name, project_version, direct_dependencies, optional_dependencies_map, pylock_data
        )

        # Get the appropriate parser based on lock-version
        lockfile_parser = self.get_lockfile_parser(pylock_data.get("lock-version", None))

        dependency_tree, registry = lockfile_parser(project_package_name, enriched_pylock_data)

        requires_python = project_section.get("requires-python")
        engine_constraints = None
        if requires_python:
            min_py = extract_min_python_version(requires_python)
            if min_py:
                engine_constraints = {"python": min_py}

        if not self.settings.skip_pypi_enrichment:
            enrich_registry_constraints(
                registry,
                PackageRegistryApiPypi(self.settings, self.registry_credentials()).fetch_requires_dist,
                python_floor=engine_constraints["python"] if engine_constraints else None,
                root=dependency_tree,
            )

        return Project(
            package_manager_type=self.package_manager_type,
            name=project_package_name,
            project_path=self.project_path,
            dependency_tree=dependency_tree,
            engine_constraints=engine_constraints,
        )

    def __repr__(self):
        return f"{self.package_manager_type.name} Package Manager"
