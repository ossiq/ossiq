"""Tests for the uv package manager adapter."""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from ossiq.adapters.package_managers.api_uv import PackageManagerPythonUv
from ossiq.domain.common import ProjectPackagesRegistry
from ossiq.domain.exceptions import PackageManagerLockfileParsingError
from ossiq.domain.packages_manager import UV
from ossiq.settings import Settings


@pytest.fixture
def uv_project_without_lockfile(temp_project_dir):
    """Create a project with only pyproject.toml (no uv.lock)."""
    pyproject_path = Path(temp_project_dir) / "pyproject.toml"

    pyproject_content = """
[project]
name = "no-lockfile-project"
version = "1.0.0"
dependencies = ["requests>=2.31.0"]
"""
    pyproject_path.write_text(pyproject_content)

    return temp_project_dir


@pytest.fixture
def uv_project_unsupported_version(temp_project_dir):
    """Create a project with an unsupported lockfile version."""
    pyproject_path = Path(temp_project_dir) / "pyproject.toml"
    lockfile_path = Path(temp_project_dir) / "uv.lock"

    pyproject_content = """
[project]
name = "unsupported-version-project"
version = "1.0.0"
"""
    pyproject_path.write_text(pyproject_content)

    # Lockfile with unsupported version
    lockfile_content = """
version = 99
revision = 99

[[package]]
name = "unsupported-version-project"
version = "1.0.0"
"""
    lockfile_path.write_text(lockfile_content)

    return temp_project_dir


# ============================================================================
# Test Static Methods
# ============================================================================


class TestProjectFiles:
    """Test suite for project_files() static method."""

    def test_project_files_paths(self, temp_project_dir):
        """Test that project_files returns correct file paths."""
        uv_project = PackageManagerPythonUv.project_files(temp_project_dir)

        assert uv_project.manifest == os.path.join(temp_project_dir, "pyproject.toml")
        assert uv_project.lockfile == os.path.join(temp_project_dir, "uv.lock")

    def test_project_files_namedtuple_fields(self, temp_project_dir):
        """Test that UvProject namedtuple has correct fields."""
        uv_project = PackageManagerPythonUv.project_files(temp_project_dir)

        # Test namedtuple field access
        assert hasattr(uv_project, "manifest")
        assert hasattr(uv_project, "lockfile")


class TestHasPackageManager:
    """Test suite for has_package_manager() static method."""

    def test_has_package_manager_with_both_files(self, uv_project_with_lockfile):
        """Test detection when both pyproject.toml and uv.lock exist."""
        assert PackageManagerPythonUv.has_package_manager(uv_project_with_lockfile) is True

    def test_has_package_manager_without_lockfile(self, uv_project_without_lockfile):
        """Test detection fails when uv.lock is missing."""
        assert PackageManagerPythonUv.has_package_manager(uv_project_without_lockfile) is False

    def test_has_package_manager_empty_directory(self, temp_project_dir):
        """Test detection fails in empty directory."""
        assert PackageManagerPythonUv.has_package_manager(temp_project_dir) is False

    def test_has_package_manager_only_lockfile(self, temp_project_dir):
        """Test detection fails when only uv.lock exists (no pyproject.toml)."""
        lockfile_path = Path(temp_project_dir) / "uv.lock"
        lockfile_path.write_text("version = 1\nrevision = 3")

        assert PackageManagerPythonUv.has_package_manager(temp_project_dir) is False


# ============================================================================
# Test Initialization
# ============================================================================


class TestInitialization:
    """Test suite for PackageManagerPythonUv initialization."""

    def test_initialization_success(self, uv_project_with_lockfile, settings):
        """Test successful initialization with valid project."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        assert uv_manager.project_path == uv_project_with_lockfile
        assert uv_manager.settings == settings
        assert uv_manager.package_manager_type == UV

    def test_initialization_validates_handlers(self, uv_project_with_lockfile, settings):
        """Test that initialization validates handler methods exist."""
        # This should not raise an error
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        # Verify handler exists
        assert hasattr(uv_manager, "parse_lockfile_v1_r3")
        assert callable(uv_manager.parse_lockfile_v1_r3)

    def test_repr_method(self, uv_project_with_lockfile, settings):
        """Test string representation of UV manager."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        assert repr(uv_manager) == "uv Package Manager"


# ============================================================================
# Test project_info
# ============================================================================


class TestProjectInfo:
    """Test suite for project_info() method."""

    def test_project_info_basic(self, uv_project_with_lockfile, settings):
        """Test extracting project info from a basic UV project."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        project = uv_manager.project_info()

        assert project.name == "test-project"
        assert project.project_path == uv_project_with_lockfile
        assert project.package_manager_type == UV

        dependency_tree = project.dependency_tree
        # Check main dependencies

        assert "requests" in dependency_tree.dependencies
        assert "click" in dependency_tree.dependencies

        assert dependency_tree.dependencies["requests"].version_installed == "2.31.0"
        assert dependency_tree.dependencies["click"].version_installed == "8.1.7"

        # Check optional dependencies
        assert "pytest" in dependency_tree.optional_dependencies
        assert "black" in dependency_tree.optional_dependencies

    @pytest.mark.parametrize(("requires_python", "floor"), [(">=3.12", "3.12"), (None, None)])
    def test_enrichment_is_told_the_python_floor_and_which_node_is_the_root(
        self, uv_project_with_lockfile, requires_python, floor
    ):
        """The floor decides which marker-gated requirements count; the root must never be fetched from PyPI."""
        pyproject = Path(uv_project_with_lockfile) / "pyproject.toml"
        if requires_python:
            pyproject.write_text(
                pyproject.read_text().replace(
                    'version = "1.0.0"', f'version = "1.0.0"\nrequires-python = "{requires_python}"', 1
                )
            )
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, Settings(skip_pypi_enrichment=False))

        with patch("ossiq.adapters.package_managers.api_uv.enrich_registry_constraints") as enrich:
            project = uv_manager.project_info()

        assert enrich.call_args.kwargs["python_floor"] == floor
        assert enrich.call_args.kwargs["root"] is project.dependency_tree

    def test_project_info_exposes_version_constraint_from_specifier(self, uv_project_with_lockfile, settings):
        """Test that project_info exposes version constraints via version_constraint_declared on Dependency.

        AAA Pattern:
        - Arrange: UV project with specifiers in the lockfile
        - Act: Call project_info() which runs the full adapter pipeline
        - Assert: version_constraint_declared on direct dependencies reflects pyproject.toml's own
          specifier — the value apply_pyproject_constraints reasserts from the manifest, not
          whatever Pass 2 happened to read off the lockfile.
        """
        # Arrange
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        # Act
        project = uv_manager.project_info()

        # Assert — version_constraint_declared matches the specifiers from pyproject.toml
        assert project.dependencies["requests"].version_constraint_declared == ">=2.31.0"
        assert project.dependencies["click"].version_constraint_declared == ">=8.1.0"
        assert project.optional_dependencies["pytest"].version_constraint_declared == ">=7.4.0"
        assert project.optional_dependencies["black"].version_constraint_declared == ">=23.0.0"

    def test_dependency_groups_are_optional_and_a_shared_name_is_held_to_every_range(self, temp_project_dir, settings):
        """Group deps sit beside extras with their requires-dev range; a name also in [project] is held to both."""
        (Path(temp_project_dir) / "pyproject.toml").write_text(
            '[project]\nname = "app"\nversion = "0.1.0"\ndependencies = ["ty~=0.0.115"]\n\n'
            '[dependency-groups]\ndev = ["ty~=0.0.100", "pytest~=9.2.0", {include-group = "lint"}]\n'
            'lint = ["ruff~=0.17.4"]\n'
        )
        (Path(temp_project_dir) / "uv.lock").write_text(
            """
version = 1
revision = 3

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "ty" }]

[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "ruff" }, { name = "ty" }]
lint = [{ name = "ruff" }]

[package.metadata]
requires-dist = [{ name = "ty", specifier = "~=0.0.115" }]

[package.metadata.requires-dev]
dev = [
    { name = "pytest", specifier = "~=9.2.0" },
    { name = "ruff", specifier = "~=0.17.4" },
    { name = "ty", specifier = "~=0.0.100" },
]
lint = [{ name = "ruff", specifier = "~=0.17.4" }]

[[package]]
name = "pytest"
version = "9.2.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "ruff"
version = "0.17.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "ty"
version = "0.0.115"
source = { registry = "https://pypi.org/simple" }
"""
        )

        project = PackageManagerPythonUv(temp_project_dir, settings).project_info()

        assert project.optional_dependencies["pytest"].version_constraint_declared == "~=9.2.0"
        assert project.optional_dependencies["ruff"].categories == ["dev", "lint"]
        assert project.dependencies["ty"].version_constraint_declared == "~=0.0.100,~=0.0.115"
        assert project.manifest_lock_divergent == []

    def test_project_info_with_dual_category_deps(self, uv_project_with_dual_category_deps, settings):
        """Test project with dependencies in multiple categories."""
        uv_manager = PackageManagerPythonUv(uv_project_with_dual_category_deps, settings)

        project = uv_manager.project_info()

        assert project.name == "multi-category-project"

        dependency_tree = project.dependency_tree

        # requests is both main and optional
        assert "requests" in dependency_tree.dependencies
        assert "requests" in dependency_tree.optional_dependencies

        assert "pytest" in dependency_tree.optional_dependencies
        pytest_dep = dependency_tree.optional_dependencies["pytest"]
        assert "dev" in pytest_dep.categories
        assert "test" in pytest_dep.categories

    def test_project_info_fallback_name(self, temp_project_dir, settings):
        """Test that project name falls back to directory name if not in pyproject.toml."""
        pyproject_path = Path(temp_project_dir) / "pyproject.toml"
        lockfile_path = Path(temp_project_dir) / "uv.lock"

        # pyproject.toml without [project] name
        pyproject_path.write_text("""
[build-system]
requires = ["setuptools"]
""")

        # Minimal lockfile
        lockfile_path.write_text(f"""
version = 1
revision = 3

[[package]]
name = "{os.path.basename(temp_project_dir)}"
version = "0.1.0"
""")

        uv_manager = PackageManagerPythonUv(temp_project_dir, settings)

        project = uv_manager.project_info()

        # Should use directory name as fallback
        assert project.name == os.path.basename(temp_project_dir)

    def test_project_info_unsupported_lockfile_version(self, uv_project_unsupported_version, settings):
        """Test error when lockfile version is unsupported."""
        uv_manager = PackageManagerPythonUv(uv_project_unsupported_version, settings)

        with pytest.raises(PackageManagerLockfileParsingError) as excinfo:
            uv_manager.project_info()

        assert "There's no parser for UV version `99` and revision `99`" in str(excinfo.value)

    def test_project_info_installed_package_version(self, uv_project_with_lockfile, settings):
        """Test installed_package_version() method on Project."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        project = uv_manager.project_info()

        # Test getting version from main dependencies
        assert project.installed_package_version("requests") == "2.31.0"
        assert project.installed_package_version("click") == "8.1.7"

        # Test getting version from optional dependencies
        assert project.installed_package_version("pytest") == "7.4.3"
        assert project.installed_package_version("black") == "23.12.1"

    def test_project_info_package_registry(self, uv_project_with_lockfile, settings):
        """Test that project has correct package registry."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        project = uv_manager.project_info()

        assert project.package_registry == ProjectPackagesRegistry.PYPI
