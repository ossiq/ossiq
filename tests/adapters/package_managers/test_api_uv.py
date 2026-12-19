# pylint: disable=redefined-outer-name,unused-variable,protected-access,unused-argument
"""
Tests for PackageManagerPythonUv adapter.

Tests focus on:
1. API sanity checks (static methods, initialization)
2. Lockfile parsing for UV version 1 revision 3
3. Parser selection logic
4. Project info extraction
5. Error handling
"""

import dataclasses
import os
import subprocess
import tempfile
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from packaging.requirements import Requirement

from ossiq.adapters.package_managers.api_uv import (
    UV_CONFIG_FILE_ENV,
    UV_DEFAULT_INDEX_ENV,
    UV_EXCLUDE_NEWER_ENV,
    UV_EXCLUDE_NEWER_EXCEPTION_SETTING,
    UV_INDEX_URL_ENV,
    UV_NO_CONFIG_ENV,
    PackageManagerPythonUv,
    apply_pyproject_constraints,
    exemption_instant,
    find_pyproject_direct_specifiers,
    locked_uv_settings,
    merge_uv_settings,
    project_owns_uv_settings,
    project_uv_settings,
    release_cutoff_from_uv_settings,
    replace_specifier,
    update_exclude_newer_package,
    upsert_uv_override_dependencies,
    uv_default_index,
    uv_indexes,
    uv_settings_layers,
)
from ossiq.domain.common import ConstraintType, ProjectPackagesRegistry
from ossiq.domain.exceptions import PackageManagerExecutionError, PackageManagerLockfileParsingError
from ossiq.domain.packages_manager import UV
from ossiq.domain.project import Dependency
from ossiq.domain.update_plan import UpdateEntry, UpdatePlan
from ossiq.settings import Settings

# ============================================================================
# Fixtures
# ============================================================================


@pytest.fixture
def settings():
    """Create Settings instance for testing."""
    return Settings(skip_pypi_enrichment=True)


@pytest.fixture
def temp_project_dir():
    """Create a temporary directory for test projects."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir


@pytest.fixture
def uv_project_with_lockfile(temp_project_dir):
    """
    Create a temporary UV project with pyproject.toml and uv.lock files.

    Returns a project with:
    - Main dependencies: requests, click
    - Optional dependencies: pytest (in 'dev' category), black (in 'dev' category)
    """
    pyproject_path = Path(temp_project_dir) / "pyproject.toml"
    lockfile_path = Path(temp_project_dir) / "uv.lock"

    # Create pyproject.toml
    pyproject_content = """
[project]
name = "test-project"
version = "1.0.0"
dependencies = [
    "requests>=2.31.0",
    "click>=8.1.0",
]

[project.optional-dependencies]
dev = [
    "pytest>=7.4.0",
    "black>=23.0.0",
]
"""
    pyproject_path.write_text(pyproject_content)

    # Create uv.lock with version 1 revision 3
    # Real uv.lock stores version specifiers from pyproject.toml in the root package's
    # [package.metadata].requires-dist block, not in the dependencies entries themselves,
    # and tags an extra's entries with an `extra == '<name>'` marker.
    lockfile_content = """
version = 1
revision = 3

[[package]]
name = "test-project"
version = "1.0.0"
dependencies = [
    { name = "requests" },
    { name = "click" },
]

[package.optional-dependencies]
dev = [
    { name = "pytest" },
    { name = "black" },
]

[package.metadata]
requires-dist = [
    { name = "black", marker = "extra == 'dev'", specifier = ">=23.0.0" },
    { name = "click", specifier = ">=8.1.0" },
    { name = "pytest", marker = "extra == 'dev'", specifier = ">=7.4.0" },
    { name = "requests", specifier = ">=2.31.0" },
]
provides-extras = ["dev"]

[[package]]
name = "requests"
version = "2.31.0"
dependencies = [
    { name = "urllib3" },
    { name = "certifi" },
]

[[package]]
name = "urllib3"
version = "2.0.4"

[[package]]
name = "certifi"
version = "2023.7.22"

[[package]]
name = "click"
version = "8.1.7"

[[package]]
name = "pytest"
version = "7.4.3"
dependencies = [
    { name = "pluggy" },
]

[[package]]
name = "pluggy"
version = "1.3.0"

[[package]]
name = "black"
version = "23.12.1"
"""
    lockfile_path.write_text(lockfile_content)

    return temp_project_dir


@pytest.fixture
def uv_project_with_dual_category_deps(temp_project_dir):
    """
    Create a UV project where a dependency appears in multiple categories.

    This tests the edge case where one package is both a main dependency
    and an optional dependency in multiple categories.
    """
    pyproject_path = Path(temp_project_dir) / "pyproject.toml"
    lockfile_path = Path(temp_project_dir) / "uv.lock"

    pyproject_content = """
[project]
name = "multi-category-project"
version = "1.0.0"
dependencies = [
    "requests>=2.31.0",
]

[project.optional-dependencies]
dev = [
    "requests>=2.31.0",
    "pytest>=7.4.0",
]
test = [
    "pytest>=7.4.0",
]
"""
    pyproject_path.write_text(pyproject_content)

    lockfile_content = """
version = 1
revision = 3

[[package]]
name = "multi-category-project"
version = "1.0.0"
dependencies = [
    { name = "requests" },
]

[package.optional-dependencies]
dev = [
    { name = "requests" },
    { name = "pytest" },
]
test = [
    { name = "pytest" },
]

[[package]]
name = "requests"
version = "2.31.0"

[[package]]
name = "pytest"
version = "7.4.3"
"""
    lockfile_path.write_text(lockfile_content)

    return temp_project_dir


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


@pytest.fixture
def uv_project_missing_main_package(temp_project_dir):
    """Create a lockfile that doesn't contain the main project package."""
    pyproject_path = Path(temp_project_dir) / "pyproject.toml"
    lockfile_path = Path(temp_project_dir) / "uv.lock"

    pyproject_content = """
[project]
name = "missing-main-project"
version = "1.0.0"
"""
    pyproject_path.write_text(pyproject_content)

    # Lockfile without the main package
    lockfile_content = """
version = 1
revision = 3

[[package]]
name = "some-other-package"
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
# Test parse_lockfile_v1_r3
# ============================================================================


class TestParseLockfileV1R3:
    """Test suite for parse_lockfile_v1_r3() method."""

    def test_parse_basic_dependencies(self, uv_project_with_lockfile, settings):
        """Test parsing main dependencies from lockfile."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        # Read lockfile manually for testing

        lockfile_path = Path(uv_project_with_lockfile) / "uv.lock"
        with open(lockfile_path, "rb") as f:
            uv_lock_data = tomllib.load(f)

        dependency_tree, _ = uv_manager.parse_lockfile_v1_r3("test-project", uv_lock_data)

        # Main dependencies should contain requests and click
        assert "requests" in dependency_tree.dependencies
        assert "click" in dependency_tree.dependencies

        assert dependency_tree.dependencies["requests"].version_installed == "2.31.0"
        assert dependency_tree.dependencies["click"].version_installed == "8.1.7"

        # Should NOT include the project itself
        assert "test-project" not in dependency_tree.dependencies

    def test_parse_optional_dependencies(self, uv_project_with_lockfile, settings):
        """Test parsing optional dependencies with categories."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        lockfile_path = Path(uv_project_with_lockfile) / "uv.lock"
        with open(lockfile_path, "rb") as f:
            uv_lock_data = tomllib.load(f)

        dependency_tree, _ = uv_manager.parse_lockfile_v1_r3("test-project", uv_lock_data)

        # Optional dependencies should contain pytest and black
        assert "pytest" in dependency_tree.optional_dependencies
        assert "black" in dependency_tree.optional_dependencies

        assert dependency_tree.optional_dependencies["pytest"].version_installed == "7.4.3"
        assert dependency_tree.optional_dependencies["black"].version_installed == "23.12.1"

        # Verify categories are assigned
        assert "dev" in dependency_tree.optional_dependencies["pytest"].categories
        assert "dev" in dependency_tree.optional_dependencies["black"].categories

    def test_an_edge_that_enables_an_extra_records_it_on_the_target(self, uv_project_with_lockfile, settings):
        """uv.lock writes `{ name = "uvicorn", extra = ["standard"] }`; the target installs with that extra."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        uv_lock_data = {
            "package": [
                {
                    "name": "test-project",
                    "version": "0.1.0",
                    "source": {"virtual": "."},
                    "dependencies": [{"name": "uvicorn", "extra": ["standard"]}, {"name": "click"}],
                },
                {
                    "name": "uvicorn",
                    "version": "0.54.0",
                    "source": {"registry": "https://pypi.org/simple"},
                    "optional-dependencies": {"standard": [{"name": "httptools"}]},
                },
                {"name": "click", "version": "8.1.7", "source": {"registry": "https://pypi.org/simple"}},
                {"name": "httptools", "version": "0.8.0", "source": {"registry": "https://pypi.org/simple"}},
            ]
        }

        dependency_tree, _ = uv_manager.parse_lockfile_v1_r3("test-project", uv_lock_data)

        assert dependency_tree.dependencies["uvicorn"].extras == ["standard"]
        assert dependency_tree.dependencies["click"].extras is None
        assert "httptools" in dependency_tree.dependencies["uvicorn"].optional_dependencies

    def test_a_pin_in_an_extra_is_classified_pinned(self, uv_project_with_lockfile, settings):
        """An extra's pin keeps its type, so it is frozen by default like a pin in [project.dependencies]."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        uv_lock_data = {
            "package": [
                {
                    "name": "test-project",
                    "version": "0.1.0",
                    "source": {"virtual": "."},
                    "optional-dependencies": {"docs": [{"name": "foo"}]},
                    "metadata": {
                        "requires-dist": [{"name": "foo", "marker": "extra == 'docs'", "specifier": "==1.0.0"}]
                    },
                },
                {"name": "foo", "version": "1.0.0", "source": {"registry": "https://pypi.org/simple"}},
            ]
        }

        dependency_tree, _ = uv_manager.parse_lockfile_v1_r3("test-project", uv_lock_data)

        foo = dependency_tree.optional_dependencies["foo"]
        assert foo.version_constraint_declared == "==1.0.0"
        assert foo.constraint_info.type == ConstraintType.PINNED

    def test_parse_transitive_dependencies_ignored(self, uv_project_with_lockfile, settings):
        """
        Test that transitive dependencies are not included.

        Transitive dependencies (like urllib3, certifi, pluggy) should not
        be in either dependencies or optional_dependencies.
        """
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        lockfile_path = Path(uv_project_with_lockfile) / "uv.lock"
        with open(lockfile_path, "rb") as f:
            uv_lock_data = tomllib.load(f)

        dependency_tree, _ = uv_manager.parse_lockfile_v1_r3("test-project", uv_lock_data)

        # Transitive dependencies should NOT be included
        for dep in ["urllib3", "certifi", "pluggy"]:
            assert dep not in dependency_tree.dependencies

        for dep in ["urllib3", "certifi", "pluggy"]:
            assert dep not in dependency_tree.optional_dependencies

    def test_parse_dual_category_dependencies(self, uv_project_with_dual_category_deps, settings):
        """
        Test dependencies that appear in multiple categories.

        Tests the edge case where a package is both a main dependency
        and in multiple optional dependency categories.
        """
        uv_manager = PackageManagerPythonUv(uv_project_with_dual_category_deps, settings)

        lockfile_path = Path(uv_project_with_dual_category_deps) / "uv.lock"
        with open(lockfile_path, "rb") as f:
            uv_lock_data = tomllib.load(f)

        dependency_tree, _ = uv_manager.parse_lockfile_v1_r3("multi-category-project", uv_lock_data)

        # requests should be in both main dependencies and optional
        assert "requests" in dependency_tree.dependencies
        assert "requests" in dependency_tree.optional_dependencies

        # requests should have 'dev' category
        assert "dev" in dependency_tree.dependencies["requests"].categories

        # pytest should be in multiple categories
        # Pytest is not in production dependencies
        assert "pytest" not in dependency_tree.dependencies
        # but it is in two optional categories
        assert "pytest" in dependency_tree.optional_dependencies
        assert "dev" in dependency_tree.optional_dependencies["pytest"].categories
        assert "test" in dependency_tree.optional_dependencies["pytest"].categories

    def test_parse_lockfile_sets_version_defined_from_specifier(self, uv_project_with_lockfile, settings):
        """Test that version_defined is populated from [package.metadata].requires-dist.

        AAA Pattern:
        - Arrange: Load lockfile where specifiers are in metadata.requires-dist (real UV format)
        - Act: Parse lockfile via parse_lockfile_v1_r3
        - Assert: version_defined reflects the specifier string, not None
        """
        # Arrange
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        lockfile_path = Path(uv_project_with_lockfile) / "uv.lock"
        with open(lockfile_path, "rb") as f:
            uv_lock_data = tomllib.load(f)

        # Act
        dependency_tree, _ = uv_manager.parse_lockfile_v1_r3("test-project", uv_lock_data)

        # Assert — direct production deps pick up the specifier from the root's entry
        requests_dep = dependency_tree.dependencies["requests"]
        click_dep = dependency_tree.dependencies["click"]
        assert requests_dep.version_defined == ">=2.31.0"
        assert click_dep.version_defined == ">=8.1.0"

        # Assert — optional deps also pick up their specifiers
        pytest_dep = dependency_tree.optional_dependencies["pytest"]
        black_dep = dependency_tree.optional_dependencies["black"]
        assert pytest_dep.version_defined == ">=7.4.0"
        assert black_dep.version_defined == ">=23.0.0"

        # Assert — transitive deps without a specifier remain None
        assert dependency_tree.dependencies["requests"].version_installed == "2.31.0"
        urllib3 = next(
            (d for d in dependency_tree.dependencies["requests"].dependencies.values() if d.name == "urllib3"),
            None,
        )
        assert urllib3 is not None
        assert urllib3.version_defined is None

    def test_parse_missing_main_package_error(self, uv_project_missing_main_package, settings):
        """Test error when main project package is not in lockfile."""
        uv_manager = PackageManagerPythonUv(uv_project_missing_main_package, settings)

        lockfile_path = Path(uv_project_missing_main_package) / "uv.lock"
        with open(lockfile_path, "rb") as f:
            uv_lock_data = tomllib.load(f)

        with pytest.raises(PackageManagerLockfileParsingError) as excinfo:
            uv_manager.parse_lockfile_v1_r3("missing-main-project", uv_lock_data)

        assert "Cannot parse UV lockfile" in str(excinfo.value)

    def test_parse_empty_dependencies(self, temp_project_dir, settings):
        """Test parsing when project has no dependencies."""
        pyproject_path = Path(temp_project_dir) / "pyproject.toml"
        lockfile_path = Path(temp_project_dir) / "uv.lock"

        pyproject_path.write_text("""
[project]
name = "empty-deps-project"
version = "1.0.0"
""")

        lockfile_path.write_text("""
version = 1
revision = 3

[[package]]
name = "empty-deps-project"
version = "1.0.0"
""")

        uv_manager = PackageManagerPythonUv(temp_project_dir, settings)

        with open(lockfile_path, "rb") as f:
            uv_lock_data = tomllib.load(f)

        dependency_tree, _ = uv_manager.parse_lockfile_v1_r3("empty-deps-project", uv_lock_data)

        assert len(dependency_tree.dependencies) == 0
        assert len(dependency_tree.optional_dependencies) == 0


# ============================================================================
# Test get_lockfile_parser
# ============================================================================


class TestGetLockfileParser:
    """Test suite for get_lockfile_parser() method."""

    def test_get_parser_v1_r3(self, uv_project_with_lockfile, settings):
        """Test getting parser for version 1 revision 3."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        parser = uv_manager.get_lockfile_parser(1, 3)

        assert parser is not None
        assert parser == uv_manager.parse_lockfile_v1_r3

    def test_get_parser_v1_r4_fallback(self, uv_project_with_lockfile, settings):
        """Test that v1 r4+ falls back to v1 r3 parser (per CEL expression)."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        parser = uv_manager.get_lockfile_parser(1, 4)

        # Should still get v1_r3 parser (version == 1 && revision >= 3)
        assert parser is not None
        assert parser == uv_manager.parse_lockfile_v1_r3

    def test_get_parser_unsupported_version(self, uv_project_with_lockfile, settings):
        """Test error for unsupported lockfile version."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        with pytest.raises(PackageManagerLockfileParsingError) as excinfo:
            uv_manager.get_lockfile_parser(99, 99)

        assert "There's no parser for UV version `99` and revision `99`" in str(excinfo.value)

    def test_get_parser_v1_r2_unsupported(self, uv_project_with_lockfile, settings):
        """Test that v1 r2 (older revision) is not supported."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        with pytest.raises(PackageManagerLockfileParsingError) as excinfo:
            uv_manager.get_lockfile_parser(1, 2)

        assert "There's no parser for UV version `1` and revision `2`" in str(excinfo.value)

    def test_get_parser_with_none_version(self, uv_project_with_lockfile, settings):
        """Test error when version is None."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        # When version is None, CEL condition doesn't match, returns None handler
        with pytest.raises(PackageManagerLockfileParsingError) as excinfo:
            uv_manager.get_lockfile_parser(None, 3)

        assert "There's no parser for UV version `None` and revision `3`" in str(excinfo.value)

    def test_get_parser_with_none_revision(self, uv_project_with_lockfile, settings):
        """Test error when revision is None."""
        uv_manager = PackageManagerPythonUv(uv_project_with_lockfile, settings)

        # CEL evaluation with None raises ValueError, not our custom exception
        with pytest.raises(TypeError) as excinfo:
            uv_manager.get_lockfile_parser(1, None)

        assert "No such overload" in str(excinfo.value)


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

    def test_dependency_groups_are_optional_and_production_wins_a_shared_name(self, temp_project_dir, settings):
        """Group deps sit beside extras with their requires-dev range; a name also in [project] keeps that range."""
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
        assert project.dependencies["ty"].version_constraint_declared == "~=0.0.115"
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


# ============================================================================
# Integration tests against real testdata
# ============================================================================

_VERSION_CONSTRAINT_TESTDATA = os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "testdata", "pypi", "version-constraint"
)
_UV_TESTDATA = os.path.join(os.path.dirname(__file__), "..", "..", "..", "testdata", "pypi", "uv")


class TestVersionConstraintIntegration:
    """Integration tests against testdata/pypi/version-constraint/ real lockfile."""

    @pytest.mark.parametrize(
        "pkg_name,expected_constraint",
        [
            ("requests", "~=2.31.0"),
            ("pydantic", ">=2.0.0"),
            ("scikit-learn", "<2.0.0"),
            ("jsonschema", "<4.5.0,>=4.0.0a6"),
            ("numpy", "!=1.24.2,<2.0.0,>=1.20.0"),
        ],
    )
    def test_version_constraint_extracted_from_metadata_requires_dist(
        self, pkg_name: str, expected_constraint: str, settings: Settings
    ):
        """Test version_constraint_declared reflects pyproject.toml's own specifier text.

        AAA Pattern:
        - Arrange: Point adapter at real testdata project with diverse PEP 440 constraints
        - Act: Call project_info() to parse the real lockfile
        - Assert: version_constraint_declared on each direct dep matches pyproject.toml's declared
          specifier verbatim, even where uv.lock's own [package.metadata].requires-dist records
          the semantically-equivalent clauses in a different order (e.g. numpy, jsonschema below).
        """
        # Arrange
        uv_manager = PackageManagerPythonUv(_VERSION_CONSTRAINT_TESTDATA, settings)

        # Act
        project = uv_manager.project_info()

        # Assert
        dep = project.dependencies.get(pkg_name)
        assert dep is not None, f"{pkg_name!r} not found in project dependencies"
        assert dep.version_constraint_declared == expected_constraint


# ============================================================================
# Test constraint classification for PyPI specifiers (via UV adapter)
# ============================================================================


class TestConstraintClassificationUv:
    """Test that constraint_info.type is set correctly for PyPI/UV specifiers."""

    @pytest.mark.parametrize(
        "pkg_name,expected_type",
        [
            ("requests", ConstraintType.NARROWED),  # ~=2.31.0  → compatible release
            ("pydantic", ConstraintType.DECLARED),  # >=2.0.0   → lower bound only
            ("scikit-learn", ConstraintType.NARROWED),  # <2.0.0  → upper bound only
            ("jsonschema", ConstraintType.NARROWED),  # >=4.0.0a6,<4.5.0  → compound
            ("numpy", ConstraintType.NARROWED),  # >=1.20.0,!=1.24.2,<2.0.0  → compound
        ],
    )
    def test_constraint_type_from_specifier(self, pkg_name: str, expected_type: ConstraintType, settings: Settings):
        """constraint_info.type should reflect specifier specificity for UV packages."""
        uv_manager = PackageManagerPythonUv(_VERSION_CONSTRAINT_TESTDATA, settings)
        project = uv_manager.project_info()
        dep = project.dependencies.get(pkg_name)
        assert dep is not None, f"{pkg_name!r} not found"
        assert dep.constraint_info.type == expected_type, (
            f"{pkg_name}: expected {expected_type}, got {dep.constraint_info.type}"
        )

    @pytest.mark.parametrize(
        "pkg_name,expected_spec",
        [
            ("black", "~=25.11.0"),  # extra `test`
            ("mkdocs-material", "~=9.7.1"),  # extra `docs`
            ("pytest", "~=9.0.1"),  # extra `test`
        ],
    )
    def test_range_in_an_extra_is_classified_like_a_main_dependency(
        self, pkg_name: str, expected_spec: str, settings: Settings
    ):
        """An extra's `~=` range is NARROWED, so `apply` can widen it when the recommendation leaves it."""
        project = PackageManagerPythonUv(_UV_TESTDATA, settings).project_info()

        dep = project.optional_dependencies.get(pkg_name)
        assert dep is not None, f"{pkg_name!r} not found"
        assert dep.version_defined == expected_spec
        assert dep.constraint_info.type == ConstraintType.NARROWED


# ============================================================================
# Helpers for update script tests
# ============================================================================


def make_update_entry(
    name: str,
    current: str,
    recommended: str,
    version_defined: str | None = None,
    constraint_type: ConstraintType = ConstraintType.DECLARED,
    is_direct: bool = True,
    is_forced: bool = False,
) -> UpdateEntry:
    return UpdateEntry(
        package_name=name,
        current_version=current,
        recommended_version=recommended,
        is_direct=is_direct,
        reason=None,
        version_defined=version_defined,
        constraint_type=constraint_type,
        is_forced=is_forced,
    )


def make_update_plan(
    direct: list[UpdateEntry] | None = None,
    transitive: list[UpdateEntry] | None = None,
    pin_all: bool = False,
    project_path: str = "/tmp/test-project",
) -> UpdatePlan:
    return UpdatePlan(
        project_name="test-project",
        project_path=project_path,
        registry_type="PYPI",
        package_manager_name="uv",
        direct_entries=direct or [],
        transitive_entries=transitive or [],
        pin_all=pin_all,
    )


# ============================================================================
# Test resolve_direct_specifier
# ============================================================================


class TestResolveDirectSpecifier:
    """Tests for the static helper that decides sed vs lockfile-only per entry."""

    @pytest.mark.parametrize(
        "declared_specifier,constraint_type,pin_all,is_forced,expected",
        [
            ("~=8.0.0", ConstraintType.NARROWED, True, False, "==9.0.4"),
            (">=8.0.0", ConstraintType.DECLARED, False, False, ">=8.0.0"),
            ("~=8.0.0", ConstraintType.NARROWED, False, False, "~=9.0.4"),
            ("~=8.0", ConstraintType.NARROWED, False, False, "~=9.0"),
            ("==8.0.0", ConstraintType.PINNED, False, False, "==9.0.4"),
            (">=8.0,<9.0", ConstraintType.NARROWED, False, False, "==9.0.4"),
            (None, ConstraintType.DECLARED, False, False, None),
            (">=8.0.0", ConstraintType.DECLARED, False, True, "==9.0.4"),
        ],
        ids=[
            "pin_all_returns_exact_version",
            "declared_specifier_unchanged",
            "narrowed_tilde_rewritten",
            "narrowed_tilde_two_part",
            "pinned_eq_rewritten",
            "narrowed_compound_falls_back_to_pin",
            "none_version_defined_declared_stays_none",
            "forced_returns_exact_version_regardless_of_mode",
        ],
    )
    def test_resolve_direct_specifier(
        self,
        declared_specifier: str | None,
        constraint_type: ConstraintType,
        pin_all: bool,
        is_forced: bool,
        expected: str | None,
    ):
        old = "8.0" if declared_specifier == "~=8.0" else "8.0.0"
        entry = make_update_entry("sphinx", old, "9.0.4", declared_specifier, constraint_type, is_forced=is_forced)
        assert PackageManagerPythonUv.resolve_direct_specifier(entry, pin_all=pin_all) == expected


# ============================================================================
# Test upsert_uv_override_dependencies
# ============================================================================


class TestUpsertUvOverrideDependencies:
    """Tests for the pure pyproject.toml override-dependencies merger."""

    def test_creates_tool_uv_section_when_missing(self):
        content = '[project]\nname = "app"\nversion = "1.0.0"\n'
        result = upsert_uv_override_dependencies(content, {"urllib3": "1.26.19"})
        data = tomllib.loads(result)
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==1.26.19"]
        assert data["project"]["name"] == "app"

    def test_adds_key_to_existing_tool_uv_section(self):
        content = '[project]\nname = "app"\n\n[tool.uv]\ndev-dependencies = ["pytest"]\n'
        result = upsert_uv_override_dependencies(content, {"urllib3": "1.26.19"})
        data = tomllib.loads(result)
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==1.26.19"]
        assert data["tool"]["uv"]["dev-dependencies"] == ["pytest"]

    def test_merges_into_existing_override_list(self):
        content = '[project]\nname = "app"\n\n[tool.uv]\noverride-dependencies = [\n    "certifi==2023.7.22",\n]\n'
        result = upsert_uv_override_dependencies(content, {"urllib3": "1.26.19"})
        data = tomllib.loads(result)
        assert sorted(data["tool"]["uv"]["override-dependencies"]) == ["certifi==2023.7.22", "urllib3==1.26.19"]

    def test_replaces_existing_entry_for_same_package(self):
        content = '[tool.uv]\noverride-dependencies = ["urllib3==1.26.0"]\n'
        result = upsert_uv_override_dependencies(content, {"urllib3": "1.26.19"})
        data = tomllib.loads(result)
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==1.26.19"]

    def test_empty_overrides_returns_content_unchanged(self):
        content = '[project]\nname = "app"\n'
        assert upsert_uv_override_dependencies(content, {}) == content


# ============================================================================
# find_pyproject_direct_specifiers (writer-corruption investigation, item 13)
# ============================================================================


class TestFindPyprojectDirectSpecifiers:
    """Pure function: locates verbatim dependency strings by normalised-name match."""

    def test_finds_simple_match(self):
        content = '[project]\ndependencies = ["pydantic==1.10.13", "requests==2.28.1"]\n'
        assert find_pyproject_direct_specifiers(content, "pydantic") == ["pydantic==1.10.13"]

    def test_does_not_match_a_package_whose_name_is_a_prefix(self):
        """The regression this whole investigation is about: pydantic is a prefix of
        pydantic-settings, but they are different packages.
        """
        content = '[project]\ndependencies = ["pydantic==1.10.13", "pydantic-settings==2.15.0"]\n'
        assert find_pyproject_direct_specifiers(content, "pydantic") == ["pydantic==1.10.13"]
        assert find_pyproject_direct_specifiers(content, "pydantic-settings") == ["pydantic-settings==2.15.0"]

    def test_matches_across_normalised_separators(self):
        """PyPI treats '-', '_', '.' as equivalent and is case-insensitive."""
        content = '[project]\ndependencies = ["Pydantic_Settings==2.15.0"]\n'
        assert find_pyproject_direct_specifiers(content, "pydantic-settings") == ["Pydantic_Settings==2.15.0"]

    def test_finds_matches_in_optional_dependencies_too(self):
        content = (
            '[project]\ndependencies = ["pydantic==1.10.13"]\n'
            '[project.optional-dependencies]\nextra = ["pydantic>=1.9,<2"]\n'
        )
        assert find_pyproject_direct_specifiers(content, "pydantic") == ["pydantic>=1.9,<2", "pydantic==1.10.13"]

    def test_finds_matches_in_dependency_groups_and_skips_included_groups(self):
        content = (
            '[project]\ndependencies = ["ty~=0.0.115"]\n'
            '[dependency-groups]\ndev = ["ty~=0.0.100", {include-group = "lint"}]\nlint = ["ruff~=0.17.4"]\n'
        )
        assert find_pyproject_direct_specifiers(content, "ty") == ["ty~=0.0.100", "ty~=0.0.115"]
        assert find_pyproject_direct_specifiers(content, "ruff") == ["ruff~=0.17.4"]

    def test_finds_matches_in_legacy_uv_dev_dependencies(self):
        content = '[project]\nname = "app"\n[tool.uv]\ndev-dependencies = ["pytest~=9.2.0"]\n'
        assert find_pyproject_direct_specifiers(content, "pytest") == ["pytest~=9.2.0"]

    def test_package_not_declared_returns_empty(self):
        content = '[project]\ndependencies = ["requests==2.28.1"]\n'
        assert find_pyproject_direct_specifiers(content, "pydantic") == []

    def test_invalid_toml_returns_empty_rather_than_raising(self):
        assert find_pyproject_direct_specifiers("not valid toml [[[", "pydantic") == []

    def test_unparseable_requirement_string_is_skipped(self):
        content = '[project]\ndependencies = ["not a valid requirement!!!", "pydantic==1.10.13"]\n'
        assert find_pyproject_direct_specifiers(content, "pydantic") == ["pydantic==1.10.13"]


class TestReplaceSpecifier:
    """Pure function: swaps a requirement's specifier and keeps everything else it says."""

    @pytest.mark.parametrize(
        ("dep_str", "expected"),
        [
            ("celery[redis]>=5.6.2", "celery[redis]==5.7.0"),
            ("celery[redis,auth]~=5.6", "celery[auth,redis]==5.7.0"),
            ("celery ; python_version >= '3.12'", "celery==5.7.0 ; python_version >= '3.12'"),
            ("celery[redis]>=5.6;sys_platform=='linux'", "celery[redis]==5.7.0;sys_platform=='linux'"),
            ("Celery >= 5.6, < 6", "Celery==5.7.0"),
        ],
    )
    def test_keeps_name_extras_and_marker(self, dep_str, expected):
        assert replace_specifier(dep_str, "==5.7.0") == expected


class TestApplyPyprojectConstraints:
    """uv.lock keeps the manifest's clause order while packaging sorts it; only a real change is divergent."""

    @staticmethod
    def root_with(declared: str) -> Dependency:
        dep = Dependency(
            name="wagtail", canonical_name="wagtail", version_installed="8.1", version_constraint_declared=declared
        )
        return Dependency(name="app", canonical_name="app", version_installed="0.1.0", dependencies={"wagtail": dep})

    def test_same_clauses_in_another_order_are_not_divergent(self):
        root = self.root_with(">=8.1,<8.2")
        assert apply_pyproject_constraints(root, {"wagtail": "<8.2,>=8.1"}) == []

    def test_a_changed_range_is_divergent_and_the_manifest_wins(self):
        root = self.root_with(">=8.1,<8.2")
        assert apply_pyproject_constraints(root, {"wagtail": "<8.3,>=8.1"}) == ["wagtail"]
        assert root.dependencies["wagtail"].version_constraint_declared == "<8.3,>=8.1"


# ============================================================================
# execute_update's direct-dependency rewrite (writer-corruption investigation)
# ============================================================================


class TestExecuteUpdateDirectRewrite:
    """execute_update's pyproject.toml rewrite must touch only the intended package's entry.

    Regression coverage for the confirmed writer-corruption bug: updating a package silently
    destroyed any other declared package whose name it was a string prefix of (pydantic /
    pydantic-settings, flask / flask-cors, ...), because the old rewrite matched
    `"{package_name}[^"]*"` - a bare prefix, not a package-name boundary. re.sub then replaced
    every match, including the unrelated package's line, with the target package's new spec.
    """

    @staticmethod
    def _write_project(tmp_path, dependencies_toml: str) -> Path:
        pyproject_path = tmp_path / "pyproject.toml"
        pyproject_path.write_text(f'[project]\nname = "demo"\nversion = "0.1.0"\n{dependencies_toml}')
        return pyproject_path

    @staticmethod
    def _run_execute_update(tmp_path, settings, package_name, version_defined, recommended_version):
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        entry = UpdateEntry(
            package_name=package_name,
            current_version="x",
            recommended_version=recommended_version,
            is_direct=True,
            reason=None,
            version_defined=version_defined,
            constraint_type=ConstraintType.PINNED,
        )
        plan = UpdatePlan(
            project_name="demo",
            project_path=str(tmp_path),
            registry_type="PYPI",
            package_manager_name="uv",
            direct_entries=[entry],
            transitive_entries=[],
        )
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(plan)

    def test_updating_pydantic_does_not_corrupt_pydantic_settings(self, tmp_path, settings):
        """The exact reported corruption: updating pydantic must never touch
        pydantic-settings's declared version.
        """
        pyproject_path = self._write_project(
            tmp_path,
            "dependencies = [\n"
            '    "pydantic==1.10.13",\n'
            '    "pydantic-settings==2.15.0",\n'
            '    "requests==2.28.1",\n'
            "]\n",
        )
        self._run_execute_update(tmp_path, settings, "pydantic", "==1.10.13", "1.10.26")

        data = tomllib.loads(pyproject_path.read_text())
        deps = data["project"]["dependencies"]
        assert "pydantic==1.10.26" in deps
        assert "pydantic-settings==2.15.0" in deps
        assert "requests==2.28.1" in deps
        assert len(deps) == 3

    def test_lock_only_resolves_without_syncing(self, tmp_path, settings):
        self._write_project(tmp_path, 'dependencies = ["requests==2.28.1"]\n')
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        plan = UpdatePlan("demo", str(tmp_path), "PYPI", "uv", [], [])

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(plan, lock_only=True)

        assert [call.args[0] for call in mock_run.call_args_list] == [["uv", "lock"]]

    def test_updating_pydantic_settings_does_not_touch_pydantic(self, tmp_path, settings):
        """The reverse direction: the shorter name must not be corrupted either."""
        pyproject_path = self._write_project(
            tmp_path, 'dependencies = [\n    "pydantic==1.10.13",\n    "pydantic-settings==2.15.0",\n]\n'
        )
        self._run_execute_update(tmp_path, settings, "pydantic-settings", "==2.15.0", "2.16.0")

        data = tomllib.loads(pyproject_path.read_text())
        deps = data["project"]["dependencies"]
        assert "pydantic==1.10.13" in deps
        assert "pydantic-settings==2.16.0" in deps

    @pytest.mark.parametrize(
        "package_a,package_b",
        [
            ("flask", "flask-cors"),
            ("pytest", "pytest-cov"),
            ("click", "click-plugins"),
            ("numpy", "numpydoc"),
        ],
    )
    def test_other_common_prefix_pairs_are_not_corrupted(self, tmp_path, settings, package_a, package_b):
        pyproject_path = self._write_project(
            tmp_path, f'dependencies = [\n    "{package_a}==1.0.0",\n    "{package_b}==2.0.0",\n]\n'
        )
        self._run_execute_update(tmp_path, settings, package_a, "==1.0.0", "1.1.0")

        data = tomllib.loads(pyproject_path.read_text())
        deps = data["project"]["dependencies"]
        assert f"{package_a}==1.1.0" in deps
        assert f"{package_b}==2.0.0" in deps

    def test_round_trip_only_the_intended_specifier_changes(self, tmp_path, settings):
        """The plan's own prescribed test: every dependency present before a write is present
        after it, with only the intended specifier changed.
        """
        before_toml = (
            "dependencies = [\n"
            '    "pydantic==1.10.13",\n'
            '    "pydantic-settings==2.15.0",\n'
            '    "requests==2.28.1",\n'
            '    "click==8.1.3",\n'
            "]\n"
        )
        pyproject_path = self._write_project(tmp_path, before_toml)
        before = tomllib.loads(pyproject_path.read_text())["project"]["dependencies"]
        before_names = {Requirement(d).name for d in before}

        self._run_execute_update(tmp_path, settings, "pydantic", "==1.10.13", "1.10.26")

        after = tomllib.loads(pyproject_path.read_text())["project"]["dependencies"]
        after_by_name = {Requirement(d).name: d for d in after}
        after_names = set(after_by_name)

        assert after_names == before_names, "no dependency should appear or disappear"
        for dep_str in before:
            req = Requirement(dep_str)
            if req.name == "pydantic":
                assert after_by_name[req.name] == "pydantic==1.10.26"
            else:
                assert after_by_name[req.name] == dep_str, f"{req.name} must be byte-identical"

    def test_package_declared_in_multiple_sections_is_updated_in_both(self, tmp_path, settings):
        pyproject_path = self._write_project(
            tmp_path,
            'dependencies = ["pydantic==1.10.13"]\n[project.optional-dependencies]\nextra = ["pydantic==1.10.13"]\n',
        )
        self._run_execute_update(tmp_path, settings, "pydantic", "==1.10.13", "1.10.26")

        data = tomllib.loads(pyproject_path.read_text())
        assert data["project"]["dependencies"] == ["pydantic==1.10.26"]
        assert data["project"]["optional-dependencies"]["extra"] == ["pydantic==1.10.26"]

    def test_package_declared_in_a_dependency_group_is_updated_there_too(self, tmp_path, settings):
        """uv resolves the default groups with the project: a group line left behind conflicts in uv lock."""
        pyproject_path = self._write_project(
            tmp_path,
            'dependencies = ["ty==0.0.115"]\n'
            '[dependency-groups]\ndev = ["ty~=0.0.100", {include-group = "lint"}]\nlint = ["ruff~=0.17.4"]\n',
        )
        self._run_execute_update(tmp_path, settings, "ty", "==0.0.115", "1.1.0")

        data = tomllib.loads(pyproject_path.read_text())
        assert data["project"]["dependencies"] == ["ty==1.1.0"]
        assert data["dependency-groups"] == {"dev": ["ty==1.1.0", {"include-group": "lint"}], "lint": ["ruff~=0.17.4"]}

    def test_extras_and_marker_survive_the_rewrite(self, tmp_path, settings):
        pyproject_path = self._write_project(
            tmp_path, "dependencies = [\"celery[redis]==5.6.2 ; python_version >= '3.12'\"]\n"
        )
        self._run_execute_update(tmp_path, settings, "celery", "==5.6.2", "5.7.0")

        data = tomllib.loads(pyproject_path.read_text())
        assert data["project"]["dependencies"] == ["celery[redis]==5.7.0 ; python_version >= '3.12'"]

    def test_no_change_when_specifier_already_matches(self, tmp_path, settings):
        before_toml = 'dependencies = ["pydantic==1.10.26", "pydantic-settings==2.15.0"]\n'
        pyproject_path = self._write_project(tmp_path, before_toml)
        before_content = pyproject_path.read_text()

        self._run_execute_update(tmp_path, settings, "pydantic", "==1.10.26", "1.10.26")

        assert pyproject_path.read_text() == before_content

    def test_multiple_direct_entries_all_rewritten_in_one_pass(self, tmp_path, settings):
        """execute_update parses pyproject.toml once and buckets every dependency string by
        name up front, rather than re-parsing once per changed package - this is the scenario
        that actually exercises more than one entry per plan.
        """
        pyproject_path = self._write_project(
            tmp_path,
            "dependencies = [\n"
            '    "pydantic==1.10.13",\n'
            '    "pydantic-settings==2.15.0",\n'
            '    "requests==2.28.1",\n'
            "]\n",
        )
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        entries = [
            UpdateEntry(
                package_name=name,
                current_version="x",
                recommended_version=recommended,
                is_direct=True,
                reason=None,
                version_defined=version_defined,
                constraint_type=ConstraintType.PINNED,
            )
            for name, version_defined, recommended in [
                ("pydantic", "==1.10.13", "1.10.26"),
                ("pydantic-settings", "==2.15.0", "2.16.0"),
                ("requests", "==2.28.1", "2.32.0"),
            ]
        ]
        plan = UpdatePlan(
            project_name="demo",
            project_path=str(tmp_path),
            registry_type="PYPI",
            package_manager_name="uv",
            direct_entries=entries,
            transitive_entries=[],
        )
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(plan)

        deps = tomllib.loads(pyproject_path.read_text())["project"]["dependencies"]
        assert set(deps) == {"pydantic==1.10.26", "pydantic-settings==2.16.0", "requests==2.32.0"}

    def test_invalid_manifest_raises_instead_of_silently_skipping_updates(self, tmp_path, settings):
        """A pyproject.toml that fails to parse must fail the whole update loudly - not degrade
        into silently rewriting nothing for every package, which is what happened when the
        per-package lookup re-parsed the document on each loop iteration and swallowed
        TOMLDecodeError by returning [].
        """
        pyproject_path = tmp_path / "pyproject.toml"
        pyproject_path.write_text("not valid toml [[[")
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        plan = UpdatePlan(
            project_name="demo",
            project_path=str(tmp_path),
            registry_type="PYPI",
            package_manager_name="uv",
            direct_entries=[
                UpdateEntry(
                    package_name="pydantic",
                    current_version="x",
                    recommended_version="1.10.26",
                    is_direct=True,
                    reason=None,
                    version_defined="==1.10.13",
                    constraint_type=ConstraintType.PINNED,
                )
            ],
            transitive_entries=[],
        )
        with pytest.raises(PackageManagerExecutionError):
            pm.execute_update(plan)

    def test_restores_original_on_subprocess_failure(self, tmp_path, settings):
        """The npm-side equivalent (test_restores_original_on_install_failure) already covers
        this; uv's execute_update had no equivalent rollback test at all."""
        pyproject_path = self._write_project(tmp_path, 'dependencies = [\n    "pydantic==1.10.13",\n]\n')
        original_content = pyproject_path.read_text()

        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        entry = UpdateEntry(
            package_name="pydantic",
            current_version="x",
            recommended_version="1.10.26",
            is_direct=True,
            reason=None,
            version_defined="==1.10.13",
            constraint_type=ConstraintType.PINNED,
        )
        plan = UpdatePlan(
            project_name="demo",
            project_path=str(tmp_path),
            registry_type="PYPI",
            package_manager_name="uv",
            direct_entries=[entry],
            transitive_entries=[],
        )
        failure = subprocess.CalledProcessError(1, ["uv", "lock"])
        with patch("subprocess.run", side_effect=failure):
            with pytest.raises(PackageManagerExecutionError):
                pm.execute_update(plan)

        assert pyproject_path.read_text() == original_content

    def test_lock_refusal_carries_uv_reason(self, tmp_path, settings):
        """uv's own words are the only explanation; `upgrade apply` redraws over the terminal output."""
        self._write_project(tmp_path, 'dependencies = [\n    "pydantic>=1.10.13",\n]\n')
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        plan = make_update_plan(
            direct=[make_update_entry("pydantic", "1.10.13", "2.0.0", version_defined=">=1.10.13")],
            project_path=str(tmp_path),
        )
        failure = subprocess.CalledProcessError(1, ["uv", "lock"], stderr="error: No solution found\n")
        with patch("subprocess.run", side_effect=failure):
            with pytest.raises(PackageManagerExecutionError, match="No solution found"):
                pm.execute_update(plan)

    def test_restores_lockfile_when_sync_fails_after_lock(self, tmp_path, settings):
        """`uv lock` rewrites uv.lock before `uv sync` fails; the lock must go back with the manifest."""
        self._write_project(tmp_path, 'dependencies = [\n    "pydantic==1.10.13",\n]\n')
        lock_path = tmp_path / "uv.lock"
        lock_path.write_text("old lock")

        def uv(argv, **kwargs):
            if argv[:2] == ["uv", "lock"]:
                lock_path.write_text("new lock")
                return MagicMock(returncode=0)
            raise subprocess.CalledProcessError(1, argv)

        entry = UpdateEntry(
            package_name="pydantic",
            current_version="x",
            recommended_version="1.10.26",
            is_direct=True,
            reason=None,
            version_defined="==1.10.13",
            constraint_type=ConstraintType.PINNED,
        )
        plan = UpdatePlan(
            project_name="demo",
            project_path=str(tmp_path),
            registry_type="PYPI",
            package_manager_name="uv",
            direct_entries=[entry],
            transitive_entries=[],
        )
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        with patch("subprocess.run", side_effect=uv):
            with pytest.raises(PackageManagerExecutionError):
                pm.execute_update(plan)

        assert lock_path.read_text() == "old lock"


class TestSyncEnvironment:
    def test_runs_uv_sync_in_the_project(self, tmp_path, settings):
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        with patch("subprocess.run") as mock_run:
            pm.sync_environment()
        mock_run.assert_called_once_with(["uv", "sync"], cwd=str(tmp_path), check=True)

    def test_wraps_a_failed_sync(self, tmp_path, settings):
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, ["uv", "sync"])):
            with pytest.raises(PackageManagerExecutionError):
                pm.sync_environment()

    def test_snapshots_manifest_and_lockfile(self, tmp_path, settings):
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        assert pm.snapshot_files() == ("pyproject.toml", "uv.lock")


class TestInstallPackage:
    """Tests for install_package() — runs `uv add <spec>`, which edits pyproject.toml itself."""

    def test_returns_zero_on_success(self, tmp_path, settings):
        (tmp_path / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n')
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            result = pm.install_package("requests", "2.31.0")
        assert result == 0
        assert mock_run.call_args[0][0] == ["uv", "add", "requests==2.31.0"]

    def test_restores_original_on_install_failure(self, tmp_path, settings):
        pyproject_path = tmp_path / "pyproject.toml"
        pyproject_path.write_text('[project]\nname = "demo"\nversion = "0.1.0"\n')
        original_content = pyproject_path.read_text()

        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        failure = subprocess.CalledProcessError(1, ["uv", "add"])
        with patch("subprocess.run", side_effect=failure):
            with pytest.raises(PackageManagerExecutionError):
                pm.install_package("requests", "2.31.0")

        assert pyproject_path.read_text() == original_content


class TestOssiqMetadataOwnershipUv:
    """Tests for ossiq:metadata override ownership (item #14) on the uv/pyproject.toml adapter:
    execute_update records what it wrote to [tool.ossiq.metadata], project_info() compares
    against it to tell OSS IQ-authored overrides apart from user-authored ones, and a later
    execute_update never clobbers a user's hand-edit."""

    def test_write_then_read_reports_ossiq_authored(self, uv_project_with_lockfile, settings):
        pm = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        plan = make_update_plan(
            transitive=[make_update_entry("urllib3", "2.0.4", "2.0.7", is_direct=False, is_forced=True)],
            project_path=uv_project_with_lockfile,
        )
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(plan)

        pyproject_path = Path(uv_project_with_lockfile) / "pyproject.toml"
        data = tomllib.loads(pyproject_path.read_text())
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==2.0.7"]
        assert data["tool"]["ossiq"]["metadata"]["overrides"] == ["urllib3==2.0.7"]

        project = pm.project_info()
        urllib3 = project.dependency_tree.dependencies["requests"].dependencies.get("urllib3")
        assert urllib3 is not None
        assert urllib3.constraint_info.type == ConstraintType.OVERRIDE
        assert urllib3.constraint_info.is_ossiq_authored is True

    def test_hand_edited_override_is_not_ossiq_authored(self, uv_project_with_lockfile, settings):
        pm = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        plan = make_update_plan(
            transitive=[make_update_entry("urllib3", "2.0.4", "2.0.7", is_direct=False, is_forced=True)],
            project_path=uv_project_with_lockfile,
        )
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(plan)

        # Simulate the user hand-editing the override value (only the first occurrence, i.e. the
        # [tool.uv] entry — [tool.ossiq.metadata]'s record of what we last wrote is untouched).
        pyproject_path = Path(uv_project_with_lockfile) / "pyproject.toml"
        edited = pyproject_path.read_text().replace('"urllib3==2.0.7"', '"urllib3==2.0.9"', 1)
        pyproject_path.write_text(edited)

        project = pm.project_info()
        urllib3 = project.dependency_tree.dependencies["requests"].dependencies.get("urllib3")
        assert urllib3 is not None
        assert urllib3.constraint_info.is_ossiq_authored is False

    def test_second_update_never_clobbers_hand_edited_override(self, uv_project_with_lockfile, settings):
        pm = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        plan = make_update_plan(
            transitive=[make_update_entry("urllib3", "2.0.4", "2.0.7", is_direct=False, is_forced=True)],
            project_path=uv_project_with_lockfile,
        )
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(plan)

        # User hand-edits the override to a value OSS IQ never wrote.
        pyproject_path = Path(uv_project_with_lockfile) / "pyproject.toml"
        edited = pyproject_path.read_text().replace('"urllib3==2.0.7"', '"urllib3==2.0.9"', 1)
        pyproject_path.write_text(edited)

        # A second run recommends yet another version for the same package.
        plan2 = make_update_plan(
            transitive=[make_update_entry("urllib3", "2.0.4", "2.0.11", is_direct=False, is_forced=True)],
            project_path=uv_project_with_lockfile,
        )
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(plan2)

        data = tomllib.loads(pyproject_path.read_text())
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==2.0.9"]

    def test_constraint_dependency_range_reaches_the_solver(self, uv_project_with_lockfile, settings):
        """uv honours a constraint's range, so the plan must too, or `uv lock` refuses the version OSS IQ picks."""
        pyproject_path = Path(uv_project_with_lockfile) / "pyproject.toml"
        pyproject_path.write_text(
            pyproject_path.read_text()
            + '\n[tool.uv]\nconstraint-dependencies = ["urllib3<2", "certifi", "requests<3", "requests!=2.32.0"]\n'
        )

        tree = PackageManagerPythonUv(uv_project_with_lockfile, settings).project_info().dependency_tree
        requests = tree.dependencies["requests"]
        urllib3 = requests.dependencies["urllib3"]
        certifi = requests.dependencies["certifi"]

        assert urllib3.constraint_info.type == ConstraintType.ADDITIVE
        assert urllib3.constraint_info.constraint_range == "<2"
        assert urllib3.parent_constraints.count("<2") == 1
        assert certifi.constraint_info.type == ConstraintType.ADDITIVE
        assert certifi.constraint_info.constraint_range is None
        assert certifi.parent_constraints == []
        # A direct package keeps its manifest's classification, so a tier that widens it still rewrites it.
        assert requests.constraint_info.type == ConstraintType.DECLARED
        assert requests.constraint_info.constraint_range == "<3,!=2.32.0"

    def test_installer_caps_need_no_lockfile(self, tmp_path, settings):
        """`add` reads the caps of a project that has never been locked; a bare name caps nothing."""
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "app"\n\n[tool.uv]\n'
            'constraint-dependencies = ["URLLib3<2", "attrs>=21,<23", "certifi"]\n'
        )

        caps = PackageManagerPythonUv(str(tmp_path), settings).installer_caps()

        assert caps == {"urllib3": "<2", "attrs": "<23,>=21"}


# ============================================================================
# Release cutoff (exclude-newer)
# ============================================================================

CUTOFF_NOW = datetime(2026, 10, 1, tzinfo=UTC)
SEPT_18 = datetime(2026, 9, 18, tzinfo=UTC)
# What uv 0.12 writes to uv.lock for `exclude-newer = "7 days"`: the timestamp is a placeholder.
LOCKED_SPAN = {"exclude-newer": "0001-01-01T00:00:00Z", "exclude-newer-span": "P7D"}


class TestReleaseCutoffFromUvSettings:
    """Pure merge of uv settings + lockfile options into a ReleaseCutoff."""

    def test_no_setting_means_no_cutoff(self):
        assert release_cutoff_from_uv_settings({}, {}, env_exclude_newer=None, now=CUTOFF_NOW) is None

    def test_absolute_global_cutoff(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "2026-09-18T00:00:00Z"}, {}, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is not None
        assert cutoff.source == "uv exclude-newer"
        assert cutoff.cutoff_for("idna") == SEPT_18

    def test_uv_drops_a_file_with_no_upload_time_unless_the_package_is_exempt(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "2026-09-18T00:00:00Z", "exclude-newer-package": {"six": False}},
            {},
            env_exclude_newer=None,
            now=CUTOFF_NOW,
        )
        assert cutoff is not None
        assert not cutoff.admits("idna", None)
        assert cutoff.admits("six", None)

    def test_env_overrides_file_setting(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "2026-09-01T00:00:00Z"},
            {},
            env_exclude_newer="2026-09-18T00:00:00Z",
            now=CUTOFF_NOW,
        )
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_friendly_span_is_read_from_the_setting_not_the_lockfile(self):
        # The lockfile still carries the span the project was last locked with.
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "10 days"}, LOCKED_SPAN, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is not None
        assert cutoff.default == CUTOFF_NOW - timedelta(days=10)

    def test_value_uv_rejects_is_no_cutoff(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "1 month"}, LOCKED_SPAN, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is None

    def test_false_switches_the_cutoff_off_despite_the_lockfile(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": False}, LOCKED_SPAN, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is None

    def test_lockfile_stands_in_when_no_setting_mentions_a_cutoff(self):
        # Config OSS IQ cannot see (e.g. `uv lock --config-file`) still lands in the lockfile.
        cutoff = release_cutoff_from_uv_settings({}, LOCKED_SPAN, env_exclude_newer=None, now=CUTOFF_NOW)
        assert cutoff is not None
        assert cutoff.default == CUTOFF_NOW - timedelta(days=7)

    def test_lockfile_absolute_cutoff_stands_in(self):
        cutoff = release_cutoff_from_uv_settings(
            {}, {"exclude-newer": "2026-09-18T00:00:00Z"}, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_per_package_entries(self):
        uv_settings = {
            "exclude-newer": "2026-09-18T00:00:00Z",
            "exclude-newer-package": {"Six": False, "IDNA": "3 days", "Typing_Extensions": "2026-09-01T00:00:00Z"},
        }
        cutoff = release_cutoff_from_uv_settings(uv_settings, {}, env_exclude_newer=None, now=CUTOFF_NOW)
        assert cutoff is not None
        assert cutoff.cutoff_for("six") is None
        assert cutoff.cutoff_for("idna") == CUTOFF_NOW - timedelta(days=3)
        assert cutoff.cutoff_for("typing-extensions") == datetime(2026, 9, 1, tzinfo=UTC)
        assert cutoff.cutoff_for("requests") == SEPT_18

    def test_locked_per_package_entries_stand_in(self):
        lock_options = {
            "exclude-newer-package": {
                "idna": {"timestamp": "0001-01-01T00:00:00Z", "span": "P3D"},
                "requests": "2026-09-01T00:00:00Z",
                "six": False,
            }
        }
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer": "2026-09-18T00:00:00Z"}, lock_options, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is not None
        assert cutoff.cutoff_for("idna") == CUTOFF_NOW - timedelta(days=3)
        assert cutoff.cutoff_for("requests") == datetime(2026, 9, 1, tzinfo=UTC)
        assert cutoff.cutoff_for("six") is None

    def test_only_lifting_overrides_is_no_cutoff(self):
        cutoff = release_cutoff_from_uv_settings(
            {"exclude-newer-package": {"six": False}}, {}, env_exclude_newer=None, now=CUTOFF_NOW
        )
        assert cutoff is None


class TestMergeUvSettings:
    def test_highest_layer_setting_the_key_wins(self):
        merged = merge_uv_settings([{}, {"exclude-newer": "9 days"}, {"exclude-newer": "30 days"}])
        assert merged["exclude-newer"] == "9 days"

    def test_false_in_a_higher_layer_wins(self):
        merged = merge_uv_settings([{"exclude-newer": False}, {"exclude-newer": "9 days"}])
        assert merged["exclude-newer"] is False

    def test_per_package_tables_merge_with_the_higher_layer_winning(self):
        # Matches uv 0.12: project { bbb, shared=6 } over user { aaa, shared=4 }.
        merged = merge_uv_settings(
            [
                {"exclude-newer-package": {"bbb": "3 days", "Shared": "6 days"}},
                {"exclude-newer-package": {"aaa": "2 days", "shared": "4 days"}},
            ]
        )
        assert merged["exclude-newer-package"] == {"aaa": "2 days", "bbb": "3 days", "shared": "6 days"}

    def test_no_layers_is_no_settings(self):
        assert merge_uv_settings([]) == {}


class TestLockedUvSettings:
    def test_span_replaces_the_placeholder_timestamp(self):
        assert locked_uv_settings(LOCKED_SPAN) == {"exclude-newer": "P7D"}

    def test_absolute_timestamp_is_kept(self):
        assert locked_uv_settings({"exclude-newer": "2026-09-18T00:00:00Z"}) == {
            "exclude-newer": "2026-09-18T00:00:00Z"
        }


class TestUvSettingsLayers:
    """Discovery of the settings files uv reads, against real directory trees."""

    def write(self, path: Path, text: str) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def environ(self, tmp_path: Path, **extra: str) -> dict[str, str]:
        # uv reads APPDATA and PROGRAMDATA on Windows and the XDG variables elsewhere; pointing both
        # at the same directories keeps one tree valid on every platform.
        home, etc = str(tmp_path / "home"), str(tmp_path / "etc")
        return {"XDG_CONFIG_HOME": home, "APPDATA": home, "XDG_CONFIG_DIRS": etc, "PROGRAMDATA": etc, **extra}

    def test_project_user_and_system_layers_in_precedence_order(self, tmp_path: Path):
        project = tmp_path / "project"
        self.write(project / "pyproject.toml", '[tool.uv]\nexclude-newer = "3 days"\n')
        self.write(tmp_path / "home" / "uv" / "uv.toml", 'exclude-newer = "9 days"\n')
        self.write(tmp_path / "etc" / "uv" / "uv.toml", 'exclude-newer = "30 days"\n')
        layers = uv_settings_layers(project, self.environ(tmp_path))
        assert [layer["exclude-newer"] for layer in layers] == ["3 days", "9 days", "30 days"]

    def test_uv_toml_replaces_tool_uv_in_the_same_directory(self, tmp_path: Path):
        project = tmp_path / "project"
        self.write(project / "pyproject.toml", '[tool.uv]\nexclude-newer = "3 days"\n')
        self.write(project / "uv.toml", 'exclude-newer = "5 days"\n')
        assert uv_settings_layers(project, self.environ(tmp_path)) == [{"exclude-newer": "5 days"}]

    def test_walks_up_past_a_pyproject_without_tool_uv(self, tmp_path: Path):
        project = tmp_path / "parent" / "child"
        self.write(project / "pyproject.toml", '[project]\nname = "child"\n')
        self.write(tmp_path / "parent" / "uv.toml", 'exclude-newer = "5 days"\n')
        assert project_uv_settings(project) == {"exclude-newer": "5 days"}

    def test_config_file_env_replaces_discovery(self, tmp_path: Path):
        project = tmp_path / "project"
        self.write(project / "pyproject.toml", '[tool.uv]\nexclude-newer = "3 days"\n')
        self.write(tmp_path / "home" / "uv" / "uv.toml", 'exclude-newer = "9 days"\n')
        custom = self.write(tmp_path / "custom.toml", 'exclude-newer = "11 days"\n')
        environ = self.environ(tmp_path, **{UV_CONFIG_FILE_ENV: str(custom)})
        assert uv_settings_layers(project, environ) == [{"exclude-newer": "11 days"}]

    def test_no_config_env_switches_discovery_off(self, tmp_path: Path):
        project = tmp_path / "project"
        self.write(project / "pyproject.toml", '[tool.uv]\nexclude-newer = "3 days"\n')
        assert uv_settings_layers(project, self.environ(tmp_path, **{UV_NO_CONFIG_ENV: "1"})) == []


class TestUvDefaultIndex:
    entry = {
        "index": [
            {"name": "extra", "url": "http://extra.test/simple"},
            {"url": "http://mirror.test/simple", "default": True},
        ]
    }

    def test_the_default_entry_of_the_settings_wins_over_the_others(self):
        assert uv_default_index([self.entry], {}) == "http://mirror.test/simple"

    def test_the_environment_beats_the_settings_and_default_index_beats_index_url(self):
        environ = {UV_DEFAULT_INDEX_ENV: "http://env.test/simple", UV_INDEX_URL_ENV: "http://old.test/simple"}

        assert uv_default_index([self.entry], environ) == "http://env.test/simple"
        assert uv_default_index([self.entry], {UV_INDEX_URL_ENV: "http://old.test/simple"}) == "http://old.test/simple"

    def test_a_default_entry_beats_the_legacy_index_url_of_the_same_layer(self):
        layer = {**self.entry, "index-url": "http://legacy.test/simple"}

        assert uv_default_index([layer], {}) == "http://mirror.test/simple"
        assert uv_default_index([{"index-url": "http://legacy.test/simple"}], {}) == "http://legacy.test/simple"

    def test_the_higher_layer_wins(self):
        assert uv_default_index([{"index-url": "http://high.test/simple"}, self.entry], {}) == "http://high.test/simple"

    def test_nothing_named_is_none(self):
        assert uv_default_index([{"index": [{"url": "http://extra.test/simple"}]}, {}], {}) is None

    def test_reads_the_project_pyproject(self, tmp_path: Path):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "p"\n\n[[tool.uv.index]]\nurl = "http://pypi:8080/simple"\ndefault = true\n'
        )

        assert PackageManagerPythonUv.registry_url(str(tmp_path)) == "http://pypi:8080/simple"


class TestUvIndexes:
    """Every index uv is told about, with the setting that names it and the name its login variables use."""

    def test_reads_the_environment_before_the_settings(self):
        environ = {
            UV_DEFAULT_INDEX_ENV: "https://default.test/simple",
            "UV_INDEX": "acme=https://acme.test/simple https://bare.test/simple?a=b",
            "UV_EXTRA_INDEX_URL": "https://extra.test/simple",
        }
        layer = {"index": [{"name": "corp", "url": "https://corp.test/simple"}], "index-url": "https://old.test/simple"}

        found = uv_indexes([layer], environ)

        assert [(i.url, i.name) for i in found] == [
            ("https://default.test/simple", None),
            ("https://acme.test/simple", "acme"),
            ("https://bare.test/simple?a=b", None),
            ("https://extra.test/simple", None),
            ("https://corp.test/simple", "corp"),
            ("https://old.test/simple", None),
        ]

    def test_names_the_setting_each_index_came_from(self):
        layer = {"index": [{"name": "corp", "url": "https://corp.test/simple"}, {"url": "https://anon.test/simple"}]}

        sources = [i.source for i in uv_indexes([layer], {UV_INDEX_URL_ENV: "https://x.test/simple"})]

        assert sources == [
            "`UV_INDEX_URL`",
            "the `corp` index in your uv settings",
            "`[[tool.uv.index]]` in your uv settings",
        ]

    def test_the_extra_index_urls_of_a_layer_are_indexes_too(self):
        found = uv_indexes([{"extra-index-url": ["https://a.test/simple", "https://b.test/simple"]}], {})

        assert [i.url for i in found] == ["https://a.test/simple", "https://b.test/simple"]

    def test_an_entry_with_no_url_is_skipped_and_nothing_is_nothing(self):
        assert uv_indexes([{"index": [{"name": "broken"}]}], {}) == []

    def test_a_project_s_credentials_come_from_its_uv_settings_and_the_environment(self, tmp_path: Path, monkeypatch):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "p"\n\n[[tool.uv.index]]\nname = "acme"\nurl = "https://pkgs.test/simple"\n'
        )
        monkeypatch.setenv("UV_INDEX_ACME_USERNAME", "ci")
        monkeypatch.setenv("UV_INDEX_ACME_PASSWORD", "tok")

        credentials = PackageManagerPythonUv(str(tmp_path), Settings()).registry_credentials()

        assert credentials["//pkgs.test"].authorization is not None
        assert "tok" not in repr(credentials)


class TestUvPackagePinsAndExtras:
    """Which packages uv sends to an index of their own, and which indexes it asks for every package."""

    PYPROJECT = """[project]
name = "p"
version = "1"

[[tool.uv.index]]
name = "acme"
url = "https://acme.test/simple"
explicit = true

[[tool.uv.index]]
name = "extra"
url = "https://extra.test/simple"

[tool.uv.sources]
Acme_Lib = { index = "acme" }
"""
    LOCK = """version = 1
revision = 3

[[package]]
name = "acme-lib"
version = "1.0.0"
source = { registry = "https://acme.test/simple" }

[[package]]
name = "extra-lib"
version = "1.0.0"
source = { registry = "https://extra.test/simple" }

[[package]]
name = "requests"
version = "2.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "gone-lib"
version = "1.0.0"
source = { registry = "https://removed.test/simple" }
"""

    @pytest.fixture
    def project(self, tmp_path: Path) -> str:
        (tmp_path / "pyproject.toml").write_text(self.PYPROJECT)
        (tmp_path / "uv.lock").write_text(self.LOCK)
        return str(tmp_path)

    def test_a_package_the_lock_records_at_a_configured_index_is_pinned_to_it(self, project):
        pins = PackageManagerPythonUv.registry_scopes(project)

        assert pins["extra-lib"] == "https://extra.test/simple"

    def test_tool_uv_sources_pins_a_package_by_the_name_of_its_index(self, project):
        assert PackageManagerPythonUv.registry_scopes(project)["acme-lib"] == "https://acme.test/simple"

    def test_a_package_from_the_default_index_or_an_index_no_longer_configured_is_not_pinned(self, project):
        pins = PackageManagerPythonUv.registry_scopes(project)

        assert "requests" not in pins and "gone-lib" not in pins

    def test_the_extra_indexes_leave_out_an_explicit_one_and_the_default(self, project):
        assert PackageManagerPythonUv.extra_index_urls(project) == ["https://extra.test/simple"]

    def test_a_default_index_in_the_settings_is_not_an_extra_and_what_it_serves_is_not_pinned(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname = "p"\n\n[[tool.uv.index]]\nurl = "https://corp.test/simple"\ndefault = true\n'
        )
        (tmp_path / "uv.lock").write_text(
            'version = 1\n\n[[package]]\nname = "a"\nsource = { registry = "https://corp.test/simple" }\n'
        )

        assert PackageManagerPythonUv.extra_index_urls(str(tmp_path)) == []
        assert PackageManagerPythonUv.registry_scopes(str(tmp_path)) == {}

    def test_no_lock_and_no_pyproject_pin_nothing(self, tmp_path):
        assert PackageManagerPythonUv.registry_scopes(str(tmp_path)) == {}


class TestPackageManagerReleaseCutoff:
    """Reading the cutoff from a real project tree."""

    def append_pyproject(self, project_dir: str, text: str) -> None:
        pyproject = Path(project_dir) / "pyproject.toml"
        pyproject.write_text(pyproject.read_text() + text)

    def test_no_config_means_no_cutoff(self, uv_project_with_lockfile, settings):
        assert PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff() is None

    def test_reads_tool_uv_section(self, uv_project_with_lockfile, settings):
        self.append_pyproject(uv_project_with_lockfile, '\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n')
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18
        # The project's own `[tool.uv]` is what uv reads, so an exception written there takes effect.
        assert cutoff.exception_setting == UV_EXCLUDE_NEWER_EXCEPTION_SETTING

    def test_uv_toml_replaces_tool_uv(self, uv_project_with_lockfile, settings):
        self.append_pyproject(uv_project_with_lockfile, '\n[tool.uv]\nexclude-newer = "2026-09-01T00:00:00Z"\n')
        (Path(uv_project_with_lockfile) / "uv.toml").write_text('exclude-newer = "2026-09-18T00:00:00Z"\n')
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18
        # An exception written to `[tool.uv]` would be ignored, so none is offered.
        assert cutoff.exception_setting is None

    def test_an_unreadable_lockfile_leaves_the_settings_to_decide(self, uv_project_with_lockfile, settings):
        self.append_pyproject(uv_project_with_lockfile, '\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n')
        (Path(uv_project_with_lockfile) / "uv.lock").write_text("not [valid toml")
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_user_level_config_applies(self, uv_project_with_lockfile, settings, monkeypatch, tmp_path):
        # The case that broke `apply`: a cooldown set once, globally, for every project.
        (tmp_path / "uv").mkdir()
        (tmp_path / "uv" / "uv.toml").write_text('exclude-newer = "2026-09-18T00:00:00Z"\n')
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path))  # where uv looks on Windows
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_env_var_wins(self, uv_project_with_lockfile, settings, monkeypatch):
        monkeypatch.setenv(UV_EXCLUDE_NEWER_ENV, "2026-09-18T00:00:00Z")
        self.append_pyproject(uv_project_with_lockfile, '\n[tool.uv]\nexclude-newer = "2026-09-01T00:00:00Z"\n')
        cutoff = PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()
        assert cutoff is not None
        assert cutoff.default == SEPT_18

    def test_malformed_uv_toml_raises(self, uv_project_with_lockfile, settings):
        (Path(uv_project_with_lockfile) / "uv.toml").write_text("exclude-newer = \n")
        with pytest.raises(PackageManagerLockfileParsingError):
            PackageManagerPythonUv(uv_project_with_lockfile, settings).release_cutoff()


class TestExemptionInstant:
    def test_is_the_next_utc_midnight_so_wheels_uploaded_later_that_day_are_admitted(self):
        assert exemption_instant(datetime(2026, 10, 18, 16, 21, 6, 276884, tzinfo=UTC)) == "2026-10-19T00:00:00Z"

    def test_converts_to_utc_first(self):
        tz = datetime(2026, 10, 18, 23, 30, tzinfo=UTC).astimezone(datetime.now().astimezone().tzinfo)
        assert exemption_instant(tz) == "2026-10-19T00:00:00Z"


class TestUpdateExcludeNewerPackage:
    """Exempt one release from the uv cutoff; never loosen or lose anything the user wrote."""

    NOW = datetime(2026, 11, 25, tzinfo=UTC)
    GLOBAL = datetime(2026, 9, 18, tzinfo=UTC)
    FIX = {"certifi": datetime(2026, 10, 18, 16, 21, tzinfo=UTC)}

    def update(self, content: str, exemptions=None, global_cutoff=GLOBAL) -> str:
        fixes = self.FIX if exemptions is None else exemptions
        return update_exclude_newer_package(content, fixes, global_cutoff=global_cutoff, now=self.NOW)

    def tables(self, text: str) -> tuple[dict, dict]:
        tool = tomllib.loads(text)["tool"]
        return tool["uv"].get("exclude-newer-package", {}), tool.get("ossiq", {}).get("metadata", {}).get(
            "exclude-newer-package", {}
        )

    def test_adds_the_exemption_and_records_that_ossiq_wrote_it(self):
        content = '[project]\nname = "demo"\n\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n'

        uv, recorded = self.tables(self.update(content))

        assert uv == recorded == {"certifi": "2026-10-19T00:00:00Z"}

    def test_creates_the_tool_uv_table_when_missing(self):
        uv, _ = self.tables(self.update('[project]\nname = "demo"\n'))
        assert uv == {"certifi": "2026-10-19T00:00:00Z"}

    def test_extends_an_inline_table_and_keeps_the_other_entries_and_the_rest_of_the_file(self):
        content = (
            '[tool.uv]\n# deliberate\nexclude-newer = "2026-09-18T00:00:00Z"\n'
            'exclude-newer-package = { ty = "2026-11-05T00:00:00Z", python-sat = false }\n'
        )
        text = self.update(content)

        assert "# deliberate" in text
        uv, recorded = self.tables(text)
        assert uv == {"ty": "2026-11-05T00:00:00Z", "python-sat": False, "certifi": "2026-10-19T00:00:00Z"}
        assert recorded == {"certifi": "2026-10-19T00:00:00Z"}  # the user's own entries are not OSS IQ's

    def test_a_dotted_name_stays_one_quoted_key(self):
        content = '[tool.uv]\nexclude-newer-package = { "ruamel.yaml" = false }\n'

        text = self.update(content, {"zope.interface": datetime(2026, 10, 18, tzinfo=UTC)})

        uv, recorded = self.tables(text)
        assert uv == {"ruamel.yaml": False, "zope.interface": "2026-10-19T00:00:00Z"}
        assert recorded == {"zope.interface": "2026-10-19T00:00:00Z"}

    def test_moves_an_earlier_entry_forward_under_its_own_spelling(self):
        content = '[tool.uv]\nexclude-newer-package = { Certifi = "2026-01-01T00:00:00Z" }\n'
        assert self.tables(self.update(content))[0] == {"Certifi": "2026-10-19T00:00:00Z"}

    def test_leaves_an_entry_that_already_admits_the_release(self):
        for content in (
            "[tool.uv]\nexclude-newer-package = { certifi = false }\n",
            '[tool.uv]\nexclude-newer-package = { certifi = "2026-11-01T00:00:00Z" }\n',
        ):
            assert self.update(content) == content

    def test_edits_the_sub_table_form_without_touching_the_same_name_in_a_later_table(self):
        content = '[tool.uv.exclude-newer-package]\nty = "2026-11-05T00:00:00Z"\n\n[tool.other]\ncertifi = 1\n'
        data = tomllib.loads(self.update(content, {**self.FIX, "idna": datetime(2026, 10, 1, tzinfo=UTC)}))

        assert data["tool"]["uv"]["exclude-newer-package"] == {
            "idna": "2026-10-02T00:00:00Z",
            "certifi": "2026-10-19T00:00:00Z",
            "ty": "2026-11-05T00:00:00Z",
        }
        assert data["tool"]["other"] == {"certifi": 1}

    def written_once(self) -> str:
        content = (
            '[project]\nname = "demo"\n\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n'
            'exclude-newer-package = { ty = "2026-11-05T00:00:00Z" }\n\n[tool.ruff]\nline-length = 120\n'
        )
        return self.update(content)

    def test_the_global_cutoff_catching_up_removes_the_exemption_and_its_record(self):
        before = (
            '[project]\nname = "demo"\n\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n'
            'exclude-newer-package = { ty = "2026-11-05T00:00:00Z" }\n\n[tool.ruff]\nline-length = 120\n'
        )
        bumped = self.written_once().replace('exclude-newer = "2026-09-18', 'exclude-newer = "2026-11-18')

        text = self.update(bumped, {}, global_cutoff=datetime(2026, 11, 18, tzinfo=UTC))

        # Back to the user's file, byte for byte, but for the cutoff they moved themselves.
        assert text == before.replace('exclude-newer = "2026-09-18', 'exclude-newer = "2026-11-18')

    def test_a_cutoff_not_yet_past_the_exemption_keeps_it(self):
        written = self.written_once()
        assert self.update(written, {}, global_cutoff=datetime(2026, 10, 1, tzinfo=UTC)) == written

    def test_no_prune_keeps_what_the_global_cutoff_covers(self):
        written = self.written_once()
        later = datetime(2026, 12, 1, tzinfo=UTC)

        kept = update_exclude_newer_package(written, {}, global_cutoff=later, now=self.NOW, prune=False)

        assert kept == written

    def test_the_users_own_covered_entries_are_never_removed(self):
        text = self.update(self.written_once(), {}, global_cutoff=datetime(2026, 12, 1, tzinfo=UTC))

        uv, recorded = self.tables(text)
        assert uv == {"ty": "2026-11-05T00:00:00Z"} and recorded == {}

    def test_an_entry_the_user_edited_is_theirs_so_only_the_record_goes(self):
        edited = self.written_once().replace('certifi = "2026-10-19T00:00:00Z"', "certifi = false", 1)

        uv, recorded = self.tables(self.update(edited, {}, global_cutoff=datetime(2026, 12, 1, tzinfo=UTC)))

        assert uv["certifi"] is False and recorded == {}

    def test_an_entry_the_user_deleted_takes_its_record_with_it(self):
        deleted = self.written_once().replace(', certifi = "2026-10-19T00:00:00Z"', "", 1)

        uv, recorded = self.tables(self.update(deleted, {}))

        assert "certifi" not in uv and recorded == {}

    def test_without_a_global_cutoff_every_exemption_is_redundant(self):
        uv, recorded = self.tables(self.update(self.written_once(), {}, global_cutoff=None))
        assert uv == {"ty": "2026-11-05T00:00:00Z"} and recorded == {}

    def test_a_metadata_block_with_other_records_keeps_its_header(self):
        content = self.written_once().replace(
            "[tool.ossiq.metadata]\n", '[tool.ossiq.metadata]\noverrides = ["urllib3==2.0.7"]\n'
        )

        text = self.update(content, {}, global_cutoff=datetime(2026, 12, 1, tzinfo=UTC))

        assert tomllib.loads(text)["tool"]["ossiq"]["metadata"] == {"overrides": ["urllib3==2.0.7"]}

    def test_a_comment_after_the_table_header_still_finds_the_table(self):
        text = self.update('[tool.uv]  # uv settings\nexclude-newer = "2026-09-18T00:00:00Z"\n')

        assert text.startswith("[tool.uv]  # uv settings\n")
        assert self.tables(text)[0] == {"certifi": "2026-10-19T00:00:00Z"}

    def test_edits_a_dotted_key_in_place(self):
        text = self.update('[tool]\nuv.exclude-newer-package = { ty = "2026-11-05T00:00:00Z" }\n')

        assert self.tables(text)[0] == {"ty": "2026-11-05T00:00:00Z", "certifi": "2026-10-19T00:00:00Z"}


class TestExecuteUpdateExemptsForcedReleases:
    """A forced release past the uv cutoff installs: `[tool.uv] exclude-newer-package` admits exactly it."""

    CONTENT = '[project]\nname = "demo"\nversion = "0.1.0"\n\n[tool.uv]\nexclude-newer = "2026-09-18T00:00:00Z"\n'

    def plan(self, tmp_path, published_past_cutoff) -> UpdatePlan:
        entry = UpdateEntry(
            package_name="certifi",
            current_version="2026.7.22",
            recommended_version="2026.10.18",
            is_direct=False,
            reason=None,
            constraint_type=ConstraintType.OVERRIDE,
            is_forced=True,
            published_past_cutoff=published_past_cutoff,
        )
        return UpdatePlan(
            project_name="demo",
            project_path=str(tmp_path),
            registry_type="PYPI",
            package_manager_name="uv",
            direct_entries=[],
            transitive_entries=[entry],
        )

    def test_writes_the_exemption_and_locks_the_release(self, tmp_path, settings):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(self.CONTENT)
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(self.plan(tmp_path, datetime(2026, 10, 18, 16, 21, tzinfo=UTC)))

        uv = tomllib.loads(pyproject.read_text())["tool"]["uv"]
        assert uv["exclude-newer-package"] == {"certifi": "2026-10-19T00:00:00Z"}
        assert uv["exclude-newer"] == "2026-09-18T00:00:00Z"  # the user's own cutoff is untouched
        assert "certifi==2026.10.18" in mock_run.call_args_list[0].args[0]

    def test_a_release_inside_the_cutoff_writes_no_exemption(self, tmp_path, settings):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(self.CONTENT)
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(self.plan(tmp_path, None))

        assert "exclude-newer-package" not in tomllib.loads(pyproject.read_text())["tool"]["uv"]

    def test_a_failed_lock_takes_the_exemption_back(self, tmp_path, settings):
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(self.CONTENT)
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)

        with patch("subprocess.run", side_effect=subprocess.CalledProcessError(1, ["uv", "lock"])):
            with pytest.raises(PackageManagerExecutionError):
                pm.execute_update(self.plan(tmp_path, datetime(2026, 10, 18, 16, 21, tzinfo=UTC)))

        assert pyproject.read_text() == self.CONTENT

    def test_a_later_update_drops_the_exemption_once_the_global_cutoff_covers_it(self, tmp_path, settings):
        """The whole life of an exemption: written with the fix, gone once the user's own cutoff catches up."""
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(self.CONTENT)
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(self.plan(tmp_path, datetime(2026, 10, 18, 16, 21, tzinfo=UTC)))
        assert "exclude-newer-package" in tomllib.loads(pyproject.read_text())["tool"]["ossiq"]["metadata"]

        # The user moves their own cutoff past the fix; the next update OSS IQ installs tidies up.
        pyproject.write_text(pyproject.read_text().replace("2026-09-18T00:00:00Z", "2026-11-18T00:00:00Z"))
        later = dataclasses.replace(
            self.plan(tmp_path, None),
            transitive_entries=[],
            direct_entries=[
                UpdateEntry(
                    package_name="idna",
                    current_version="3.7",
                    recommended_version="3.10",
                    is_direct=True,
                    reason=None,
                    constraint_type=ConstraintType.DECLARED,
                )
            ],
        )
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(later)

        tool = tomllib.loads(pyproject.read_text())["tool"]
        assert "exclude-newer-package" not in tool["uv"] and "exclude-newer-package" not in tool["ossiq"]["metadata"]
        # The pin stays, as every `--override` pin does: without it a requirer's range could take the fix back.
        assert tool["uv"]["override-dependencies"] == tool["ossiq"]["metadata"]["overrides"] == ["certifi==2026.10.18"]

    def test_a_run_under_uv_exclude_newer_removes_no_exemption(self, tmp_path, settings, monkeypatch):
        """UV_EXCLUDE_NEWER covers the fix in this run only; a run without it still needs the exemption."""
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text(self.CONTENT)
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(self.plan(tmp_path, datetime(2026, 10, 18, 16, 21, tzinfo=UTC)))
        written = pyproject.read_text()

        monkeypatch.setenv(UV_EXCLUDE_NEWER_ENV, "2026-12-01T00:00:00Z")
        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(dataclasses.replace(self.plan(tmp_path, None), transitive_entries=[]))

        assert pyproject.read_text() == written

    def test_a_project_whose_uv_settings_live_elsewhere_gets_no_exemption(self, tmp_path, settings):
        """uv reads `uv.toml` here, not `[tool.uv]`: an exemption written there would change nothing."""
        pyproject = tmp_path / "pyproject.toml"
        pyproject.write_text('[project]\nname = "demo"\nversion = "0.1.0"\n')
        (tmp_path / "uv.toml").write_text('exclude-newer = "2026-09-18T00:00:00Z"\n')
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            pm.execute_update(self.plan(tmp_path, datetime(2026, 10, 18, 16, 21, tzinfo=UTC)))

        assert "exclude-newer-package" not in pyproject.read_text()


class TestProjectOwnsUvSettings:
    """An exemption goes into this project's `[tool.uv]` only when that is what uv reads."""

    def project(self, root: Path, pyproject: str = '[project]\nname = "demo"\n') -> Path:
        project = root / "demo"
        project.mkdir()
        (project / "pyproject.toml").write_text(pyproject)
        return project

    def test_its_own_tool_uv_table(self, tmp_path):
        project = self.project(tmp_path, '[project]\nname = "demo"\n\n[tool.uv]\nexclude-newer = "7 days"\n')
        assert project_owns_uv_settings(project, {}) is True

    def test_no_project_level_settings_anywhere(self, tmp_path):
        assert project_owns_uv_settings(self.project(tmp_path), {}) is True

    def test_a_uv_toml_beside_it_wins(self, tmp_path):
        project = self.project(tmp_path, '[project]\nname = "demo"\n\n[tool.uv]\n')
        (project / "uv.toml").write_text('exclude-newer = "7 days"\n')
        assert project_owns_uv_settings(project, {}) is False

    def test_settings_in_a_parent_directory_would_be_hidden_by_a_new_table(self, tmp_path):
        (tmp_path / "uv.toml").write_text('exclude-newer = "7 days"\n')
        assert project_owns_uv_settings(self.project(tmp_path), {}) is False

    def test_a_config_file_or_no_config_takes_project_settings_away(self, tmp_path):
        project = self.project(tmp_path, '[project]\nname = "demo"\n\n[tool.uv]\n')
        assert project_owns_uv_settings(project, {UV_CONFIG_FILE_ENV: str(tmp_path / "ci.toml")}) is False
        assert project_owns_uv_settings(project, {UV_NO_CONFIG_ENV: "1"}) is False

    def test_the_cutoff_then_names_no_exception_setting(self, tmp_path, settings):
        project = self.project(tmp_path)
        (tmp_path / "uv.toml").write_text('exclude-newer = "2026-09-18T00:00:00Z"\n')

        cutoff = PackageManagerPythonUv(str(project), settings).release_cutoff()

        assert cutoff is not None and cutoff.default == SEPT_18
        assert cutoff.exception_setting is None
