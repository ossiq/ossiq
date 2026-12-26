"""Tests for parsing uv.lock and classifying its constraints."""

import os
import tomllib
from pathlib import Path

import pytest

from ossiq.adapters.package_managers.api_uv import PackageManagerPythonUv
from ossiq.domain.common import ConstraintType
from ossiq.domain.exceptions import PackageManagerLockfileParsingError
from ossiq.settings import Settings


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
# Integration tests against real testdata
# ============================================================================

VERSION_CONSTRAINT_TESTDATA = os.path.join(
    os.path.dirname(__file__), "..", "..", "..", "..", "testdata", "pypi", "version-constraint"
)
UV_TESTDATA = os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "testdata", "pypi", "uv")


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
        uv_manager = PackageManagerPythonUv(VERSION_CONSTRAINT_TESTDATA, settings)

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
        uv_manager = PackageManagerPythonUv(VERSION_CONSTRAINT_TESTDATA, settings)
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
        project = PackageManagerPythonUv(UV_TESTDATA, settings).project_info()

        dep = project.optional_dependencies.get(pkg_name)
        assert dep is not None, f"{pkg_name!r} not found"
        assert dep.version_defined == expected_spec
        assert dep.constraint_info.type == ConstraintType.NARROWED
