"""Fixtures shared by the uv adapter tests."""

import tempfile
from pathlib import Path

import pytest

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
