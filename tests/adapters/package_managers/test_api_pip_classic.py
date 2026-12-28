# pylint: disable=redefined-outer-name,unused-variable,protected-access,unused-argument
"""
Tests for PackageManagerPythonPipClassic adapter.

Tests focus on:
1. Static methods (has_package_manager, project_files)
2. Requirements.txt parsing for various edge cases
3. Project info extraction
4. Error handling
"""

import dataclasses
import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from ossiq.adapters.package_managers.api_pip_classic import (
    _REQUIREMENT_PATTERN,
    _SKIP_LINE_PATTERN,
    PackageManagerPythonPipClassic,
    requirements_indexes,
)
from ossiq.adapters.package_managers.api_pypi import pypi_credentials
from ossiq.domain.common import ConstraintType
from ossiq.domain.exceptions import PackageManagerExecutionError, PackageManagerLockfileParsingError
from ossiq.domain.naming import normalize_dist_name
from ossiq.domain.packages_manager import PIP_CLASSIC
from ossiq.domain.update_plan import UpdateEntry, UpdatePlan
from ossiq.settings import Settings

PROBE = "ossiq.adapters.package_managers.pip.settings.subprocess.run"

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
def pip_classic_project_basic(temp_project_dir):
    """
    Create a temporary classic pip project with requirements.txt.

    Returns a project with:
    - Main dependencies: requests==2.31.0, click==8.1.7
    """
    requirements_path = Path(temp_project_dir) / "requirements.txt"

    requirements_content = """# Production dependencies
requests==2.31.0
click==8.1.7
"""
    requirements_path.write_text(requirements_content, encoding="utf-8")

    return temp_project_dir


@pytest.fixture
def pip_classic_project_complex(temp_project_dir):
    """
    Create a requirements.txt with various edge cases.

    Includes:
    - Pinned (==) versions
    - Range specifiers (>=, ~=, compound)
    - Extras
    - Comments and blank lines
    - Editable installs (skipped)
    - VCS dependencies (skipped)
    - URL dependencies (skipped)
    - Bare names without version (skipped)
    """
    requirements_path = Path(temp_project_dir) / "requirements.txt"

    requirements_content = """# Test requirements.txt with edge cases

# Basic pinned dependency
requests==2.31.0

# Dependency with extras
pydantic[email]==2.5.0

# Inline comment
click==8.1.7  # CLI framework

# Blank lines above and below


# Editable install (skipped)
-e file:///Users/max/Projects/my-project

# VCS dependency (skipped)
git+https://github.com/user/repo.git@v1.0#egg=package

# URL dependency (skipped)
https://files.pythonhosted.org/packages/some-package-1.0.tar.gz

# Range specifier — DECLARED (single lower-bound only)
numpy>=1.20.0

# Compatible-release specifier — NARROWED
pandas~=2.0.0

# Valid pinned with underscore
some_package==1.2.3

# Valid pinned with hyphen
django-rest-framework==3.14.0

# Environment marker (version should be extracted)
certifi==2023.11.17; python_version >= "3.8"
"""
    requirements_path.write_text(requirements_content, encoding="utf-8")

    return temp_project_dir


# ============================================================================
# Test Static Methods
# ============================================================================


class TestStaticMethods:
    """Test static methods of PackageManagerPythonPipClassic."""

    def test_project_files(self, temp_project_dir):
        """Test project_files returns correct file path."""
        project_files = PackageManagerPythonPipClassic.project_files(temp_project_dir)

        expected_manifest = os.path.join(temp_project_dir, "requirements.txt")
        assert project_files.manifest == expected_manifest

    def test_has_package_manager_with_requirements_txt(self, pip_classic_project_basic):
        """Test has_package_manager returns True when requirements.txt exists."""
        result = PackageManagerPythonPipClassic.has_package_manager(pip_classic_project_basic)
        assert result is True

    def test_has_package_manager_without_requirements_txt(self, temp_project_dir):
        """Test has_package_manager returns False when requirements.txt doesn't exist."""
        result = PackageManagerPythonPipClassic.has_package_manager(temp_project_dir)
        assert result is False


# ============================================================================
# Test Internal Helper Methods
# ============================================================================


class TestInternalHelpers:
    """Test internal helper methods and module-level patterns."""

    def test_read_requirements_lines_success(self, pip_classic_project_basic, settings):
        """Test _read_requirements_lines successfully reads file."""
        adapter = PackageManagerPythonPipClassic(pip_classic_project_basic, settings)
        manifest_path = adapter.project_files(pip_classic_project_basic).manifest

        lines = adapter.read_requirements_lines(manifest_path)

        assert isinstance(lines, list)
        assert len(lines) > 0
        assert any("requests" in line for line in lines)

    def test_read_requirements_lines_file_not_found(self, temp_project_dir, settings):
        """Test _read_requirements_lines raises error for missing file."""
        adapter = PackageManagerPythonPipClassic(temp_project_dir, settings)
        nonexistent_path = os.path.join(temp_project_dir, "nonexistent.txt")

        with pytest.raises(PackageManagerLockfileParsingError, match="requirements.txt not found"):
            adapter.read_requirements_lines(nonexistent_path)

    def test_parse_requirement_exact_pin(self):
        """Test _parse_requirement extracts package, no extras, and == specifier."""
        result = PackageManagerPythonPipClassic.parse_requirement("requests==2.31.0")
        assert result == ("requests", None, "==2.31.0")

    def test_parse_requirement_with_extras(self):
        """Test _parse_requirement parses extras as a list."""
        result = PackageManagerPythonPipClassic.parse_requirement("pydantic[email]==2.5.0")
        assert result == ("pydantic[email]", ["email"], "==2.5.0")

    def test_parse_requirement_multiple_extras(self):
        """Test _parse_requirement handles multiple extras."""
        result = PackageManagerPythonPipClassic.parse_requirement("requests[security,tests]>=2.28.0")
        assert result == ("requests[security,tests]", ["security", "tests"], ">=2.28.0")

    def test_parse_requirement_range_specifier(self):
        """Test _parse_requirement handles range specifiers."""
        result = PackageManagerPythonPipClassic.parse_requirement("numpy>=1.20.0")
        assert result == ("numpy", None, ">=1.20.0")

        result = PackageManagerPythonPipClassic.parse_requirement("pandas~=2.0.0")
        assert result == ("pandas", None, "~=2.0.0")

    def test_parse_requirement_compound_specifier(self):
        """Test _parse_requirement captures compound specifiers as a single string."""
        result = PackageManagerPythonPipClassic.parse_requirement("django>=4.0,<5.0")
        assert result == ("django", None, ">=4.0,<5.0")

    def test_parse_requirement_bare_name(self):
        """Test _parse_requirement returns (name, None, None) for bare package names."""
        result = PackageManagerPythonPipClassic.parse_requirement("requests")
        assert result == ("requests", None, None)

    def test_parse_requirement_environment_marker(self):
        """Test _parse_requirement handles environment markers (ignores after ;)."""
        result = PackageManagerPythonPipClassic.parse_requirement('certifi==2023.11.17; python_version >= "3.8"')
        assert result == ("certifi", None, "==2023.11.17")

    def test_parse_requirement_empty_line(self):
        """Test _parse_requirement returns None for empty line."""
        assert PackageManagerPythonPipClassic.parse_requirement("") is None

    def test_skip_line_pattern_pip_options(self):
        """Test module-level _SKIP_LINE_PATTERN matches pip options (except -c)."""
        # Should match various pip options
        assert _SKIP_LINE_PATTERN.match("-e file:///path/to/package")
        assert _SKIP_LINE_PATTERN.match("--editable file:///path/to/package")
        assert _SKIP_LINE_PATTERN.match("-r other-requirements.txt")
        assert _SKIP_LINE_PATTERN.match("--requirement other-requirements.txt")
        # -c is excluded from skip pattern (handled separately as a constraint directive)
        assert not _SKIP_LINE_PATTERN.match("-c constraints.txt")

    def test_skip_line_pattern_vcs_dependencies(self):
        """Test module-level _SKIP_LINE_PATTERN matches VCS dependencies."""
        assert _SKIP_LINE_PATTERN.match("git+https://github.com/user/repo.git")
        assert _SKIP_LINE_PATTERN.match("hg+https://hg.example.com/repo")
        assert _SKIP_LINE_PATTERN.match("svn+https://svn.example.com/repo")
        assert _SKIP_LINE_PATTERN.match("bzr+https://bzr.example.com/repo")

    def test_skip_line_pattern_url_dependencies(self):
        """Test module-level _SKIP_LINE_PATTERN matches URL dependencies."""
        assert _SKIP_LINE_PATTERN.match("https://files.pythonhosted.org/packages/package.tar.gz")
        assert _SKIP_LINE_PATTERN.match("http://example.com/package.whl")
        assert _SKIP_LINE_PATTERN.match("file:///local/path/to/package.tar.gz")

    def test_skip_line_pattern_normal_packages(self):
        """Test module-level _SKIP_LINE_PATTERN does NOT match normal packages."""
        # Should NOT match normal package specifications
        assert not _SKIP_LINE_PATTERN.match("requests==2.31.0")
        assert not _SKIP_LINE_PATTERN.match("Django>=3.2")
        assert not _SKIP_LINE_PATTERN.match("pydantic[email]~=2.0")

    def test_requirement_pattern_exact_pin(self):
        """Test _REQUIREMENT_PATTERN matches exact pinned deps."""
        match = _REQUIREMENT_PATTERN.match("requests==2.31.0")
        assert match is not None
        assert match.group(1) == "requests"
        assert match.group(2) is None
        assert match.group(3) == "==2.31.0"

    def test_requirement_pattern_extras(self):
        """Test _REQUIREMENT_PATTERN captures extras."""
        match = _REQUIREMENT_PATTERN.match("pydantic[email]==2.5.0")
        assert match is not None
        assert match.group(1) == "pydantic"
        assert match.group(2) == "[email]"
        assert match.group(3) == "==2.5.0"

    def test_requirement_pattern_range_specifier(self):
        """Test _REQUIREMENT_PATTERN matches range specifiers."""
        match = _REQUIREMENT_PATTERN.match("numpy>=1.20.0")
        assert match is not None
        assert match.group(3) == ">=1.20.0"

    def test_requirement_pattern_bare_name(self):
        """Test _REQUIREMENT_PATTERN matches bare package name (no version)."""
        match = _REQUIREMENT_PATTERN.match("requests")
        assert match is not None
        assert match.group(1) == "requests"
        assert match.group(3) is None

    def test_normalize_dist_name_strips_extras(self):
        """Test normalize_dist_name strips extras and normalizes the name."""
        assert normalize_dist_name("requests[security]") == "requests"
        assert normalize_dist_name("pydantic[email,dotenv]") == "pydantic"
        assert normalize_dist_name("package") == "package"
        assert normalize_dist_name("zope.interface") == "zope-interface"
        assert normalize_dist_name("My_Package") == "my-package"


# ============================================================================
# Test Requirements.txt Parsing
# ============================================================================


class TestRequirementsParsing:
    """Test parsing of requirements.txt file."""

    def test_parse_basic_requirements(self, pip_classic_project_basic, settings):
        """Test parsing simple requirements.txt with pinned versions."""
        adapter = PackageManagerPythonPipClassic(pip_classic_project_basic, settings)
        dependencies = adapter.parse_requirements_txt()

        # Should have 2 dependencies
        assert len(dependencies) == 2

        # Check requests
        assert "requests" in dependencies
        assert dependencies["requests"].name == "requests"
        assert dependencies["requests"].version_installed == "2.31.0"
        assert dependencies["requests"].version_defined == "==2.31.0"
        assert dependencies["requests"].categories == []

        # Check click
        assert "click" in dependencies
        assert dependencies["click"].version_installed == "8.1.7"

    def test_parse_complex_requirements(self, pip_classic_project_complex, settings):
        """Test parsing requirements.txt with edge cases."""
        adapter = PackageManagerPythonPipClassic(pip_classic_project_complex, settings)
        dependencies = adapter.parse_requirements_txt()

        # Expected: requests, pydantic, click, numpy, pandas, some-package,
        #           django-rest-framework, certifi  (range specifiers now parsed too)
        assert len(dependencies) == 8

        # Check basic pinned — should be PINNED
        assert "requests" in dependencies
        assert dependencies["requests"].version_installed == "2.31.0"
        assert dependencies["requests"].version_defined == "==2.31.0"
        assert dependencies["requests"].constraint_info.type == ConstraintType.PINNED

        # Check extras stored in structured field
        assert "pydantic" in dependencies
        assert dependencies["pydantic"].name == "pydantic[email]"
        assert dependencies["pydantic"].version_installed == "2.5.0"
        assert dependencies["pydantic"].extras == ["email"]
        assert dependencies["pydantic"].constraint_info.type == ConstraintType.PINNED

        # Check inline comment handled
        assert "click" in dependencies
        assert dependencies["click"].version_installed == "8.1.7"

        # Range specifier — DECLARED (single lower-bound only), not skipped
        assert "numpy" in dependencies
        assert dependencies["numpy"].version_defined == ">=1.20.0"
        assert dependencies["numpy"].constraint_info.type == ConstraintType.DECLARED  # single lower-bound

        # Compatible-release — NARROWED
        assert "pandas" in dependencies
        assert dependencies["pandas"].version_defined == "~=2.0.0"
        assert dependencies["pandas"].constraint_info.type == ConstraintType.NARROWED

        # Check underscore normalization
        assert "some-package" in dependencies  # Normalized from some_package
        assert dependencies["some-package"].version_installed == "1.2.3"

        # Check hyphen preserved
        assert "django-rest-framework" in dependencies
        assert dependencies["django-rest-framework"].version_installed == "3.14.0"

        # Check environment marker handled (version extracted, marker ignored)
        assert "certifi" in dependencies
        assert dependencies["certifi"].version_installed == "2023.11.17"

    def test_parse_missing_file(self, temp_project_dir, settings):
        """Test parsing raises error when requirements.txt doesn't exist."""
        adapter = PackageManagerPythonPipClassic(temp_project_dir, settings)

        with pytest.raises(PackageManagerLockfileParsingError, match="requirements.txt not found"):
            adapter.parse_requirements_txt()

    def test_parse_empty_file(self, temp_project_dir, settings):
        """Test parsing empty requirements.txt returns empty dict."""
        requirements_path = Path(temp_project_dir) / "requirements.txt"
        requirements_path.write_text("")

        adapter = PackageManagerPythonPipClassic(temp_project_dir, settings)
        dependencies = adapter.parse_requirements_txt()

        assert dependencies == {}

    def test_parse_comments_only(self, temp_project_dir, settings):
        """Test parsing requirements.txt with only comments."""
        requirements_path = Path(temp_project_dir) / "requirements.txt"
        requirements_path.write_text("# Only comments\n# No actual dependencies\n")

        adapter = PackageManagerPythonPipClassic(temp_project_dir, settings)
        dependencies = adapter.parse_requirements_txt()

        assert dependencies == {}

    def test_a_constraint_file_caps_a_requirement_without_relabelling_it(self, temp_project_dir, settings):
        """pip intersects `-c` ranges with every requirement: the range is recorded, the line keeps its type."""
        root = Path(temp_project_dir)
        (root / "requirements.txt").write_text("-c constraints.txt\nidna>=3.4\nclick==8.1.7\n")
        (root / "constraints.txt").write_text("idna<3.8  # waits for a fix\n-c more.txt\n")
        (root / "more.txt").write_text("click\n")
        adapter = PackageManagerPythonPipClassic(temp_project_dir, settings)

        dependencies = adapter.parse_requirements_txt()

        idna = dependencies["idna"]
        assert (idna.constraint_info.type, idna.constraint_info.constraint_range) == (ConstraintType.DECLARED, "<3.8")
        assert idna.parent_constraints == ["<3.8"]
        assert dependencies["click"].constraint_info.type == ConstraintType.PINNED
        assert dependencies["click"].constraint_info.constraint_range is None
        assert adapter.installer_caps() == {"idna": "<3.8"}


# ============================================================================
# Test Project Info Extraction
# ============================================================================


class TestProjectInfo:
    """Test project_info method."""

    def test_project_info_basic(self, pip_classic_project_basic, settings):
        """Test project_info extraction from basic requirements.txt."""
        adapter = PackageManagerPythonPipClassic(pip_classic_project_basic, settings)
        project = adapter.project_info()

        # Check project metadata
        assert project.package_manager_type == PIP_CLASSIC
        assert project.name == os.path.basename(pip_classic_project_basic)
        assert project.project_path == pip_classic_project_basic

        # Check dependencies
        assert len(project.dependencies) == 2
        assert "requests" in project.dependencies
        assert "click" in project.dependencies

        # Check no optional dependencies
        assert len(project.optional_dependencies) == 0

    def test_project_info_complex(self, pip_classic_project_complex, settings):
        """Test project_info extraction from complex requirements.txt."""
        adapter = PackageManagerPythonPipClassic(pip_classic_project_complex, settings)
        project = adapter.project_info()

        # 8 deps: pinned + range specifiers (numpy, pandas now parsed)
        assert len(project.dependencies) == 8

        # Check no optional dependencies
        assert len(project.optional_dependencies) == 0

    def test_project_info_has_lockfile_false(self, pip_classic_project_basic, settings):
        """pip-classic projects have no lockfile — library-scan machinery must be enabled."""
        adapter = PackageManagerPythonPipClassic(pip_classic_project_basic, settings)
        project = adapter.project_info()
        assert project.has_lockfile is False


# ============================================================================
# Test Integration with Existing Test Data
# ============================================================================


class TestRealTestData:
    """Test against actual testdata/pypi/pip-classic/requirements.txt."""

    def test_parse_real_testdata(self, settings):
        """Test parsing the real requirements.txt from testdata."""
        testdata_path = "/Users/max/Projects/ossiq/ossiq-cli/testdata/pypi/pip-classic"

        # Verify test data exists
        requirements_file = os.path.join(testdata_path, "requirements.txt")
        if not os.path.exists(requirements_file):
            pytest.skip("Test data not available")

        adapter = PackageManagerPythonPipClassic(testdata_path, settings)

        # Should detect the package manager
        assert PackageManagerPythonPipClassic.has_package_manager(testdata_path)

        # Parse dependencies
        dependencies = adapter.parse_requirements_txt()

        # Should have many dependencies (based on the file we saw)
        assert len(dependencies) >= 80  # Most should be pinned

        # Verify specific known packages
        assert "annotated-types" in dependencies
        assert dependencies["annotated-types"].version_installed == "0.7.0"

        assert "anyio" in dependencies
        assert dependencies["anyio"].version_installed == "4.11.0"

        # Get project info
        project = adapter.project_info()
        assert project.name == "pip-classic"
        assert len(project.dependencies) >= 80
        assert len(project.optional_dependencies) == 0


# ============================================================================
# execute_update
# ============================================================================


def pip_entry(name: str, version_defined: str, recommended: str, constraint_type: ConstraintType) -> UpdateEntry:
    return UpdateEntry(
        package_name=name,
        current_version=version_defined.lstrip("=<>~!"),
        recommended_version=recommended,
        is_direct=True,
        reason=None,
        version_defined=version_defined,
        constraint_type=constraint_type,
    )


def pip_plan(project: Path, entries: list[UpdateEntry], *, pin_all: bool = False) -> UpdatePlan:
    return UpdatePlan(
        project_name="demo",
        project_path=str(project),
        registry_type="PYPI",
        package_manager_name="pip-classic",
        direct_entries=entries,
        transitive_entries=[],
        pin_all=pin_all,
    )


class TestExecuteUpdate:
    """The requirements.txt rewrite and the pip run, with pip itself stubbed."""

    REQUIREMENTS = 'idna==3.4  # dns\nurllib3[socks]==1.26.5 ; python_version >= "3.8"\nrequests>=2.0\n-c caps.txt\n'
    ENTRIES = (
        ("idna", "==3.4", "3.7", ConstraintType.PINNED),
        ("urllib3", "==1.26.5", "1.26.20", ConstraintType.PINNED),
        ("requests", ">=2.0", "2.32.0", ConstraintType.DECLARED),
    )

    def run(self, tmp_path, settings, *, pin_all=False, side_effect=None):
        (tmp_path / "requirements.txt").write_text(self.REQUIREMENTS)
        seen: dict[str, str] = {}

        def pip(argv, **kwargs):
            seen["constraints"] = Path(argv[argv.index("-c") + 1]).read_text()
            if side_effect:
                raise side_effect

        plan = pip_plan(tmp_path, [pip_entry(*e) for e in self.ENTRIES], pin_all=pin_all)
        with patch("shutil.which", return_value="/venv/bin/pip"), patch("subprocess.run", side_effect=pip):
            PackageManagerPythonPipClassic(str(tmp_path), settings).execute_update(plan)
        return (tmp_path / "requirements.txt").read_text(), seen["constraints"]

    def test_a_pin_moves_in_requirements_txt_and_the_plan_rides_as_constraints(self, tmp_path, settings):
        requirements, constraints = self.run(tmp_path, settings)

        assert requirements == (
            'idna==3.7  # dns\nurllib3[socks]==1.26.20 ; python_version >= "3.8"\nrequests>=2.0\n-c caps.txt\n'
        )
        assert constraints == "idna==3.7\nurllib3==1.26.20\nrequests==2.32.0\n"

    def test_a_bounded_range_stays_as_written_or_is_widened(self, tmp_path, settings):
        (tmp_path / "requirements.txt").write_text("requests>=2.0,<3\nidna>=3.0,<3.5\n")
        entries = [
            pip_entry("requests", ">=2.0,<3", "2.32.0", ConstraintType.NARROWED),
            pip_entry("idna", ">=3.0,<3.5", "3.7", ConstraintType.NARROWED),
        ]

        with patch("shutil.which", return_value="/venv/bin/pip"), patch("subprocess.run"):
            PackageManagerPythonPipClassic(str(tmp_path), settings).execute_update(pip_plan(tmp_path, entries))

        assert (tmp_path / "requirements.txt").read_text() == "requests>=2.0,<3\nidna>=3.0,<3.8\n"

    def test_a_widened_range_ends_at_the_pick_by_default(self, tmp_path, settings):
        """pip has no lockfile: a range past the pick would let a fresh install take a release nobody judged."""
        (tmp_path / "requirements.txt").write_text("requests>=2.0,<3\nidna>=3.0,<3.5\nsix~=1.15.0\n")
        entries = [
            pip_entry("requests", ">=2.0,<3", "2.32.0", ConstraintType.NARROWED),
            pip_entry("idna", ">=3.0,<3.5", "3.7", ConstraintType.NARROWED),
            pip_entry("six", "~=1.15.0", "1.16.0", ConstraintType.NARROWED),
        ]
        reach = PackageManagerPythonPipClassic.default_cap_reach

        with patch("shutil.which", return_value="/venv/bin/pip"), patch("subprocess.run"):
            PackageManagerPythonPipClassic(str(tmp_path), settings).execute_update(
                dataclasses.replace(pip_plan(tmp_path, entries), cap_reach=reach)
            )

        assert (
            tmp_path / "requirements.txt"
        ).read_text() == "requests>=2.0,<3\nidna>=3.0,<=3.7\nsix~=1.16.0,<=1.16.0\n"

    def test_pin_all_pins_a_range(self, tmp_path, settings):
        requirements, _ = self.run(tmp_path, settings, pin_all=True)

        assert "requests==2.32.0\n" in requirements

    def test_a_refused_install_restores_requirements_and_carries_pips_reason(self, tmp_path, settings):
        refusal = subprocess.CalledProcessError(1, ["pip"], stderr="ERROR: ResolutionImpossible\n")

        with pytest.raises(PackageManagerExecutionError, match="ResolutionImpossible"):
            self.run(tmp_path, settings, side_effect=refusal)

        assert (tmp_path / "requirements.txt").read_text() == self.REQUIREMENTS

    def test_a_refused_install_carries_the_conflict_pip_prints_on_stdout(self, tmp_path, settings):
        stdout = "Collecting a\n" * 500 + "The conflict is caused by: a and b\n"
        refusal = subprocess.CalledProcessError(1, ["pip"], output=stdout, stderr="ERROR: ResolutionImpossible\n")

        with pytest.raises(PackageManagerExecutionError, match=r"(?s)ResolutionImpossible.*caused by: a and b") as exc:
            self.run(tmp_path, settings, side_effect=refusal)

        assert str(exc.value).count("Collecting") < 50

    def test_lock_only_resolves_without_installing(self, tmp_path, settings):
        """What `upgrade --to` tries each step with."""
        (tmp_path / "requirements.txt").write_text(self.REQUIREMENTS)
        plan = pip_plan(tmp_path, [pip_entry(*e) for e in self.ENTRIES])

        with patch("shutil.which", return_value="/venv/bin/pip"), patch("subprocess.run") as run:
            PackageManagerPythonPipClassic(str(tmp_path), settings).execute_update(plan, lock_only=True)

        assert "--dry-run" in run.call_args.args[0]

    def test_a_missing_pip_is_reported_before_anything_is_touched(self, tmp_path, settings):
        (tmp_path / "requirements.txt").write_text(self.REQUIREMENTS)
        plan = pip_plan(tmp_path, [pip_entry(*e) for e in self.ENTRIES])

        with patch("shutil.which", return_value=None), patch("subprocess.run") as run:
            with pytest.raises(PackageManagerExecutionError, match="pip was not found on PATH"):
                PackageManagerPythonPipClassic(str(tmp_path), settings).execute_update(plan)

        run.assert_not_called()
        assert (tmp_path / "requirements.txt").read_text() == self.REQUIREMENTS


class TestUpgradeSession:
    """pip has no lockfile, so a rollback puts requirements.txt back and then makes `pip list` match a saved one."""

    @staticmethod
    def pip_that_lists(listing: str, commands: list[list[str]]):
        def run(argv, **kwargs):
            if "-r" in argv:
                argv = [*argv[:-1], Path(argv[-1]).read_text()]
            commands.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout=listing if argv[1:2] == ["list"] else "", stderr="")

        return run

    def sync(self, tmp_path, settings, saved, now, *, which="/venv/bin/pip", requirements=""):
        (tmp_path / "requirements.txt").write_text(requirements)
        commands: list[list[str]] = []
        with patch("shutil.which", return_value=which), patch("subprocess.run", self.pip_that_lists(now, commands)):
            PackageManagerPythonPipClassic(str(tmp_path), settings).sync_environment(saved)
        return [c for c in commands if c[1] != "list"]

    def test_it_takes_part_in_upgrade_sessions_and_snapshots_requirements_txt(self, tmp_path, settings):
        manager = PackageManagerPythonPipClassic(str(tmp_path), settings)

        assert manager.supports_upgrade_session is True
        assert manager.snapshot_files() == ("requirements.txt",)

    @pytest.mark.parametrize("verbose", [False, True])
    def test_pip_writes_to_the_terminal_only_when_verbose(self, tmp_path, settings, verbose):
        (tmp_path / "requirements.txt").write_text("idna==3.4\n")
        plan = pip_plan(tmp_path, [pip_entry("idna", "==3.4", "3.7", ConstraintType.PINNED)])
        manager = PackageManagerPythonPipClassic(str(tmp_path), settings.model_copy(update={"verbose": verbose}))

        with patch("shutil.which", return_value="/venv/bin/pip"), patch("subprocess.run") as run:
            run.return_value.stdout = "idna==3.7\nattrs==23.1.0\n"
            manager.execute_update(plan)
            manager.sync_environment("idna==3.4\n")

        ran = [(call.args[0][1], "stdout" in call.kwargs) for call in run.call_args_list if call.args[0][1] != "list"]
        assert ran == [("install", not verbose), ("uninstall", not verbose), ("install", not verbose)]

    def test_the_installed_set_is_what_pip_list_prints_in_freeze_form(self, tmp_path, settings):
        commands: list[list[str]] = []
        with (
            patch("shutil.which", return_value="/venv/bin/pip"),
            patch("subprocess.run", self.pip_that_lists("idna==3.4\n", commands)),
        ):
            saved = PackageManagerPythonPipClassic(str(tmp_path), settings).installed_set()

        assert saved == "idna==3.4\n"
        assert commands == [["pip", "list", "--format=freeze"]]

    def test_what_a_step_added_is_uninstalled_and_what_it_moved_is_reinstalled_as_it_was(self, tmp_path, settings):
        ran = self.sync(
            tmp_path,
            settings,
            saved="idna==3.4\nurllib3==1.26.5\nsix==1.16.0\n",
            now="idna==3.7\nurllib3==1.26.5\nattrs==23.1.0\nsix==1.16.0\n",
        )

        assert ran == [["pip", "uninstall", "-y", "attrs"], ["pip", "install", "--no-deps", "-r", "idna==3.4\n"]]

    def test_a_package_the_step_removed_is_installed_again(self, tmp_path, settings):
        ran = self.sync(tmp_path, settings, saved="idna==3.4\nsix==1.16.0\n", now="idna==3.4\n")

        assert ran == [["pip", "install", "--no-deps", "-r", "six==1.16.0\n"]]

    def test_a_reinstall_asks_the_indexes_the_requirements_file_names(self, tmp_path, settings):
        """Without them pip looks a private name up on its default index, where it is missing or a stranger's."""
        sources = "--index-url https://${TOKEN}@pypi.acme.dev/simple\n--trusted-host pypi.acme.dev\n-f ./wheels\n"
        ran = self.sync(
            tmp_path, settings, "acme==1.0\n", "acme==1.1\n", requirements=f"-c caps.txt\n{sources}acme==1.0\nidna\n"
        )

        assert ran == [["pip", "install", "--no-deps", "-r", f"{sources}acme==1.0\n"]]

    def test_a_set_that_already_matches_runs_nothing(self, tmp_path, settings):
        assert self.sync(tmp_path, settings, saved="Typing_Extensions==4.9.0\n", now="typing-extensions==4.9.0\n") == []

    def test_without_a_saved_set_it_says_so_rather_than_guessing(self, tmp_path, settings):
        with pytest.raises(PackageManagerExecutionError, match="No list of the installed packages"):
            PackageManagerPythonPipClassic(str(tmp_path), settings).sync_environment(None)

    def test_a_missing_pip_is_reported(self, tmp_path, settings):
        with pytest.raises(PackageManagerExecutionError, match="pip was not found on PATH"):
            self.sync(tmp_path, settings, saved="idna==3.4\n", now="", which=None)

    def test_pips_refusal_to_reinstall_carries_its_reason(self, tmp_path, settings):
        refusal = subprocess.CalledProcessError(1, ["pip"], stderr="ERROR: No matching distribution\n")

        def run(argv, **kwargs):
            if argv[1] == "list":
                return subprocess.CompletedProcess(argv, 0, stdout="idna==3.7\n", stderr="")
            raise refusal

        (tmp_path / "requirements.txt").write_text("idna==3.4\n")
        with patch("shutil.which", return_value="/venv/bin/pip"), patch("subprocess.run", run):
            with pytest.raises(PackageManagerExecutionError, match=r"(?s)pip install failed.*No matching distribution"):
                PackageManagerPythonPipClassic(str(tmp_path), settings).sync_environment("idna==3.4\n")


class TestInstallPackage:
    """`ossiq add` on a requirements.txt project: pip installs, then the file records the package."""

    def add(self, tmp_path, settings, requirements, name, version, *, side_effect=None):
        (tmp_path / "requirements.txt").write_text(requirements)
        with (
            patch("shutil.which", return_value="/venv/bin/pip"),
            patch("subprocess.run", side_effect=side_effect) as run,
        ):
            PackageManagerPythonPipClassic(str(tmp_path), settings).install_package(name, version)
        return (tmp_path / "requirements.txt").read_text(), run.call_args.args[0]

    def test_a_new_package_is_appended_as_a_pin(self, tmp_path, settings):
        requirements, argv = self.add(tmp_path, settings, "idna==3.4", "attrs", "23.1.0")

        assert argv == ["pip", "install", "attrs==23.1.0"]
        assert requirements == "idna==3.4\nattrs==23.1.0\n"

    def test_a_listed_package_is_pinned_in_its_own_line(self, tmp_path, settings):
        requirements, _ = self.add(tmp_path, settings, "Attrs[tests]  # testing\nidna==3.4\n", "attrs", "23.1.0")

        assert requirements == "Attrs[tests]==23.1.0  # testing\nidna==3.4\n"

    def test_a_refused_install_leaves_requirements_alone(self, tmp_path, settings):
        refusal = subprocess.CalledProcessError(
            1, ["pip"], stderr="ERROR: No matching distribution found for attrs==99\n"
        )

        with pytest.raises(PackageManagerExecutionError, match="No matching distribution"):
            self.add(tmp_path, settings, "idna==3.4\n", "attrs", "99", side_effect=refusal)

        assert (tmp_path / "requirements.txt").read_text() == "idna==3.4\n"


class TestRequirementsIndexes:
    """`--index-url` and `--extra-index-url` lines, which pip reads as it reads its command line."""

    @staticmethod
    def read(tmp_path, text: str, environ: dict[str, str] | None = None):
        manifest = tmp_path / "requirements.txt"
        manifest.write_text(text)
        return requirements_indexes(str(manifest), environ or {})

    def test_reads_every_spelling_of_the_two_options(self, tmp_path):
        found = self.read(
            tmp_path,
            "requests==2.0\n-i https://a.test/simple\n--index-url=https://b.test/simple\n"
            "--extra-index-url   https://c.test/simple  # private\n",
        )

        assert [(i.url, i.default) for i in found] == [
            ("https://a.test/simple", True),
            ("https://b.test/simple", True),
            ("https://c.test/simple", False),
        ]

    def test_expands_variables_the_way_pip_does_in_the_login_of_an_address(self, tmp_path):
        found = self.read(
            tmp_path,
            "--extra-index-url https://${ACME_USER}:${ACME_PASSWORD}@acme.test/simple\n",
            {"ACME_USER": "ci", "ACME_PASSWORD": "tok"},
        )

        assert found[0].url == "https://ci:tok@acme.test/simple"
        assert found[0].source == "`--extra-index-url` in requirements.txt"

    def test_an_unset_variable_in_the_login_keeps_the_index_so_the_error_can_name_it(self, tmp_path):
        found = self.read(tmp_path, "--extra-index-url https://ci:${ACME_PASSWORD}@acme.test/simple\n")
        credentials = pypi_credentials(found, {}, lambda url: None)

        assert credentials["//acme.test"].missing_variable == "ACME_PASSWORD"
        assert credentials["//acme.test"].authorization is None

    def test_an_unset_variable_in_the_address_stays_as_written_so_the_scan_stops_on_it(self, tmp_path):
        (found,) = self.read(tmp_path, "--extra-index-url https://${ACME_HOST}/simple\n")

        assert found.url == "https://${ACME_HOST}/simple"

    def test_a_missing_file_has_no_indexes(self, tmp_path):
        assert requirements_indexes(str(tmp_path / "nope.txt"), {}) == []


class TestPipClassicIndexes:
    CONFIG = "global.index-url='https://cfg.test/simple'\nglobal.extra-index-url='https://cfg-extra.test/simple'\n"

    @staticmethod
    def project(tmp_path, requirements: str) -> str:
        (tmp_path / "requirements.txt").write_text(requirements)
        return str(tmp_path)

    def test_the_requirements_index_url_beats_pips_config(self, tmp_path):
        path = self.project(tmp_path, "--index-url https://req.test/simple\n")
        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout=self.CONFIG)):
            assert PackageManagerPythonPipClassic.registry_url(path) == "https://req.test/simple"

    def test_without_one_in_the_file_pips_config_is_the_default(self, tmp_path):
        path = self.project(tmp_path, "requests==2.0\n")
        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout=self.CONFIG)):
            assert PackageManagerPythonPipClassic.registry_url(path) == "https://cfg.test/simple"

    def test_the_extras_of_the_file_and_of_pips_config_add_up(self, tmp_path):
        path = self.project(tmp_path, "--extra-index-url https://req.test/simple\n")
        with patch(PROBE, return_value=subprocess.CompletedProcess([], 0, stdout=self.CONFIG)):
            assert PackageManagerPythonPipClassic.extra_index_urls(path) == [
                "https://req.test/simple",
                "https://cfg-extra.test/simple",
            ]
