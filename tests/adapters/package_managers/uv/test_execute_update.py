"""Tests for applying an update plan to a uv project."""

import dataclasses
import subprocess
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from packaging.requirements import Requirement

from ossiq.adapters.package_managers.api_uv import PackageManagerPythonUv
from ossiq.adapters.package_managers.uv.settings import (
    UV_EXCLUDE_NEWER_ENV,
)
from ossiq.domain.common import ConstraintType
from ossiq.domain.exceptions import PackageManagerExecutionError
from ossiq.domain.update_plan import UpdateEntry, UpdatePlan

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
            (">=8.0,<9.0", ConstraintType.NARROWED, False, False, ">=8.0,<10.0"),
            (">=8.0,<10", ConstraintType.NARROWED, False, False, ">=8.0,<10"),
            (">=8.0,<10", ConstraintType.NARROWED, True, False, "==9.0.4"),
            (">=8.0,<10", ConstraintType.NARROWED, False, True, "==9.0.4"),
            (None, ConstraintType.DECLARED, False, False, None),
            (">=8.0.0", ConstraintType.DECLARED, False, True, "==9.0.4"),
        ],
        ids=[
            "pin_all_returns_exact_version",
            "declared_specifier_unchanged",
            "narrowed_tilde_rewritten",
            "narrowed_tilde_two_part",
            "pinned_eq_rewritten",
            "narrowed_compound_that_excludes_the_version_is_widened",
            "narrowed_compound_that_admits_the_version_is_unchanged",
            "pin_all_pins_a_compound_that_admits_the_version",
            "forced_pins_a_compound_that_admits_the_version",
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
    def _run_execute_update(
        tmp_path, settings, package_name, version_defined, recommended_version, current_version="x"
    ):
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        entry = UpdateEntry(
            package_name=package_name,
            current_version=current_version,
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

    def test_a_fork_that_excludes_the_installed_version_keeps_its_line(self, tmp_path, settings):
        pyproject_path = self._write_project(
            tmp_path,
            "dependencies = [\"idna<2 ; python_version < '3'\", \"idna~=3.4 ; python_version >= '3'\"]\n",
        )
        self._run_execute_update(tmp_path, settings, "idna", "~=3.4", "3.7", current_version="3.4")

        assert tomllib.loads(pyproject_path.read_text())["project"]["dependencies"] == [
            "idna<2 ; python_version < '3'",
            "idna~=3.7 ; python_version >= '3'",
        ]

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
        assert data["dependency-groups"] == {"dev": ["ty~=1.1.0", {"include-group": "lint"}], "lint": ["ruff~=0.17.4"]}

    def update_requests(self, tmp_path, settings, dependencies_toml: str) -> tuple[dict, list[list[str]]]:
        """Move requests, declared `>=2.31.0,<3`, to 2.34.2; return the pyproject.toml left behind and uv's argvs."""
        pyproject_path = self._write_project(tmp_path, dependencies_toml)
        entry = make_update_entry("requests", "2.31.0", "2.34.2", ">=2.31.0,<3", ConstraintType.NARROWED)
        plan = make_update_plan(direct=[entry], project_path=str(tmp_path))
        with patch("subprocess.run", return_value=MagicMock(returncode=0)) as uv:
            PackageManagerPythonUv(project_path=str(tmp_path), settings=settings).execute_update(plan)
        return tomllib.loads(pyproject_path.read_text()), [call.args[0] for call in uv.call_args_list]

    def test_a_range_that_admits_the_version_stays_and_the_lock_takes_the_pick(self, tmp_path, settings):
        """An exact pin here would freeze the package out of every later in-range update."""
        data, argvs = self.update_requests(tmp_path, settings, 'dependencies = ["requests[socks]>=2.31.0,<3"]\n')

        assert data["project"]["dependencies"] == ["requests[socks]>=2.31.0,<3"]
        assert ["uv", "lock", "--upgrade-package", "requests==2.34.2"] in argvs

    def test_a_range_that_excludes_the_version_is_widened_where_it_has_to_be(self, tmp_path, settings):
        """Lower bound first, extras and marker kept, and a section that admits the version left alone."""
        data, argvs = self.update_requests(
            tmp_path,
            settings,
            "dependencies = [\"requests[socks]>=2.31,<2.32 ; python_version >= '3.8'\"]\n"
            '[dependency-groups]\ndev = ["requests>=2.0"]\n',
        )

        assert data["project"]["dependencies"] == ["requests[socks]>=2.31,<2.35 ; python_version >= '3.8'"]
        assert data["dependency-groups"] == {"dev": ["requests>=2.0"]}
        assert ["uv", "lock", "--upgrade-package", "requests==2.34.2"] in argvs

    @pytest.mark.parametrize(
        "written",
        [
            "'requests>=2.31,<2.32'",
            "'requests>=2.31,<2.32 ; python_version >= \"3.8\"'",
            '"requests>=2.31,<2.32 ; python_version >= \\"3.8\\""',
        ],
        ids=["literal", "literal-with-marker", "escaped-quotes"],
    )
    def test_a_requirement_is_rewritten_however_toml_quotes_it(self, tmp_path, settings, written):
        self.update_requests(tmp_path, settings, f"dependencies = [{written}]\n")

        assert written.replace("<2.32", "<2.35") in (tmp_path / "pyproject.toml").read_text()

    def test_a_pin_in_another_section_moves_while_the_range_stays(self, tmp_path, settings):
        """A move past the pin (--override, latest) rewrites that line alone: uv locks the sections together."""
        data, _ = self.update_requests(
            tmp_path,
            settings,
            'dependencies = ["requests>=2.31.0,<3"]\n'
            '[dependency-groups]\ndev = ["requests==2.31.0"]\ndocs = ["requests>=2.0"]\n',
        )

        assert data["project"]["dependencies"] == ["requests>=2.31.0,<3"]
        assert data["dependency-groups"] == {"dev": ["requests==2.34.2"], "docs": ["requests>=2.0"]}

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
        mock_run.assert_called_once_with(
            ["uv", "sync"],
            cwd=str(tmp_path),
            check=True,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
        )

    def test_a_failed_sync_carries_what_uv_said(self, tmp_path, settings):
        pm = PackageManagerPythonUv(project_path=str(tmp_path), settings=settings)
        failure = subprocess.CalledProcessError(1, ["uv", "sync"], stderr="error: Failed to build\n")
        with patch("subprocess.run", side_effect=failure):
            with pytest.raises(PackageManagerExecutionError, match="Failed to build"):
                pm.sync_environment()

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
        assert urllib3.constraint_info.override_value == "==2.0.9"

    @pytest.mark.parametrize("is_direct", [False, True])
    def test_an_ordinary_update_moves_the_override_ossiq_wrote(self, uv_project_with_lockfile, settings, is_direct):
        """uv refuses to lock a package whose override and `--upgrade-package` pin name different versions."""
        pm = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        forced = make_update_entry("urllib3", "2.0.4", "2.0.7", is_direct=False, is_forced=True)
        solved = make_update_entry("urllib3", "2.0.7", "2.0.11", is_direct=is_direct)
        with patch("subprocess.run", return_value=MagicMock(returncode=0)):
            pm.execute_update(make_update_plan(transitive=[forced], project_path=uv_project_with_lockfile))
            pm.execute_update(
                make_update_plan(
                    direct=[solved] if is_direct else [],
                    transitive=[] if is_direct else [solved],
                    project_path=uv_project_with_lockfile,
                )
            )

        data = tomllib.loads((Path(uv_project_with_lockfile) / "pyproject.toml").read_text())
        assert data["tool"]["uv"]["override-dependencies"] == ["urllib3==2.0.11"]
        assert data["tool"]["ossiq"]["metadata"]["overrides"] == ["urllib3==2.0.11"]

    def test_an_ordinary_update_writes_no_new_override(self, uv_project_with_lockfile, settings):
        pm = PackageManagerPythonUv(uv_project_with_lockfile, settings)
        solved = make_update_entry("urllib3", "2.0.4", "2.0.7", is_direct=False)
        with patch("subprocess.run", return_value=MagicMock(returncode=0)):
            pm.execute_update(make_update_plan(transitive=[solved], project_path=uv_project_with_lockfile))

        data = tomllib.loads((Path(uv_project_with_lockfile) / "pyproject.toml").read_text())
        assert "tool" not in data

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
