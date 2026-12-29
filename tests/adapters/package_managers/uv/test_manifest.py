"""Tests for reading specifiers from a uv project's pyproject.toml."""

import pytest

from ossiq.adapters.package_managers.uv.manifest import (
    apply_pyproject_constraints,
    find_pyproject_direct_specifiers,
    override_value,
    parse_pyproject_direct_specifiers,
    replace_specifier,
)
from ossiq.domain.common import ConstraintType
from ossiq.domain.project import Dependency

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


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("urllib3==2.5.0", "==2.5.0"),
        ("urllib3==2.5.0 ; python_version >= '3.12'", "==2.5.0"),
        ("urllib3", ""),
        ("urllib3 @ git+https://user:token@example.com/urllib3.git", "a direct URL"),
        ("not a requirement", "not a requirement"),
    ],
)
def test_override_value(spec: str, expected: str):
    assert override_value(spec) == expected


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
        assert apply_pyproject_constraints(root, {"wagtail": ["<8.2,>=8.1"]}) == []

    def test_a_changed_range_is_divergent_and_the_manifest_wins(self):
        root = self.root_with(">=8.1,<8.2")
        assert apply_pyproject_constraints(root, {"wagtail": ["<8.3,>=8.1"]}) == ["wagtail"]
        assert root.dependencies["wagtail"].version_constraint_declared == "<8.3,>=8.1"


class TestEverySectionCounts:
    """uv locks all sections together, so a package is declared as what they admit at once."""

    @staticmethod
    def declared(pyproject: dict, installed: str = "2.31.0") -> Dependency:
        dep = Dependency(
            name="requests",
            canonical_name="requests",
            version_installed=installed,
            version_constraint_declared=pyproject["project"]["dependencies"][-1].removeprefix("requests") or None,
        )
        root = Dependency(name="app", canonical_name="app", version_installed="0", dependencies={"requests": dep})
        assert apply_pyproject_constraints(root, parse_pyproject_direct_specifiers(pyproject)) == []
        return dep

    def test_a_pin_in_a_group_pins_the_package(self):
        dep = self.declared(
            {"project": {"dependencies": ["requests>=2.31.0"]}, "dependency-groups": {"dev": ["requests==2.31.0"]}}
        )
        assert (dep.version_constraint_declared, dep.constraint_info.type) == ("==2.31.0", ConstraintType.PINNED)

    def test_a_cap_in_a_group_is_part_of_the_range(self):
        dep = self.declared(
            {"project": {"dependencies": ["requests>=2.0"]}, "dependency-groups": {"dev": ["requests<3"]}}
        )
        assert dep.version_constraint_declared == "<3,>=2.0"
        assert dep.constraint_info.type == ConstraintType.NARROWED

    def test_another_forks_range_does_not_bind(self):
        pyproject = {"project": {"dependencies": ["requests<2 ; python_version<'3'", "requests>=2"]}}
        assert self.declared(pyproject).version_constraint_declared == ">=2"
