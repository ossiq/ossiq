"""
Tests for version.py domain module.

This module tests:
- Version difference creation
- Version normalization (comprehensive)
- Dataclass structures (VersionsDifference, PackageVersion)
- Specifier classification
"""

import time

import pytest

from ossiq.domain.common import ConstraintType
from ossiq.domain.version import (
    VERSION_DIFF_BUILD,
    VERSION_DIFF_MAJOR,
    VERSION_DIFF_MINOR,
    VERSION_DIFF_PATCH,
    VERSION_DIFF_PRERELEASE,
    VERSION_INVERSED_DIFF_TYPES_MAP,
    VERSION_LATEST,
    VERSION_NO_DIFF,
    PackageVersion,
    VersionsDifference,
    classify_npm_specifier,
    classify_pypi_specifier,
    create_version_difference_no_diff,
    normalize_version,
    pad_npm_version,
)


class TestCreateVersionDifferenceNoDiff:
    """
    Test suite for create_version_difference_no_diff() function.

    Tests creation of VersionsDifference objects for incomparable versions.
    """

    def test_both_versions_none(self):
        """Test when both versions are None."""
        result = create_version_difference_no_diff(None, None)

        assert result.version1 == "N/A"
        assert result.version2 == "N/A"
        assert result.diff_index == VERSION_NO_DIFF
        assert result.diff_name == "NO_DIFF"

    def test_valid_versions_with_no_diff(self):
        """Test that valid versions are preserved in result."""
        result = create_version_difference_no_diff("1.2.3", "1.2.4")

        assert result.version1 == "1.2.3"
        assert result.version2 == "1.2.4"
        assert result.diff_index == VERSION_NO_DIFF


class TestNormalizeVersion:
    """
    Test suite for normalize_version() function.

    Comprehensive tests covering all version modifier formats
    from both npm and Python ecosystems.
    """

    def test_empty_string(self):
        """Empty string should be returned as-is."""
        assert normalize_version("") == ""

    def test_none_returns_none(self):
        """None should be returned as-is."""
        result = normalize_version(None)  # type: ignore
        assert result is None

    def test_plain_version_unchanged(self):
        """Plain version without modifiers should remain unchanged."""
        assert normalize_version("1.2.3") == "1.2.3"

    # npm modifiers
    def test_caret_modifier(self):
        """Caret (^) modifier should be removed."""
        assert normalize_version("^1.2.3") == "1.2.3"

    def test_greater_equal_modifier(self):
        """Greater than or equal (>=) modifier should be removed."""
        assert normalize_version(">=1.2.3") == "1.2.3"

    # Python modifiers
    def test_tilde_equals_modifier(self):
        """Tilde equals (~=) modifier should be removed."""
        assert normalize_version("~=1.2.3") == "1.2.3"

    # Whitespace handling
    def test_leading_whitespace(self):
        """Leading whitespace should be stripped."""
        assert normalize_version("  1.2.3") == "1.2.3"

    # Range handling
    def test_hyphen_range(self):
        """Hyphen range should take first version."""
        assert normalize_version("1.2.3 - 2.0.0") == "1.2.3"

    # OR conditions
    def test_or_condition_double_pipe(self):
        """OR condition (||) should take first version."""
        assert normalize_version("1.2.3 || 2.0.0") == "1.2.3"

    # Complex cases
    def test_prerelease_version(self):
        """Prerelease versions should be preserved."""
        assert normalize_version("^1.2.3-alpha.1") == "1.2.3-alpha.1"

    def test_build_metadata(self):
        """Build metadata should be preserved."""
        assert normalize_version("~1.2.3+build.123") == "1.2.3+build.123"

    def test_x_range(self):
        """X-range notation should be preserved."""
        assert normalize_version("1.2.x") == "1.2.x"

    def test_wildcard_in_version(self):
        """Wildcard in version number should be preserved."""
        assert normalize_version("1.*") == "1.*"

    def test_complex_npm_range(self):
        """Complex NPM range should be normalized."""
        assert normalize_version("^1.2.3 || ~2.0.0") == "1.2.3"

    def test_python_compatible_release(self):
        """Python compatible release clause should be normalized."""
        assert normalize_version("~=1.4.2") == "1.4.2"

    def test_version_with_epoch(self):
        """Version with epoch should be preserved."""
        assert normalize_version("1:1.2.3") == "1:1.2.3"


class TestPadNpmVersion:
    """The one npm padding helper — major_key, npm_sort_key and library_scan all use it, so any
    version one of them can parse must be parseable by the others."""

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("1", "1.0.0"),
            ("1.2", "1.2.0"),
            ("1.2.3", "1.2.3"),
            ("1.2.3.4", "1.2.3"),
            ("1.2.3-rc1", "1.2.3-rc1"),
        ],
    )
    def test_pads_and_truncates_to_three_segments(self, raw, expected):
        assert pad_npm_version(raw) == expected

    def test_a_dotted_prerelease_is_truncated_with_the_rest(self):
        """Documented sharp edge, unchanged from the three copies this replaced: the split is on
        '.' alone, so a dotted prerelease loses its tail. Harmless in every current caller —
        major_key reads only .major, and a truncated tag is still a prerelease — but it means this
        is not a general-purpose semver normalizer."""
        assert pad_npm_version("1.2.3-rc.1") == "1.2.3-rc"

    def test_empty_string_is_not_normalized_to_zeros(self):
        assert pad_npm_version("") == ".0.0"


class TestVersionsDifference:
    """
    Test suite for VersionsDifference dataclass.

    Tests the structure and behavior of version difference objects.
    """

    def test_creation(self):
        """Test basic VersionsDifference creation."""
        diff = VersionsDifference(
            version1="1.0.0",
            version2="2.0.0",
            diff_index=VERSION_DIFF_MAJOR,
            diff_name="DIFF_MAJOR",
        )

        assert diff.version1 == "1.0.0"
        assert diff.version2 == "2.0.0"
        assert diff.diff_index == VERSION_DIFF_MAJOR
        assert diff.diff_name == "DIFF_MAJOR"

    def test_all_diff_types_mapping(self):
        """Test that all diff types are correctly mapped."""
        assert VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_DIFF_MAJOR] == "DIFF_MAJOR"
        assert VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_DIFF_MINOR] == "DIFF_MINOR"
        assert VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_DIFF_PATCH] == "DIFF_PATCH"
        assert VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_DIFF_PRERELEASE] == "DIFF_PRERELEASE"
        assert VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_DIFF_BUILD] == "DIFF_BUILD"
        assert VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_NO_DIFF] == "NO_DIFF"
        assert VERSION_INVERSED_DIFF_TYPES_MAP[VERSION_LATEST] == "LATEST"


class TestPackageVersion:
    """
    Test suite for PackageVersion dataclass.

    Tests package version information structure.
    """

    def test_package_version_minimal(self):
        """Test PackageVersion with minimal required fields."""
        pv = PackageVersion(
            version="1.0.0",
            license="MIT",
            package_url="https://pypi.org/project/test/",
            declared_dependencies={},
        )

        assert pv.version == "1.0.0"
        assert pv.license == "MIT"
        assert pv.declared_dependencies == {}
        assert pv.is_unpublished is False

    def test_package_version_unpublished(self):
        """Test PackageVersion marked as unpublished."""
        pv = PackageVersion(
            version="1.0.0",
            license=None,
            package_url="https://pypi.org/project/test/",
            declared_dependencies={},
            is_unpublished=True,
            unpublished_date_iso="2023-01-01T00:00:00Z",
        )

        assert pv.is_unpublished is True
        assert pv.unpublished_date_iso == "2023-01-01T00:00:00Z"


# ============================================================================
# Tests for classify_npm_specifier / classify_pypi_specifier
# ============================================================================


class TestClassifyNpmSpecifier:
    """Tests for classify_npm_specifier."""

    def test_none_is_declared(self):
        assert classify_npm_specifier(None) == ConstraintType.DECLARED

    def test_empty_string_is_declared(self):
        assert classify_npm_specifier("") == ConstraintType.DECLARED

    def test_wildcard_is_declared(self):
        assert classify_npm_specifier("*") == ConstraintType.DECLARED

    def test_latest_is_declared(self):
        assert classify_npm_specifier("latest") == ConstraintType.DECLARED

    @pytest.mark.parametrize(
        "spec, expected",
        [
            ("npm:uuid@^7.0.0", ConstraintType.DECLARED),
            ("npm:@scope/uuid", ConstraintType.DECLARED),
            ("npm:uuid@7.0.0", ConstraintType.PINNED),
            ("npm:uuid@>=7.0.0 <8", ConstraintType.NARROWED),
        ],
    )
    def test_an_alias_is_what_the_range_inside_it_is(self, spec, expected):
        assert classify_npm_specifier(spec) == expected

    def test_caret_is_declared(self):
        assert classify_npm_specifier("^4.18.0") == ConstraintType.DECLARED
        assert classify_npm_specifier("^0.1.2") == ConstraintType.DECLARED
        assert classify_npm_specifier("^1") == ConstraintType.DECLARED

    def test_tilde_is_declared(self):
        assert classify_npm_specifier("~4.17.0") == ConstraintType.DECLARED
        assert classify_npm_specifier("~0.1.2") == ConstraintType.DECLARED

    def test_bare_semver_is_pinned(self):
        assert classify_npm_specifier("4.18.0") == ConstraintType.PINNED
        assert classify_npm_specifier("1.0.0") == ConstraintType.PINNED
        assert classify_npm_specifier("0.0.1") == ConstraintType.PINNED
        assert classify_npm_specifier("18.2.0") == ConstraintType.PINNED

    def test_bare_semver_with_v_prefix_is_pinned(self):
        assert classify_npm_specifier("v4.18.0") == ConstraintType.PINNED

    def test_bare_semver_short_is_pinned(self):
        assert classify_npm_specifier("4.18") == ConstraintType.PINNED
        assert classify_npm_specifier("4") == ConstraintType.PINNED

    def test_comparison_operator_is_narrowed(self):
        assert classify_npm_specifier(">=1.0.0") == ConstraintType.NARROWED
        assert classify_npm_specifier(">1.0.0") == ConstraintType.NARROWED
        assert classify_npm_specifier("<=2.0.0") == ConstraintType.NARROWED
        assert classify_npm_specifier("<2.0.0") == ConstraintType.NARROWED

    def test_range_is_narrowed(self):
        assert classify_npm_specifier(">=1.0.0 <2.0.0") == ConstraintType.NARROWED
        assert classify_npm_specifier("1.0.0 - 2.0.0") == ConstraintType.NARROWED

    def test_or_range_is_narrowed(self):
        assert classify_npm_specifier("1.0.0 || 2.0.0") == ConstraintType.NARROWED
        assert classify_npm_specifier("<1.0.0 || >=2.3.1 <2.4.5") == ConstraintType.NARROWED

    def test_a_long_run_of_separators_is_read_quickly(self):
        started = time.perf_counter()
        assert classify_npm_specifier("1.0.0" + "." * 40 + "!") == ConstraintType.NARROWED
        assert time.perf_counter() - started < 1  # seconds with a pattern that backtracks exponentially


class TestClassifyPypiSpecifier:
    """Tests for classify_pypi_specifier."""

    def test_none_is_declared(self):
        assert classify_pypi_specifier(None) == ConstraintType.DECLARED

    def test_empty_string_is_declared(self):
        assert classify_pypi_specifier("") == ConstraintType.DECLARED

    def test_single_lower_bound_is_declared(self):
        assert classify_pypi_specifier(">=2.0") == ConstraintType.DECLARED
        assert classify_pypi_specifier(">=2.28.0") == ConstraintType.DECLARED
        assert classify_pypi_specifier(">=1.0.0") == ConstraintType.DECLARED

    def test_exact_pin_is_pinned(self):
        assert classify_pypi_specifier("==2.31.0") == ConstraintType.PINNED
        assert classify_pypi_specifier("==1.0.0") == ConstraintType.PINNED
        assert classify_pypi_specifier("==0.0.1.post1") == ConstraintType.PINNED

    def test_wildcard_equals_is_narrowed(self):
        assert classify_pypi_specifier("==2.8.*") == ConstraintType.NARROWED
        assert classify_pypi_specifier("==1.*") == ConstraintType.NARROWED

    def test_compatible_release_is_narrowed(self):
        assert classify_pypi_specifier("~=1.2") == ConstraintType.NARROWED
        assert classify_pypi_specifier("~=2.4.3") == ConstraintType.NARROWED

    def test_exclusion_is_narrowed(self):
        assert classify_pypi_specifier("!=1.3.0") == ConstraintType.NARROWED

    def test_upper_bound_is_narrowed(self):
        assert classify_pypi_specifier("<3.0") == ConstraintType.NARROWED
        assert classify_pypi_specifier("<=2.9.9") == ConstraintType.NARROWED

    def test_compound_specifier_is_narrowed(self):
        assert classify_pypi_specifier(">=2.8.1,==2.8.*") == ConstraintType.NARROWED
        assert classify_pypi_specifier(">=1.0,<2.0") == ConstraintType.NARROWED
        assert classify_pypi_specifier(">=2.0,!=2.1.0,<3.0") == ConstraintType.NARROWED
