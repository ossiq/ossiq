"""Tests for ossiq.solver.range_widening: a declared range raised to admit a version outside it."""

import pytest

from ossiq.domain.common import CapReach, ProjectPackagesRegistry
from ossiq.solver.range_widening import widen_npm_range, widen_pypi_range
from ossiq.solver.version_matchers import version_satisfies_constraint

NPM = ProjectPackagesRegistry.NPM
PYPI = ProjectPackagesRegistry.PYPI


@pytest.mark.parametrize(
    "specifier, version, expected",
    [
        # a cap keeps its precision, whatever the version crosses
        (">=1.10,<1.17", "1.17.0", ">=1.10,<1.18"),
        (">=1.10,<1.17", "2.5.3", ">=1.10,<2.6"),
        (">=1,<2", "2.5.3", ">=1,<3"),
        (">=2.0,<3.0.0", "3.1", ">=2.0,<4.0.0"),
        ("<2024.1", "2025.2", "<2025.3"),
        (">=1,<2.0.dev0", "2.3", ">=1,<3.0"),
        (">=1.4,<=1.4.3", "1.4.4", ">=1.4,<=1.4.4"),
        ("<=2.5", "2.6.0+cu118", "<=2.6.0"),
        # a form that names one line moves to the next
        ("==1.16.*", "1.17.0", "==1.17.*"),
        ("~=1.16.0,!=1.16.3", "1.17.0", "~=1.17.0,!=1.16.3"),
        # only the clause in the way moves
        ("~=1.10,<1.17", "1.17.0", "~=1.10,<1.18"),
        # `packaging` prints the cap first
        ("<1.17,>=1.10", "1.17.0", ">=1.10,<1.18"),
        (" >=1.10, <1.17 ", "1.17.0", ">=1.10,<1.18"),
        # already admits it: as written
        (" >=8.0, <10 ", "9.0.4", " >=8.0, <10 "),
        ("!=8.0.0", "9.0.4", "!=8.0.0"),
    ],
)
def test_widen_pypi_range(specifier: str, version: str, expected: str) -> None:
    assert widen_pypi_range(specifier, version) == expected


@pytest.mark.parametrize(
    "specifier, version",
    [
        ("==1.0", "2.0"),
        ("!=1.5.0", "1.5.0"),  # an exclusion the team wrote on purpose
        (">=2.0,<3", "1.0"),  # raising a cap cannot reach below the floor
        (">=0.20,<0.22", "0.22rc5"),  # uv takes a prerelease only where the manifest names it
    ],
)
def test_widen_pypi_range_leaves_the_rest_to_the_caller(specifier: str, version: str) -> None:
    assert widen_pypi_range(specifier, version) is None


@pytest.mark.parametrize(
    "spec, version, expected",
    [
        (">=4.0.1 <4.1.0", "4.1.1", ">=4.0.1 <4.2.0"),
        (">=1 <2", "2.3.0", ">=1 <3"),
        (">= 1.2 < 2.0.0-0", "2.3.0", ">=1.2 <3.0.0-0"),
        ("<=1.0.1", "1.0.2", "<=1.0.2"),
        ("<=1.16", "1.17.3", "<=1.17"),  # npm reads a partial bound as its whole line
        ("2.0.1 - 2.0.3", "2.0.4", "2.0.1 - 2.0.4"),
        ("1.2 - 1.9", "2.3.4", "1.2 - 2.3"),
        ("1.x", "2.1.1", "2.x"),
        ("1.2.*", "1.3.4", "1.3.*"),
        ("7", "8.1.0", "8"),
        # a union keeps every branch, and gains one unless raising the last cap is enough
        ("^0.0.1 || ^1.0.0", "2.0.5", "^0.0.1 || ^1.0.0 || ^2.0.5"),
        (">=1 <2 || >=3 <4", "5.1.0", ">=1 <2 || >=3 <6"),
        ("^1.0.0 || ^2.0.0", "3.0.0-rc.1", "^1.0.0 || ^2.0.0 || 3.0.0-rc.1"),
        # exact versions stay exact
        ("7.5.0", "7.6.0", "7.6.0"),
        (">=1 <2", "2.0.0-rc.1", "2.0.0-rc.1"),
        # already admits it: as written
        (">=7.5.0 <8", "7.6.0", ">=7.5.0 <8"),
        ("7.x", "7.6.0", "7.x"),
        ("*", "7.6.0", "*"),
        ("", "7.6.0", ""),
        (">7.4.0", "7.6.0", ">7.4.0"),
        ("7.0.0 - 7.9.0", "7.6.0", "7.0.0 - 7.9.0"),
        ("^6.0.0||^7.0.0", "7.6.0", "^6.0.0||^7.0.0"),
        ("~7.5.0 || ~7.6.0", "7.6.0", "~7.5.0 || ~7.6.0"),
    ],
)
def test_widen_npm_range(spec: str, version: str, expected: str) -> None:
    assert widen_npm_range(spec, version) == expected


@pytest.mark.parametrize(
    "spec, version, expected",
    [
        ("^17.0.0", "18.2.0", "^17.0.0 || ^18.2.0"),
        ("17.x", "18.2.0", "17.x || 18.x"),
        (">=17 <18", "18.2.0", ">=17 <19"),  # already keeps 17
        ("^17.0.0", "17.0.2", "^17.0.0"),
        ("^17.0.0", "18.0.0-rc.1", "^17.0.0 || 18.0.0-rc.1"),
        ("17.0.2", "18.2.0", "18.2.0"),  # a pin stays a pin
    ],
)
def test_widen_npm_range_adds_a_branch_when_asked(spec: str, version: str, expected: str) -> None:
    assert widen_npm_range(spec, version, add=True) == expected


@pytest.mark.parametrize(
    "spec", ["latest", "file:../local", "github:owner/repo#main", "workspace:*", "npm:uuid@^7.0.0", "^1 || latest"]
)
def test_widen_npm_range_leaves_what_is_no_range_to_the_caller(spec: str) -> None:
    assert widen_npm_range(spec, "8.0.0") is None


def test_widen_npm_range_cannot_reach_below_the_floor() -> None:
    assert widen_npm_range(">=2.0.0 <3", "1.0.0") is None


@pytest.mark.parametrize(
    "specifier, version, at_version, at_major",
    [
        (">=1.10,<1.17", "1.17.0", ">=1.10,<=1.17.0", ">=1.10,<2"),
        (">=0.9,<0.10", "0.10.2", ">=0.9,<=0.10.2", ">=0.9,<1"),
        (">=2.0,<3.0.0", "3.1", ">=2.0,<=3.1", ">=2.0,<4.0.0"),  # written on the major already: keeps its shape
        (">=1.4,<=1.4.3", "1.4.4", ">=1.4,<=1.4.4", ">=1.4,<2"),
        # a form that names one line: ended at the version, or left to its line
        ("==1.16.*", "1.17.0", "==1.17.*,<=1.17.0", "==1.17.*"),
        ("~=2.3.0,!=2.3.1", "2.4.0", "~=2.4.0,!=2.3.1,<=2.4.0", "~=2.4.0,!=2.3.1"),
        # raised again later, still a range
        ("==1.17.*,<=1.17.0", "1.18.2", "==1.18.*,<=1.18.2", "==1.18.*,<2"),
        # only `==` may name a local version, and the public one admits the build
        (">=2.0,<3", "3.1.0+cu118", ">=2.0,<=3.1.0", ">=2.0,<4"),
        # already admits it: as written
        (">=1.10,<2", "1.17.0", ">=1.10,<2", ">=1.10,<2"),
        (">=1.10", "1.17.0", ">=1.10", ">=1.10"),
    ],
)
def test_the_reach_says_where_a_widened_pypi_range_ends(
    specifier: str, version: str, at_version: str, at_major: str
) -> None:
    assert widen_pypi_range(specifier, version, CapReach.VERSION) == at_version
    assert widen_pypi_range(specifier, version, CapReach.MAJOR) == at_major


@pytest.mark.parametrize(
    "spec, version, at_version, at_major",
    [
        (">=4.0.1 <4.1.0", "4.1.1", ">=4.0.1 <=4.1.1", ">=4.0.1 <5"),
        (">=1.2 <1.9.0-0", "2.3.0", ">=1.2 <=2.3.0", ">=1.2 <3"),
        (">=1.2 <2.0.0-0", "2.3.0", ">=1.2 <=2.3.0", ">=1.2 <3.0.0-0"),
        ("<=1.0.1", "1.0.2", "<=1.0.2", "<2"),
        ("2.0.1 - 2.0.3", "2.0.4", "2.0.1 - 2.0.4", "2.0.1 - 2"),
        ("1.x", "2.1.1", "2.x <=2.1.1", "2.x"),
        ("2.x <=2.1.1", "3.0.2", "3.x <=3.0.2", "3.x <4"),
        ("^0.0.1 || ^1.0.0", "2.0.5", "^0.0.1 || ^1.0.0 || ^2.0.5 <=2.0.5", "^0.0.1 || ^1.0.0 || ^2.0.5"),
        ("7.5.0", "7.6.0", "7.6.0", "7.6.0"),
        ("^7.0.0", "7.6.0", "^7.0.0", "^7.0.0"),
    ],
)
def test_the_reach_says_where_a_widened_npm_range_ends(spec: str, version: str, at_version: str, at_major: str) -> None:
    assert widen_npm_range(spec, version, reach=CapReach.VERSION) == at_version
    assert widen_npm_range(spec, version, reach=CapReach.MAJOR) == at_major


@pytest.mark.parametrize("spec, expected", [("^17.0.0", "^17.0.0 || ^18.2.0"), (">=17 <18", ">=17 <19")])
def test_a_range_that_is_a_promise_to_others_never_ends_at_the_version(spec: str, expected: str) -> None:
    assert widen_npm_range(spec, "18.2.0", add=True, reach=CapReach.VERSION) == expected


@pytest.mark.parametrize("reach", CapReach)
@pytest.mark.parametrize(
    "registry, specs",
    [
        (NPM, [">=1.1 <2", "<2", "<=1.1.0", "1.0.0 - 1.3.0", "^1.0.0 || ^2.0.0", ">=0.1 <1 || >=1.2 <1.3"]),
        (PYPI, [">=1.1,<2", "<2", "<=1.1.0", ">=1.1.0,<1.3.0,!=1.2.0"]),
    ],
)
def test_a_raised_cap_admits_the_version_and_everything_it_did_before(registry, specs, reach) -> None:
    """The property that makes the result a wider range and not a different one; what lies past it is the reach's."""
    versions = [f"{major}.{minor}.{patch}" for major in range(4) for minor in range(5) for patch in (0, 1, 3)]
    widen = widen_npm_range if registry == NPM else widen_pypi_range
    checked = 0
    for spec in specs:
        admitted = {version for version in versions if version_satisfies_constraint(version, spec, registry)}
        for version in versions:
            widened = widen(spec, version, reach=reach)
            if widened is None:
                continue
            checked += 1
            after = {v for v in versions if version_satisfies_constraint(v, widened, registry)}
            assert after >= {*admitted, version}, (spec, version, widened)
            if version not in admitted and reach is CapReach.VERSION:
                assert not after - admitted - set(versions[: versions.index(version) + 1]), (spec, version, widened)
            if reach is CapReach.MAJOR:
                line = widen(spec, version, reach=CapReach.LINE)
                assert all(
                    version_satisfies_constraint(v, widened, registry)
                    for v in versions
                    if version_satisfies_constraint(v, line, registry)
                ), (spec, version, widened, line)
    assert checked > 100
